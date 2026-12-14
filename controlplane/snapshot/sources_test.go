package snapshot

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func p[T any](v T) *T { return &v }

// From a configuration file to a snapshot, through every stage.
func TestFileToSnapshot(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"edge","waf":{"mode":"Block"},
		"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}},
		{"name":"api","pathPrefix":"/api","backend":{"name":"api","endpoints":[{"host":"10.0.0.2","port":80}]},"waf":{"mode":"Observe"}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	st := NewStore()
	snap, changed, err := st.Update(FromFile(gws[0], testRules))
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if snap.Routes["web"].WAF.Engine.Mode != dataplane.EngineBlock || snap.Routes["api"].WAF.Engine.Mode != dataplane.EngineObserve {
		t.Errorf("web %+v api %+v", snap.Routes["web"].WAF.Engine, snap.Routes["api"].WAF.Engine)
	}
	if len(snap.Routes["api"].Relaxations) == 0 {
		t.Error("the site's switch to log-only is not recorded as a relaxation")
	}
}

// From Kubernetes objects to a snapshot, through every stage; a route with
// two rules gets the same WAF configuration on both generated routes.
func TestKubeToSnapshot(t *testing.T) {
	from := gatewayv1.NamespacesFromAll
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"},
		Spec: gatewayv1.GatewaySpec{Listeners: []gatewayv1.Listener{{
			Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType,
			AllowedRoutes: &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from}},
		}}},
	}
	backend := func(name string) []gatewayv1.HTTPBackendRef {
		return []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{BackendObjectReference: gatewayv1.BackendObjectReference{
			Name: gatewayv1.ObjectName(name), Port: p(int32(80)),
		}}}}
	}
	prefix := func(v string) []gatewayv1.HTTPRouteMatch {
		return []gatewayv1.HTTPRouteMatch{{Path: &gatewayv1.HTTPPathMatch{Type: p(gatewayv1.PathMatchPathPrefix), Value: p(v)}}}
	}
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "site", CreationTimestamp: metav1.NewTime(time.Unix(1, 0))},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Namespace: p(gatewayv1.Namespace("infra")), Name: "edge"}}},
			Rules: []gatewayv1.HTTPRouteRule{
				{Matches: prefix("/"), BackendRefs: backend("web")},
				{Matches: prefix("/pay"), BackendRefs: backend("pay")},
			},
		},
	}
	res := kube.Convert(kube.Input{
		Gateway: gw,
		Routes:  []*gatewayv1.HTTPRoute{route},
		Services: map[policy.ObjectRef]kube.Service{
			{Namespace: "shop", Name: "web"}: {ClusterIP: "10.96.0.1", Ports: []int32{80}},
			{Namespace: "shop", Name: "pay"}: {ClusterIP: "10.96.0.2", Ports: []int32{80}},
		},
	})
	if len(res.Diagnostics) != 0 {
		t.Fatalf("diagnostics: %v", res.Diagnostics)
	}
	policies := []policy.Policy[policy.WAFSpec]{
		kube.WAFPolicy(&v1alpha1.WAFPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "system"},
			Spec: v1alpha1.WAFPolicySpec{
				TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindGateway, Name: "edge"},
				Mode:      p(v1alpha1.ModeBlock),
			},
		}),
		kube.WAFPolicy(&v1alpha1.WAFPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "site"},
			Spec: v1alpha1.WAFPolicySpec{
				TargetRef: v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "site"},
				Level:     p(v1alpha1.LevelStrict),
			},
		}),
	}
	snap, err := Build(FromKube(res, policies, nil, testRules))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Routes) != 2 {
		t.Fatalf("routes %v", snap.Routes)
	}
	for name, r := range snap.Routes {
		if r.State != Applied || r.WAF.Engine.Mode != dataplane.EngineBlock || r.WAF.Engine.Variables[0].Value != "2" {
			t.Errorf("%s: %+v %+v", name, r, r.WAF.Engine)
		}
	}
	if snap.Routes["shop.site.r0-m0"].WAF != snap.Routes["shop.site.r1-m0"].WAF {
		// Not required to be the same pointer, but the content must match.
		a, b := snap.Routes["shop.site.r0-m0"].WAF, snap.Routes["shop.site.r1-m0"].WAF
		if a.Engine.Mode != b.Engine.Mode || a.MaxBodyBytes != b.MaxBodyBytes {
			t.Errorf("the two rules of one route got different WAF configuration")
		}
	}
}
