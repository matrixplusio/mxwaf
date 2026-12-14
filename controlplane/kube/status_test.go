package kube

import (
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// The four GatewaySecret* conformance cases: a listener's certificate in
// another namespace, with no grant, a grant that does not cover it, one
// naming it, and one for the whole namespace.
func TestListenerCertificateGrants(t *testing.T) {
	cases := map[string]struct {
		grants     []Grant
		unresolved string
	}{
		"missing grant": {nil, "RefNotPermitted"},
		"invalid grant": {[]Grant{
			secretGrant("certs", "infra", "not-this-one"),
			secretGrant("certs", "elsewhere", ""),
		}, "RefNotPermitted"},
		"specific grant":         {[]Grant{secretGrant("certs", "infra", "shared")}, ""},
		"all in namespace grant": {[]Grant{secretGrant("certs", "infra", "")}, ""},
	}
	for name, c := range cases {
		in := tlsInput(t, httpsListener("https", "", secretRef("certs", "shared")))
		in.Grants = c.grants
		res := Convert(in)
		l := listenerOf(t, res, "https")
		if l.Unresolved != c.unresolved || !l.Accepted() || l.Served != (c.unresolved == "") {
			t.Errorf("%s: %+v", name, l)
		}
		// Its route is attached either way.
		if l.AttachedRoutes != 1 {
			t.Errorf("%s: attached %d", name, l.AttachedRoutes)
		}
		if strings.Contains(l.Message, "CERTIFICATE") || strings.Contains(l.Message, "PRIVATE") {
			t.Errorf("%s: key material in the message", name)
		}
	}
	// A missing Secret in the Gateway's own namespace, and one that is not
	// of type kubernetes.io/tls (left out of Secrets by the caller).
	res := Convert(tlsInput(t, httpsListener("https", "", secretRef("", "nope"))))
	if l := listenerOf(t, res, "https"); l.Unresolved != "InvalidCertificateRef" || !l.Accepted() || l.Served {
		t.Errorf("missing Secret: %+v", l)
	}
}

func parentsOf(t *testing.T, res Result, ref policy.ObjectRef) []string {
	t.Helper()
	var out []string
	for _, p := range res.Parents[ref] {
		out = append(out, p.Reason)
	}
	return out
}

func equalReasons(a, b []string) bool {
	return strings.Join(a, ",") == strings.Join(b, ",") && len(a) == len(b)
}

// GatewayWithAttachedRoutes: two routes with the same match both attach,
// though only the older one is served; and a route attaches to a listener
// whose certificate does not resolve, its own backend not resolving either.
func TestAttachedRoutesCountAcceptedRoutes(t *testing.T) {
	gw := gateway(listener("http", 80, gatewayv1.NamespacesFromSame, ""))
	res := Convert(Input{Services: services, Gateway: gw, Routes: []*gatewayv1.HTTPRoute{
		route("infra", "first", 0, nil, rule("svc", 80)),
		route("infra", "second", 1, nil, rule("svc", 80)),
	}})
	if l := listenerOf(t, res, "http"); l.AttachedRoutes != 2 {
		t.Errorf("attached %d\n%s", l.AttachedRoutes, messages(res))
	}
	second := policy.ObjectRef{Namespace: "infra", Name: "second"}
	if got := parentsOf(t, res, second); !equalReasons(got, []string{""}) {
		t.Errorf("second: %v", got)
	}
	if len(res.Attachments) != 1 || res.Attachments[0].Route.Name != "first" {
		t.Errorf("served: %+v", res.Attachments)
	}
	if !strings.Contains(messages(res), "infra/second: nothing of the route is served") {
		t.Errorf("the second route is not told it serves nothing:\n%s", messages(res))
	}

	https := httpsListener("tls", "", secretRef("", "nope"))
	https.AllowedRoutes.Namespaces.From = ptr(gatewayv1.NamespacesFromSame)
	unresolved := route("infra", "unresolved", 0, nil, rule("missing", 80))
	res = Convert(Input{Services: services, Gateway: gateway(https), Routes: []*gatewayv1.HTTPRoute{unresolved}})
	l := listenerOf(t, res, "tls")
	if l.AttachedRoutes != 1 || l.Unresolved != "InvalidCertificateRef" || l.Served {
		t.Errorf("listener %+v", l)
	}
	ref := policy.ObjectRef{Namespace: "infra", Name: "unresolved"}
	if got := parentsOf(t, res, ref); !equalReasons(got, []string{""}) || res.UnresolvedRefs[ref] != "BackendNotFound" {
		t.Errorf("parents %v, unresolved %q\n%s", got, res.UnresolvedRefs[ref], messages(res))
	}
	if len(res.Attachments) != 0 || len(res.Gateway.Listeners) != 0 {
		t.Errorf("served through a listener that is not: %+v", res.Gateway.Listeners)
	}
}

// One reason per parent reference: HTTPRouteInvalidParentRefNotMatchingSectionName,
// HTTPRouteInvalidCrossNamespaceParentRef and HTTPRouteHostnameIntersection.
func TestReasonPerParentReference(t *testing.T) {
	tcp := listener("tcp", 5432, gatewayv1.NamespacesFromAll, "")
	tcp.Protocol = gatewayv1.TCPProtocolType
	gw := gateway(
		listener("http", 80, gatewayv1.NamespacesFromAll, "shop.example.com"),
		listener("same", 81, gatewayv1.NamespacesFromSame, ""),
		tcp,
	)
	parent := func(section string, port int32) gatewayv1.ParentReference {
		p := gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}
		if section != "" {
			p.SectionName = ptr(gatewayv1.SectionName(section))
		}
		if port != 0 {
			p.Port = ptr(port)
		}
		return p
	}
	withParents := func(r *gatewayv1.HTTPRoute, ps ...gatewayv1.ParentReference) *gatewayv1.HTTPRoute {
		r.Spec.ParentRefs = ps
		return r
	}
	filtered := rule("svc", 80)
	filtered.Filters = []gatewayv1.HTTPRouteFilter{{Type: gatewayv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gatewayv1.LocalObjectReference{Group: "example.com", Kind: "Thing", Name: "x"}}}
	other := gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "another"}
	routes := []*gatewayv1.HTTPRoute{
		withParents(route("shop", "sections", 0, nil, rule("svc", 80)), parent("http", 0), parent("nope", 0), parent("", 9999), other),
		withParents(route("shop", "cross", 0, nil, rule("svc", 80)), parent("same", 0)),
		withParents(route("shop", "hosts", 0, []string{"blog.example.com"}, rule("svc", 80)), parent("http", 0)),
		withParents(route("shop", "invalid-listener", 0, nil, rule("svc", 80)), parent("tcp", 0)),
		withParents(route("shop", "filtered", 0, nil, filtered), parent("http", 0), parent("nope", 0)),
		// Admitted by one listener, no hostname in common with the other.
		withParents(route("infra", "mixed", 0, []string{"blog.example.com"}, rule("svc", 80)), parent("", 0)),
	}
	res := Convert(Input{Services: services, Gateway: gw, Routes: routes})
	want := map[string][]string{
		"sections":         {"", "NoMatchingParent", "NoMatchingParent"},
		"cross":            {"NotAllowedByListeners"},
		"hosts":            {"NoMatchingListenerHostname"},
		"invalid-listener": {"NotAllowedByListeners"},
		"filtered":         {"UnsupportedValue", "NoMatchingParent"},
		"mixed":            {""},
	}
	for name, w := range want {
		ns := "shop"
		if name == "mixed" {
			ns = "infra"
		}
		if got := parentsOf(t, res, policy.ObjectRef{Namespace: ns, Name: name}); !equalReasons(got, w) {
			t.Errorf("%s: %v, want %v", name, got, w)
		}
	}
	// The reference to another Gateway is not this one's to report.
	if got := res.Parents[policy.ObjectRef{Namespace: "shop", Name: "sections"}]; len(got) != 3 || got[2].Ref.Port == nil || *got[2].Ref.Port != 9999 {
		t.Errorf("sections: %+v", got)
	}
	// Only what was accepted counts: sections, and mixed through "same".
	if l := listenerOf(t, res, "http"); l.AttachedRoutes != 1 {
		t.Errorf("http attached %d\n%s", l.AttachedRoutes, messages(res))
	}
	if l := listenerOf(t, res, "same"); l.AttachedRoutes != 1 {
		t.Errorf("same attached %d", l.AttachedRoutes)
	}
	if l := listenerOf(t, res, "tcp"); l.AttachedRoutes != 0 {
		t.Errorf("tcp attached %d", l.AttachedRoutes)
	}
	msgs := messages(res)
	for _, m := range []string{
		"shop/sections: parent reference 1 names no listener",
		"shop/cross: listener \"same\" does not admit this route",
		"shop/hosts: no hostname in common with listener \"http\"",
		"shop/filtered: rule 0: filter 0: ExtensionRef must name a ConfigMap",
	} {
		if !strings.Contains(msgs, m) {
			t.Errorf("missing %q in\n%s", m, msgs)
		}
	}
}

// GRPCRoutes go through the same judgement, under their own key.
func TestGRPCRouteReasonPerParentReference(t *testing.T) {
	g := grpcRoute("shop", "api", 0, grpcRule("cart", 8080, method("shop.Cart", "")))
	g.Spec.ParentRefs = append(g.Spec.ParentRefs, gatewayv1.ParentReference{
		Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge", SectionName: ptr(gatewayv1.SectionName("nope")),
	})
	res := Convert(Input{Services: services, GRPC: true, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), GRPCRoutes: []*gatewayv1.GRPCRoute{g}})
	if got := parentsOf(t, res, GRPCRouteRef("shop", "api")); !equalReasons(got, []string{"", "NoMatchingParent"}) {
		t.Errorf("%v\n%s", got, messages(res))
	}
	if _, ok := res.Parents[policy.ObjectRef{Namespace: "shop", Name: "api"}]; ok {
		t.Error("a GRPCRoute's result under an HTTPRoute's key")
	}
}
