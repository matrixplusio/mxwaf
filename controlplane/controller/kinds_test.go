package controller

import (
	"slices"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	fakediscovery "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"
)

func fakeKinds(lists map[string][]string) *fakediscovery.FakeDiscovery {
	dc := &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}
	for gv, kinds := range lists {
		l := &metav1.APIResourceList{GroupVersion: gv}
		for _, k := range kinds {
			l.APIResources = append(l.APIResources, metav1.APIResource{Name: strings.ToLower(k) + "s", Kind: k},
				metav1.APIResource{Name: strings.ToLower(k) + "s/status", Kind: k})
		}
		dc.Resources = append(dc.Resources, l)
	}
	return dc
}

func TestGatewayKinds(t *testing.T) {
	dc := fakeKinds(map[string][]string{
		"gateway.networking.k8s.io/v1":       {"Gateway", "HTTPRoute", "GRPCRoute", "TLSRoute"},
		"gateway.networking.k8s.io/v1alpha2": {"TLSRoute", "TCPRoute"},
		"example.com/v1":                     {"BackendTLSPolicy"},
	})
	kinds, err := GatewayKinds(dc)
	if err != nil {
		t.Fatal(err)
	}
	has := Served(kinds)
	if !has["GRPCRoute"] || !has["TLSRoute"] || has["TCPRoute"] || has["BackendTLSPolicy"] {
		t.Errorf("%v %v", kinds, has)
	}
	if KindProblem(kinds) != "" {
		t.Error("problem without BackendTLSPolicy")
	}

	// BackendTLSPolicy in another version only: it would be ignored, and
	// its Services reached in plain text. The control plane must not start.
	dc = fakeKinds(map[string][]string{"gateway.networking.k8s.io/v1alpha3": {"BackendTLSPolicy"}})
	if kinds, _ = GatewayKinds(dc); !strings.Contains(KindProblem(kinds), "v1alpha3") || Served(kinds)["BackendTLSPolicy"] {
		t.Errorf("%v: %q", kinds, KindProblem(kinds))
	}
}

// A change of the resources ends the process; none, or a failed lookup,
// does not.
func TestKindWatch(t *testing.T) {
	dc := fakeKinds(map[string][]string{"gateway.networking.k8s.io/v1": {"HTTPRoute"}})
	started, _ := GatewayKinds(dc)
	w := &KindWatch{Discovery: dc, Started: started, Log: logr.Discard()}
	if err := w.check(); err != nil {
		t.Fatal(err)
	}
	dc.Resources[0].APIResources = append(dc.Resources[0].APIResources, metav1.APIResource{Name: "backendtlspolicies", Kind: "BackendTLSPolicy"})
	if err := w.check(); err == nil {
		t.Error("a BackendTLSPolicy installed later went unnoticed")
	}
}

// BackendPolicy is optional too: found in its own group and version only,
// and its CRD applied after start ends the process like the others.
func TestBackendPolicyKind(t *testing.T) {
	dc := fakeKinds(map[string][]string{
		"gateway.networking.k8s.io/v1": {"HTTPRoute", "BackendPolicy"},
		"mxwaf.matrixplus.io/v1beta1":  {"BackendPolicy"},
	})
	kinds, _ := GatewayKinds(dc)
	if Served(kinds)["BackendPolicy"] || slices.Contains(kinds["BackendPolicy"], "v1") {
		t.Errorf("served from the wrong group or version: %v", kinds)
	}
	dc = fakeKinds(map[string][]string{"gateway.networking.k8s.io/v1": {"HTTPRoute"}})
	started, _ := GatewayKinds(dc)
	if Served(started)["BackendPolicy"] {
		t.Fatal("served without its CRD")
	}
	w := &KindWatch{Discovery: dc, Started: started, Log: logr.Discard()}
	dc.Resources = append(dc.Resources, &metav1.APIResourceList{GroupVersion: "mxwaf.matrixplus.io/v1alpha1",
		APIResources: []metav1.APIResource{{Name: "backendpolicies", Kind: "BackendPolicy"}}})
	if err := w.check(); err == nil {
		t.Error("a BackendPolicy CRD applied later went unnoticed")
	}
	if now, _ := GatewayKinds(dc); !Served(now)["BackendPolicy"] {
		t.Errorf("not served once installed: %v", now)
	}
}
