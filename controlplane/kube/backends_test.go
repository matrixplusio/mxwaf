package kube

import (
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func weighted(name string, port, weight int32) gatewayv1.HTTPBackendRef {
	b := backendRef(name, port)[0]
	b.Weight = ptr(weight)
	return b
}

func TestWeightedBackends(t *testing.T) {
	rr := rule("cart", 8080, "/")
	rr.BackendRefs = []gatewayv1.HTTPBackendRef{weighted("cart", 8080, 90), weighted("svc", 80, 10), weighted("cart", 8080, 5)}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rr)}})
	r := res.Gateway.Listeners[0].Routes[0]
	if r.Backend.Name != "" || len(r.Split) != 2 || r.Split[0].Weight != 95 || r.Split[1].Weight != 10 {
		t.Errorf("%+v\n%s", r, messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generator refused: %v", err)
	}
}

// Refs to the same Service are merged; a sum above the bound on one weight
// makes the rule answer 500, like any invalid backend.
func TestMergedWeightOverBound(t *testing.T) {
	rr := rule("cart", 8080, "/")
	rr.BackendRefs = []gatewayv1.HTTPBackendRef{weighted("cart", 8080, envoycfg.MaxBackendWeight), weighted("cart", 8080, 1)}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rr)}})
	if r := res.Gateway.Listeners[0].Routes[0]; !r.NoBackend || !strings.Contains(messages(res), "answers 500: backends naming the same Service add up to a weight above") {
		t.Errorf("%+v\n%s", r, messages(res))
	}
}

// One backend without a weight stays the plain case; with weight 0 the rule
// is still served, answering 500, and keeps its path.
func TestSingleBackendWeights(t *testing.T) {
	plain := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("cart", 8080, "/"))}})
	if r := plain.Gateway.Listeners[0].Routes[0]; r.Backend.Name == "" || len(r.Split) != 0 {
		t.Errorf("plain: %+v", r)
	}
	zero := rule("cart", 8080, "/")
	zero.BackendRefs = []gatewayv1.HTTPBackendRef{weighted("cart", 8080, 0)}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, zero)}})
	if r := res.Gateway.Listeners[0].Routes[0]; len(r.Split) != 1 || r.Split[0].Weight != 0 {
		t.Errorf("weight 0: %+v\n%s", r, messages(res))
	}
	if !strings.Contains(messages(res), "WAF does not inspect it") {
		t.Errorf("not reported:\n%s", messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generator refused: %v", err)
	}
}

// A backend's endpoints are charged once, however many routes, matches and
// ports use it: routes sharing backends do not use up the quota between them,
// and the generator, counting the same way, takes the gateway.
func TestSharedBackendsAreChargedOnce(t *testing.T) {
	svcs := maps.Clone(services)
	var refs []gatewayv1.HTTPBackendRef
	for i := range envoycfg.MaxBackendsPerRoute {
		name := "b" + strconv.Itoa(i)
		k, v := svc("evil", name, "10.96.1."+strconv.Itoa(i+1), 80)
		svcs[k] = v
		refs = append(refs, weighted(name, 80, 1))
	}
	var routes []*gatewayv1.HTTPRoute
	for i := range 30 {
		var prefixes []string
		for j := range 64 {
			prefixes = append(prefixes, "/p"+strconv.Itoa(i)+"-"+strconv.Itoa(j))
		}
		rr := rule("svc", 80, prefixes...)
		rr.BackendRefs = refs
		routes = append(routes, route("evil", "wide"+strconv.Itoa(i), time.Duration(i)*time.Second, nil, rr))
	}
	victim := route("shop", "pay", 24*time.Hour, []string{"shop.example.com"}, rule("pay", 80, "/pay"))
	res := Convert(Input{Services: svcs, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: append(routes, victim)})
	// Counted per route and match this would be 30 × 64 × 16; it is 16.
	perRoute := map[policy.ObjectRef]int{}
	for name, owner := range res.RouteOwner {
		if strings.HasPrefix(name, "evil.") {
			perRoute[owner]++
		}
	}
	if len(perRoute) != 30 {
		t.Errorf("%d routes of the namespace served, want 30\n%s", len(perRoute), messages(res))
	}
	for owner, n := range perRoute {
		if n != 64 {
			t.Errorf("%v is served in part: %d of 64 matches", owner, n)
		}
	}
	if _, ok := res.RouteOwner["shop.pay.r0-m0"]; !ok {
		t.Error("the other namespace's route was crowded out")
	}
	if strings.Contains(messages(res), "quota") {
		t.Errorf("a quota was reported:\n%s", messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// Several namespaces sharing their backends among many routes: what the
// conversion lets through, the generator takes.
func TestManyNamespacesSharingBackends(t *testing.T) {
	svcs := maps.Clone(services)
	var routes []*gatewayv1.HTTPRoute
	for n := range 8 {
		ns := "t" + strconv.Itoa(n)
		var refs []gatewayv1.HTTPBackendRef
		for i := range envoycfg.MaxBackendsPerRoute {
			name := "b" + strconv.Itoa(i)
			k, v := svc(ns, name, "10.96."+strconv.Itoa(n+2)+"."+strconv.Itoa(i+1), 80)
			svcs[k] = v
			refs = append(refs, weighted(name, 80, 1))
		}
		for i := range 19 {
			var prefixes []string
			for j := range 64 {
				prefixes = append(prefixes, "/"+ns+"-"+strconv.Itoa(i)+"-"+strconv.Itoa(j))
			}
			rr := rule("b0", 80, prefixes...)
			rr.BackendRefs = refs
			routes = append(routes, route(ns, "r"+strconv.Itoa(i), time.Duration(n*100+i)*time.Second, nil, rr))
		}
	}
	res := Convert(Input{Services: svcs, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: routes})
	if strings.Contains(messages(res), "backend quota is used up") {
		t.Errorf("shared backends used up the quota:\n%s", messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// Each distinct backend is a cluster in every proxy; one namespace cannot
// bring in more than its share, however few endpoints each has. A backend
// already in use is not charged again.
func TestClusterQuotaPerNamespace(t *testing.T) {
	svcs := maps.Clone(services)
	var routes []*gatewayv1.HTTPRoute
	for i := range 150 {
		var refs []gatewayv1.HTTPBackendRef
		for j := range envoycfg.MaxBackendsPerRoute {
			name := "s" + strconv.Itoa(i) + "-" + strconv.Itoa(j)
			k, v := svc("evil", name, "10.97."+strconv.Itoa(i)+"."+strconv.Itoa(j+1), 80)
			svcs[k] = v
			refs = append(refs, weighted(name, 80, 1))
		}
		rr := rule("svc", 80, "/c"+strconv.Itoa(i))
		rr.BackendRefs = refs
		routes = append(routes, route("evil", "c"+strconv.Itoa(i), time.Duration(i)*time.Second, nil, rr))
	}
	// Reuses the first route's backends: nothing new to charge.
	reuse := rule("svc", 80, "/again")
	reuse.BackendRefs = routes[0].Spec.Rules[0].BackendRefs
	routes = append(routes, route("evil", "again", time.Hour, nil, reuse))
	victim := route("shop", "pay", 24*time.Hour, []string{"shop.example.com"}, rule("pay", 80, "/pay"))
	res := Convert(Input{Services: svcs, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: append(routes, victim)})
	served := 0
	for name := range res.RouteOwner {
		if strings.HasPrefix(name, "evil.c") {
			served++
		}
	}
	// 125 routes of 16 new backends make 2000.
	if served != 125 {
		t.Errorf("%d routes served, want 125", served)
	}
	for _, name := range []string{"evil.again.r0-m0", "shop.pay.r0-m0"} {
		if _, ok := res.RouteOwner[name]; !ok {
			t.Errorf("%s not served:\n%s", name, messages(res))
		}
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Errorf("generated gateway refused: %v", err)
	}
}

// "Answers 500" is said only of a route that is served: one left out for
// another rule must not tell its owner the path is still held. Its
// references are still judged: ResolvedRefs is written either way.
func TestInvalidBackendOnRouteLeftOut(t *testing.T) {
	bad := rule("nope", 80, "/x")
	unsupported := rule("svc", 80, "/y")
	unsupported.Filters = []gatewayv1.HTTPRouteFilter{{}}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, bad, unsupported)}})
	if len(res.RouteOwner) != 0 || res.UnresolvedRefs[policy.ObjectRef{Namespace: "shop", Name: "r"}] != "BackendNotFound" || strings.Contains(messages(res), "answers 500") ||
		!strings.Contains(messages(res), "rule 0: backend 0: Service nope does not exist") {
		t.Errorf("%v %v\n%s", res.RouteOwner, res.UnresolvedRefs, messages(res))
	}
}

// A backend of weight 0 is sent nothing, so its being invalid does not take
// the rule down, as with a canary written ahead of its Service; the status
// still says the reference is unresolved. With a weight, its share answers
// 500 and the valid backend serves the rest.
func TestInvalidBackendOfWeightZero(t *testing.T) {
	for _, w := range []int32{0, 10} {
		rr := rule("cart", 8080, "/")
		rr.BackendRefs = []gatewayv1.HTTPBackendRef{weighted("cart", 8080, 90), weighted("canary", 80, w)}
		res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rr)}})
		r := res.Gateway.Listeners[0].Routes[0]
		if got := res.UnresolvedRefs[policy.ObjectRef{Namespace: "shop", Name: "r"}]; got != "BackendNotFound" {
			t.Errorf("weight %d: reason %q", w, got)
		}
		if w == 0 {
			if r.NoBackend || len(r.Split) != 1 || r.Split[0].Weight != 90 || !strings.Contains(messages(res), "has weight 0 and is left out") {
				t.Errorf("weight 0: %+v\n%s", r, messages(res))
			}
		} else if r.NoBackend || len(r.Split) != 1 || r.Split[0].Weight != 90 || r.InvalidWeight != uint32(w) ||
			!strings.Contains(messages(res), "backend 1: Service canary does not exist; its share of the requests answers 500") {
			t.Errorf("weight %d: %+v\n%s", w, r, messages(res))
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Errorf("weight %d: generator refused: %v", w, err)
		}
	}
}
