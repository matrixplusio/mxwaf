package kube

import (
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// generateStatic is the generator's output with route tables and endpoints
// inlined, for tests that read routes through the listener.
func generateStatic(g envoycfg.Gateway) (*envoycfg.Resources, error) {
	res, err := envoycfg.Generate(g)
	if err != nil {
		return nil, err
	}
	return res.Static()
}

type sliceEndpoint struct {
	addr              string
	ready, terminated *bool
}

func ready(addr string) sliceEndpoint { return sliceEndpoint{addr: addr} }

func slice(ns, service, name string, family discoveryv1.AddressType, ports map[string]int32, eps ...sliceEndpoint) discoveryv1.EndpointSlice {
	s := discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: map[string]string{
			discoveryv1.LabelServiceName: service, discoveryv1.LabelManagedBy: EndpointSliceController,
		}},
		AddressType: family,
	}
	for n, p := range ports {
		s.Ports = append(s.Ports, discoveryv1.EndpointPort{Name: ptr(n), Port: ptr(p), Protocol: ptr(corev1.ProtocolTCP)})
	}
	for _, e := range eps {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{e.addr}, Conditions: discoveryv1.EndpointConditions{Ready: e.ready, Terminating: e.terminated}})
	}
	return s
}

func endpointsOf(b envoycfg.Backend) []string {
	var out []string
	for _, e := range b.Endpoints {
		out = append(out, e.Host+":"+strconv.Itoa(int(e.Port)))
	}
	return out
}

// Which slices and endpoints count: the endpointslice controller's, ready and
// not terminating, of an address family, and of the slice's own namespace.
func TestEndpointSliceFiltering(t *testing.T) {
	http := map[string]int32{"http": 8080}
	handWritten := slice("shop", "cart", "hand", discoveryv1.AddressTypeIPv4, http, ready("10.0.0.66"))
	handWritten.Labels[discoveryv1.LabelManagedBy] = "someone"
	mirrored := slice("shop", "cart", "mirror", discoveryv1.AddressTypeIPv4, http, ready("10.0.0.67"))
	mirrored.Labels[discoveryv1.LabelManagedBy] = "endpointslicemirroring-controller.k8s.io"
	items := []discoveryv1.EndpointSlice{
		slice("shop", "cart", "a", discoveryv1.AddressTypeIPv4, http,
			ready("10.0.0.1"),
			sliceEndpoint{addr: "10.0.0.2", ready: ptr(true)},
			sliceEndpoint{addr: "10.0.0.3", ready: ptr(false)},
			sliceEndpoint{addr: "10.0.0.4", ready: ptr(false), terminated: ptr(true)},
			sliceEndpoint{addr: "10.0.0.5", ready: ptr(true), terminated: ptr(true)}),
		slice("shop", "cart", "fqdn", discoveryv1.AddressTypeFQDN, http, ready("cart.example.com")),
		handWritten, mirrored,
		// Same Service name in another namespace: not cart's.
		slice("evil", "cart", "x", discoveryv1.AddressTypeIPv4, http, ready("10.9.9.9")),
	}
	got := Endpoints(items, nil, false)
	cart := got[policy.ObjectRef{Namespace: "shop", Name: "cart"}]
	var addrs []string
	for _, g := range cart.Groups {
		addrs = append(addrs, g.Addresses...)
	}
	if strings.Join(addrs, ",") != "10.0.0.1,10.0.0.2" || cart.Ignored != 2 {
		t.Errorf("cart: %v, %d ignored", addrs, cart.Ignored)
	}
	if evil := got[policy.ObjectRef{Namespace: "evil", Name: "cart"}]; len(evil.Groups) != 1 || evil.Groups[0].Addresses[0] != "10.9.9.9" {
		t.Errorf("evil: %+v", evil)
	}
	// Allowed by the installation, hand-written slices count.
	all := Endpoints(items, nil, true)[policy.ObjectRef{Namespace: "shop", Name: "cart"}]
	if all.Ignored != 0 || len(all.Groups) != 3 {
		t.Errorf("unmanaged allowed: %+v", all)
	}
}

// A dual-stack Service's pods are taken in its primary family only, so each
// is one endpoint; without a family known, both are taken.
func TestDualStackTakesThePrimaryFamily(t *testing.T) {
	http := map[string]int32{"": 8080}
	items := []discoveryv1.EndpointSlice{
		slice("shop", "cart", "v4", discoveryv1.AddressTypeIPv4, http, ready("10.0.0.1")),
		slice("shop", "cart", "v6", discoveryv1.AddressTypeIPv6, http, ready("fd00::1")),
	}
	ref := policy.ObjectRef{Namespace: "shop", Name: "cart"}
	svc := Service{Selector: true, Ports: []int32{80}}
	for family, want := range map[corev1.IPFamily]string{corev1.IPv6Protocol: "fd00::1:8080", corev1.IPv4Protocol: "10.0.0.1:8080", "": "10.0.0.1:8080,fd00::1:8080"} {
		fams := map[policy.ObjectRef]corev1.IPFamily{ref: family}
		eps, _ := discoveredBackend("cart", svc, Endpoints(items, fams, false)[ref], 80, ExternalBackends{})
		if got := strings.Join(endpointsOf(envoycfg.Backend{Endpoints: eps}), ","); got != want {
			t.Errorf("%q: %s, want %s", family, got, want)
		}
	}
}

// The Service port leads to its name, and the name to each slice's port: Pods
// behind a named targetPort may listen on different numbers.
func TestNamedTargetPorts(t *testing.T) {
	items := []discoveryv1.EndpointSlice{
		slice("shop", "cart", "old", discoveryv1.AddressTypeIPv4, map[string]int32{"web": 8080, "metrics": 9090}, ready("10.0.0.1")),
		slice("shop", "cart", "new", discoveryv1.AddressTypeIPv4, map[string]int32{"web": 8081}, ready("10.0.0.2")),
	}
	svc := Service{Selector: true, ClusterIP: "10.96.0.10", Ports: []int32{80, 9090}, PortNames: map[int32]string{80: "web", 9090: "metrics"}}
	ref := policy.ObjectRef{Namespace: "shop", Name: "cart"}
	in := Input{
		Services:  map[policy.ObjectRef]Service{ref: svc},
		Endpoints: Endpoints(items, nil, false),
		Gateway:   gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:    []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("cart", 80, "/"), rule("cart", 9090, "/metrics"))},
	}
	res := Convert(in)
	byName := map[string]envoycfg.Backend{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		byName[r.Backend.Name] = r.Backend
	}
	if got := endpointsOf(byName["shop.cart.80"]); strings.Join(got, ",") != "10.0.0.1:8080,10.0.0.2:8081" || !byName["shop.cart.80"].Discovered {
		t.Errorf("web: %v\n%s", got, messages(res))
	}
	if got := endpointsOf(byName["shop.cart.9090"]); strings.Join(got, ",") != "10.0.0.1:9090" {
		t.Errorf("metrics: %v", got)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatal(err)
	}
}

// Ready endpoints of a Service with none, or a headless one, are a backend
// all the same; no endpoints answer 503 rather than taking the route down.
// Addresses no backend may have are left out, and said so.
func TestDiscoveredBackendEdges(t *testing.T) {
	svcs := map[policy.ObjectRef]Service{
		{Namespace: "shop", Name: "cart"}:     {Selector: true, ClusterIP: "10.96.0.10", Ports: []int32{80}},
		{Namespace: "shop", Name: "headless"}: {Selector: true, ClusterIP: "None", Ports: []int32{80}},
		{Namespace: "shop", Name: "alias"}:    {ExternalName: true, Ports: []int32{80}},
	}
	items := []discoveryv1.EndpointSlice{
		slice("shop", "headless", "h", discoveryv1.AddressTypeIPv4, map[string]int32{"": 80}, ready("10.0.0.7"), ready("169.254.169.254"), ready("127.0.0.1"), ready("100.100.100.200")),
	}
	in := Input{
		Services: svcs, Endpoints: Endpoints(items, nil, false),
		Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil,
			rule("cart", 80, "/cart"), rule("headless", 80, "/headless"), rule("alias", 80, "/alias"))},
	}
	res := Convert(in)
	backends := map[string]envoycfg.Route{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		backends[r.PathPrefix] = r
	}
	if r := backends["/cart"]; r.NoBackend || !r.Backend.Discovered || len(r.Backend.Endpoints) != 0 {
		t.Errorf("no endpoints: %+v", r)
	}
	if r := backends["/headless"]; strings.Join(endpointsOf(r.Backend), ",") != "10.0.0.7:80" {
		t.Errorf("headless: %+v\n%s", r, messages(res))
	}
	if !strings.Contains(messages(res), "3 endpoint addresses are not allowed as backends (never allowed, or not private and not in the class's externalBackends.cidrs) and are left out") {
		t.Errorf("left out silently:\n%s", messages(res))
	}
	if r := backends["/alias"]; !r.NoBackend {
		t.Errorf("ExternalName served: %+v", r)
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatal(err)
	}

	// Hand-written slices are ignored, and the owner is told.
	hand := slice("shop", "cart", "hand", discoveryv1.AddressTypeIPv4, map[string]int32{"": 80}, ready("10.1.2.3"))
	hand.Labels[discoveryv1.LabelManagedBy] = "me"
	in.Endpoints = Endpoints([]discoveryv1.EndpointSlice{hand}, nil, false)
	res = Convert(in)
	if !strings.Contains(messages(res), "Service cart: 1 EndpointSlices not managed by endpointslice-controller.k8s.io are ignored") {
		t.Errorf("not said:\n%s", messages(res))
	}
}

// The managed-by label can be forged by anyone who may create EndpointSlices:
// the slices of a Service without a selector, which the controller never
// makes, are not used whatever their labels, unless the installation allows
// unmanaged slices.
func TestSelectorlessServicesTakeNoSlices(t *testing.T) {
	ref := policy.ObjectRef{Namespace: "shop", Name: "own"}
	forged := slice("shop", "own", "forged", discoveryv1.AddressTypeIPv4, map[string]int32{"": 80}, ready("10.200.0.1"))
	in := Input{
		Services:  map[policy.ObjectRef]Service{ref: {ClusterIP: "10.96.0.99", Ports: []int32{80}}},
		Endpoints: Endpoints([]discoveryv1.EndpointSlice{forged}, nil, false),
		Gateway:   gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:    []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("own", 80, "/"))},
	}
	res := Convert(in)
	r := res.Gateway.Listeners[0].Routes[0]
	if r.NoBackend || len(r.Backend.Endpoints) != 0 || !strings.Contains(messages(res), "Service own has no selector") {
		t.Errorf("forged slice used: %+v\n%s", r.Backend, messages(res))
	}
	in.UnmanagedEndpointSlices = true
	in.Endpoints = Endpoints([]discoveryv1.EndpointSlice{forged}, nil, true)
	if got := Convert(in).Gateway.Listeners[0].Routes[0].Backend; strings.Join(endpointsOf(got), ",") != "10.200.0.1:80" {
		t.Errorf("allowed: %+v", got)
	}
}

func manyEndpoints(n int, base string) []sliceEndpoint {
	start := netip.MustParseAddr(base)
	out := make([]sliceEndpoint, n)
	a := start
	for i := range out {
		out[i] = ready(a.String())
		a = a.Next()
	}
	return out
}

// Past the limit on one backend's endpoints the first by address are used,
// whatever order the slices came in, and the route stays served.
func TestEndpointsPerBackendAreCapped(t *testing.T) {
	eps := manyEndpoints(envoycfg.MaxEndpointsPerBackend+100, "10.2.0.0")
	// Reversed, and split over two slices.
	for i, j := 0, len(eps)-1; i < j; i, j = i+1, j-1 {
		eps[i], eps[j] = eps[j], eps[i]
	}
	items := []discoveryv1.EndpointSlice{
		slice("shop", "cart", "a", discoveryv1.AddressTypeIPv4, map[string]int32{"": 8080}, eps[:600]...),
		slice("shop", "cart", "b", discoveryv1.AddressTypeIPv4, map[string]int32{"": 8080}, eps[600:]...),
	}
	in := Input{
		Services:  map[policy.ObjectRef]Service{{Namespace: "shop", Name: "cart"}: {Selector: true, ClusterIP: "10.96.0.10", Ports: []int32{80}}},
		Endpoints: Endpoints(items, nil, false),
		Gateway:   gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes:    []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("cart", 80, "/"))},
	}
	res := Convert(in)
	if len(res.Gateway.Listeners) != 1 || len(res.Gateway.Listeners[0].Routes) != 1 {
		t.Fatalf("not served:\n%s", messages(res))
	}
	b := res.Gateway.Listeners[0].Routes[0].Backend
	if len(b.Endpoints) != envoycfg.MaxEndpointsPerBackend || b.Endpoints[0].Host != "10.2.0.0" || b.Endpoints[len(b.Endpoints)-1].Host != "10.2.3.255" {
		t.Errorf("%d endpoints, %v to %v", len(b.Endpoints), b.Endpoints[0], b.Endpoints[len(b.Endpoints)-1])
	}
	if !strings.Contains(messages(res), "has 1124 ready endpoints on port 80; the first 1024 by address are used") {
		t.Errorf("not said:\n%s", messages(res))
	}
	// Another order gives the same backend.
	items[0], items[1] = items[1], items[0]
	in.Endpoints = Endpoints(items, nil, false)
	if again := Convert(in).Gateway.Listeners[0].Routes[0].Backend; strings.Join(endpointsOf(again), ",") != strings.Join(endpointsOf(b), ",") {
		t.Error("the order of the slices changed what is used")
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Fatal(err)
	}
}

// The namespace's share of a gateway's endpoints counts real endpoints, each
// backend once. Pods growing past it never take a route away: every route
// stays served, the backends charged last are cut to what is left, said so,
// and another namespace is untouched.
func TestScalingPastTheEndpointQuotaKeepsRoutesServed(t *testing.T) {
	build := func(perBackend int) (Input, int) {
		svcs := maps.Clone(services)
		var items []discoveryv1.EndpointSlice
		var routes []*gatewayv1.HTTPRoute
		for i := range 20 {
			name := "big" + strconv.Itoa(i)
			k, v := svc("evil", name, "10.96.2."+strconv.Itoa(i+1), 80)
			svcs[k] = v
			items = append(items, slice("evil", name, name, discoveryv1.AddressTypeIPv4, map[string]int32{"": 80},
				manyEndpoints(perBackend, "10."+strconv.Itoa(10+i)+".0.0")...))
			// Two routes and two matches on each backend: still charged once.
			routes = append(routes, route("evil", name, time.Duration(i)*time.Second, nil, rule(name, 80, "/"+name, "/"+name+"-b")),
				route("evil", name+"-again", time.Duration(i)*time.Second+time.Millisecond, nil, rule(name, 80, "/"+name+"-c")))
		}
		items = append(items, slice("shop", "pay", "pay", discoveryv1.AddressTypeIPv4, map[string]int32{"": 80}, ready("10.3.0.1")))
		victim := route("shop", "pay", 24*time.Hour, []string{"shop.example.com"}, rule("pay", 80, "/pay"))
		return Input{Services: svcs, Endpoints: Endpoints(items, nil, false),
			Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: append(routes, victim)}, len(routes)
	}
	for _, perBackend := range []int{900, envoycfg.MaxEndpointsPerBackend} {
		in, want := build(perBackend)
		res := Convert(in)
		served := map[policy.ObjectRef]bool{}
		total := map[string]int{}
		for _, r := range res.Gateway.Listeners[0].Routes {
			if owner := res.RouteOwner[r.Name]; owner.Namespace == "evil" {
				served[owner] = true
				total[r.Backend.Name] = len(r.Backend.Endpoints)
			}
		}
		if len(served) != want {
			t.Errorf("%d per backend: %d of %d routes served\n%s", perBackend, len(served), want, messages(res))
		}
		sum := 0
		for _, n := range total {
			sum += n
		}
		if _, ok := res.RouteOwner["shop.pay.r0-m0"]; !ok {
			t.Error("the other namespace's route was crowded out")
		}
		if _, err := envoycfg.Generate(res.Gateway); err != nil {
			t.Fatal(err)
		}
		switch perBackend {
		case 900: // 18,000: within the quota.
			if sum != 18000 || res.EndpointsCut != 0 {
				t.Errorf("900: %d endpoints, %d cut", sum, res.EndpointsCut)
			}
		default: // 20,480: the newest backend is cut to what is left.
			if sum != 20000 || res.EndpointsCut != 1 || total["evil.big19.80"] != 20000-19*1024 {
				t.Errorf("1024: %d endpoints, %d cut, big19 %d", sum, res.EndpointsCut, total["evil.big19.80"])
			}
			if !strings.Contains(messages(res), "backend evil.big19.80 has 1024 endpoints but the gateway's or the namespace's endpoint quota leaves 544; those are used") {
				t.Errorf("the cut is not reported:\n%s", messages(res))
			}
		}
	}
}

// With the clusterIP setting (no endpoints given) a backend is the Service's
// cluster IP, as before: headless Services are refused, and the endpoint
// count of a backend is one.
func TestClusterIPBackendsAsBefore(t *testing.T) {
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")),
		Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rule("cart", 8080, "/"), rule("headless", 80, "/h"))}})
	var cart, headless envoycfg.Route
	for _, r := range res.Gateway.Listeners[0].Routes {
		if r.PathPrefix == "/" {
			cart = r
		} else {
			headless = r
		}
	}
	if cart.Backend.Discovered || strings.Join(endpointsOf(cart.Backend), ",") != "10.96.0.10:8080" {
		t.Errorf("cart: %+v", cart.Backend)
	}
	if !headless.NoBackend || !strings.Contains(messages(res), "headless Services are not supported") {
		t.Errorf("headless: %+v\n%s", headless, messages(res))
	}
}
