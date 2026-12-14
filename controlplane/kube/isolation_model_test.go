package kube

import (
	"fmt"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// This file checks listener isolation against a model written separately
// from the implementation. For random Gateways and routes it asks, for a
// request to a given port and Host, which routes may answer according to the
// rule as stated, and compares that with the routes the generated Envoy
// configuration would actually consult. The model shares no code with the
// conversion: it restates the rule from scratch, so that a mistake has to be
// made twice to go unnoticed.

var (
	modelListenerHosts = []string{"", "", "*.example.com", "*.a.example.com", "a.example.com", "x.a.example.com",
		"*.x.a.example.com", "example.com", "*.com", "b.example.com", "*.b.example.com", "other.org"}
	modelRouteHosts   = modelListenerHosts[2:]
	modelRequestHosts = []string{"example.com", "a.example.com", "x.a.example.com", "y.a.example.com", "z.x.a.example.com",
		"b.example.com", "c.b.example.com", "q.example.com", "foo.com", "other.org", "sub.other.org", "deep.q.example.com", "com"}
)

// modelCovers: does a listener or route hostname pattern apply to a request
// host? An empty pattern applies to everything.
func modelCovers(pattern, host string) bool {
	if pattern == "" || pattern == host {
		return true
	}
	return strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1
}

func modelSpecificity(pattern string) int {
	switch {
	case pattern == "":
		return 0
	case strings.HasPrefix(pattern, "*."):
		return len(pattern)
	}
	return 1 << 20
}

func modelHostname(l gatewayv1.Listener) string {
	if l.Hostname == nil {
		return ""
	}
	return string(*l.Hostname)
}

func modelServed(l gatewayv1.Listener) bool {
	return l.Protocol == gatewayv1.HTTPProtocolType && l.TLS == nil
}

// modelAdmits restates listener admission for the three settings the
// generator below produces.
func modelAdmits(l gatewayv1.Listener, routeNamespace string, exposed map[string]bool) bool {
	switch *l.AllowedRoutes.Namespaces.From {
	case gatewayv1.NamespacesFromAll:
		return true
	case gatewayv1.NamespacesFromSame:
		return routeNamespace == "infra"
	case gatewayv1.NamespacesFromSelector:
		return exposed[routeNamespace]
	}
	return false
}

// modelExpected is the rule: the request's hostname belongs to the most
// specific listener on the port that covers it; if several are equally
// specific, or that listener is not served, or the port mixes HTTP and HTTPS
// listeners, nobody answers; otherwise exactly
// the routes that refer to that listener, are admitted by it, and name a
// hostname covering the request (or none) may answer.
func modelExpected(listeners []gatewayv1.Listener, routes []*gatewayv1.HTTPRoute, exposed map[string]bool, port int32, host string) []string {
	best, count := -1, 0
	var owner gatewayv1.Listener
	for _, l := range listeners {
		if l.Port != port || !modelCovers(modelHostname(l), host) {
			continue
		}
		switch s := modelSpecificity(modelHostname(l)); {
		case s > best:
			best, count, owner = s, 1, l
		case s == best:
			count++
		}
	}
	if count != 1 || !modelServed(owner) {
		return nil
	}
	// A port with both HTTP and HTTPS listeners serves neither.
	for _, l := range listeners {
		if l.Port == port && l.Protocol == gatewayv1.HTTPSProtocolType {
			return nil
		}
	}
	var out []string
	for _, r := range routes {
		refers := false
		for _, ref := range r.Spec.ParentRefs {
			refers = refers || (ref.SectionName == nil || *ref.SectionName == owner.Name) && (ref.Port == nil || *ref.Port == owner.Port)
		}
		if !refers || !modelAdmits(owner, r.Namespace, exposed) {
			continue
		}
		named := len(r.Spec.Hostnames) == 0
		for _, h := range r.Spec.Hostnames {
			named = named || modelCovers(string(h), host)
		}
		if named {
			out = append(out, r.Namespace+"."+r.Name+".r0-m0")
		}
	}
	slices.Sort(out)
	return out
}

// envoyConsults returns the routes of the virtual host Envoy picks for a
// Host: the exact domain, else the longest wildcard suffix, else "*".
func envoyConsults(virtualHosts map[string][]string, host string) []string {
	pick, found := "", false
	if _, ok := virtualHosts[host]; ok {
		pick, found = host, true
	} else {
		for d := range virtualHosts {
			if strings.HasPrefix(d, "*.") && modelCovers(d, host) && len(d) > len(pick) {
				pick, found = d, true
			}
		}
		if !found {
			_, found = virtualHosts["*"]
			pick = "*"
		}
	}
	if !found {
		return nil
	}
	out := slices.Clone(virtualHosts[pick])
	slices.Sort(out)
	return out
}

func TestListenerIsolationAgainstModel(t *testing.T) {
	iterations := 60000
	if testing.Short() {
		iterations = 3000
	}
	rng := rand.New(rand.NewSource(20261014))
	froms := []gatewayv1.FromNamespaces{gatewayv1.NamespacesFromAll, gatewayv1.NamespacesFromSame, gatewayv1.NamespacesFromSelector}
	namespaces := []string{"shop", "evil", "infra"}
	exposed := map[string]bool{"shop": true}
	labels := map[string]map[string]string{"shop": {"expose": "yes"}, "evil": {}, "infra": {}}
	ports := []int32{80, 80, 8080}

	for it := range iterations {
		var listeners []gatewayv1.Listener
		for i := range 1 + rng.Intn(5) {
			l := listener("l"+strconv.Itoa(i), ports[rng.Intn(len(ports))], froms[rng.Intn(len(froms))], modelListenerHosts[rng.Intn(len(modelListenerHosts))])
			if *l.AllowedRoutes.Namespaces.From == gatewayv1.NamespacesFromSelector {
				l.AllowedRoutes.Namespaces.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"expose": "yes"}}
			}
			switch rng.Intn(8) {
			case 0:
				l.Protocol = gatewayv1.HTTPSProtocolType
			case 1:
				l.TLS = &gatewayv1.ListenerTLSConfig{}
			}
			listeners = append(listeners, l)
		}
		var routes []*gatewayv1.HTTPRoute
		for i := range 1 + rng.Intn(4) {
			var hosts []string
			for range rng.Intn(4) {
				hosts = append(hosts, modelRouteHosts[rng.Intn(len(modelRouteHosts))])
			}
			// Distinct prefixes: conflicts between routes are a separate
			// rule with tests of its own.
			r := route(namespaces[rng.Intn(len(namespaces))], "r"+strconv.Itoa(i), time.Duration(i)*time.Second, hosts, rule("svc", 80, "/r"+strconv.Itoa(i)))
			r.Spec.ParentRefs = nil
			for range 1 + rng.Intn(2) {
				ref := gatewayv1.ParentReference{Namespace: ptr(gatewayv1.Namespace("infra")), Name: "edge"}
				switch rng.Intn(4) {
				case 0:
					ref.SectionName = ptr(gatewayv1.SectionName("l" + strconv.Itoa(rng.Intn(len(listeners)))))
				case 1:
					ref.Port = ptr(ports[rng.Intn(len(ports))])
				}
				r.Spec.ParentRefs = append(r.Spec.ParentRefs, ref)
			}
			routes = append(routes, r)
		}

		res := Convert(Input{Services: services, Gateway: gateway(listeners...), Routes: routes, NamespaceLabels: labels})
		describe := func() string {
			var b strings.Builder
			for _, l := range listeners {
				fmt.Fprintf(&b, "  listener %s port %d host %q from %s served %v\n", l.Name, l.Port, modelHostname(l), *l.AllowedRoutes.Namespaces.From, modelServed(l))
			}
			for _, r := range routes {
				fmt.Fprintf(&b, "  route %s/%s hosts %v parents", r.Namespace, r.Name, r.Spec.Hostnames)
				for _, ref := range r.Spec.ParentRefs {
					switch {
					case ref.SectionName != nil:
						fmt.Fprintf(&b, " section=%s", *ref.SectionName)
					case ref.Port != nil:
						fmt.Fprintf(&b, " port=%d", *ref.Port)
					default:
						b.WriteString(" all")
					}
				}
				b.WriteString("\n")
			}
			return b.String() + messages(res)
		}

		generated := map[int32]map[string][]string{}
		if len(res.Gateway.Listeners) > 0 {
			out, err := generateStatic(res.Gateway)
			if err != nil {
				t.Fatalf("case %d: the generator refused the gateway: %v\n%s", it, err, describe())
			}
			for _, l := range out.Listeners {
				hcm := &hcmv3.HttpConnectionManager{}
				if err := l.FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
					t.Fatal(err)
				}
				vhs := map[string][]string{}
				for _, vh := range hcm.GetRouteConfig().VirtualHosts {
					vhs[vh.Name] = []string{}
					for _, r := range vh.Routes {
						if strings.HasPrefix(r.Name, "mxwaf-guard-") {
							continue
						}
						vhs[vh.Name] = append(vhs[vh.Name], r.Name)
					}
				}
				generated[int32(l.Address.GetSocketAddress().GetPortValue())] = vhs
			}
		}

		for _, port := range []int32{80, 8080} {
			for _, host := range modelRequestHosts {
				want := modelExpected(listeners, routes, exposed, port, host)
				got := envoyConsults(generated[port], host)
				if !slices.Equal(got, want) {
					t.Fatalf("case %d, port %d, Host %s: Envoy would consult %v, the rule says %v\n%s", it, port, host, got, want, describe())
				}
			}
		}
	}
}
