package mgmtapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// The routes the API writes are the add-application wizard's: one Gateway,
// hostnames, path matches and Services of the route's own namespace. What
// else a route can do (filters, other namespaces' backends, external ones,
// timeouts) stays with kubectl, so that the API, which writes as the control
// plane for the UI's accounts, is no wider than the wizard. The one filter
// is the wizard's "HTTP to HTTPS" route: a single rule that answers with a
// 301 to https and nothing else, on an HTTP listener (guardRoute). The fields with
// a default the API server fills in take only that default, so a route
// written here reads back as one the API can replace.
type wizardRoute struct {
	ParentRefs []wizardParent `json:"parentRefs"`
	Hostnames  []string       `json:"hostnames,omitempty"`
	Rules      []wizardRule   `json:"rules"`
}

type wizardParent struct {
	Group       *string `json:"group,omitempty"`
	Kind        *string `json:"kind,omitempty"`
	Namespace   *string `json:"namespace,omitempty"`
	Name        string  `json:"name"`
	SectionName *string `json:"sectionName,omitempty"`
	Port        *int32  `json:"port,omitempty"`
}

type wizardRule struct {
	Matches     []wizardMatch   `json:"matches,omitempty"`
	Filters     []wizardFilter  `json:"filters,omitempty"`
	BackendRefs []wizardBackend `json:"backendRefs,omitempty"`
}

// wizardFilter is a RequestRedirect that changes the scheme to https and
// nothing else: the host and path stay the request's, already checked by
// the guards (mxwaf-guard-bad-authority), so it sends nobody elsewhere.
type wizardFilter struct {
	Type            string          `json:"type"`
	RequestRedirect *wizardRedirect `json:"requestRedirect,omitempty"`
}

type wizardRedirect struct {
	Scheme     *string `json:"scheme,omitempty"`
	StatusCode *int    `json:"statusCode,omitempty"`
}

// redirects: the route is the wizard's HTTP-to-HTTPS one (its rules all
// filters, wizardProblems saying whether they are right).
func (rt wizardRoute) redirects() bool {
	for _, r := range rt.Rules {
		if len(r.Filters) > 0 {
			return true
		}
	}
	return false
}

type wizardMatch struct {
	Path *wizardPath `json:"path,omitempty"`
}

type wizardPath struct {
	Type  *string `json:"type,omitempty"`
	Value *string `json:"value,omitempty"`
}

type wizardBackend struct {
	Group  *string `json:"group,omitempty"`
	Kind   *string `json:"kind,omitempty"`
	Name   string  `json:"name"`
	Port   *int32  `json:"port,omitempty"`
	Weight *int32  `json:"weight,omitempty"`
}

const (
	maxWizardHostnames = 16
	maxWizardRules     = 16
	maxWizardMatches   = 8
	maxWizardBackends  = 4
)

// routeHostname is a Gateway API hostname: a DNS name, perhaps with a
// leading wildcard label, never an address.
var routeHostname = regexp.MustCompile(`^(\*\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)+$`)

func wizardProblems(rt wizardRoute) []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	if len(rt.ParentRefs) != 1 {
		add("parentRefs: exactly one Gateway")
	}
	for _, p := range rt.ParentRefs {
		if p.Group != nil && *p.Group != gatewayGroup || p.Kind != nil && *p.Kind != "Gateway" {
			add("parentRefs: only a Gateway")
		}
		if p.Namespace != nil && (len(*p.Namespace) > 63 || !dnsLabel.MatchString(*p.Namespace)) {
			add("parentRefs: namespace is not a valid name")
		}
		if len(p.Name) > 253 || !objectName.MatchString(p.Name) {
			add("parentRefs: name is not a valid name")
		}
		if p.SectionName != nil && (len(*p.SectionName) > 253 || !objectName.MatchString(*p.SectionName)) {
			add("parentRefs: sectionName is not a valid name")
		}
		if p.Port != nil && (*p.Port < 1 || *p.Port > 65535) {
			add("parentRefs: port is 1 to 65535")
		}
	}
	if len(rt.Hostnames) > maxWizardHostnames {
		add("hostnames: at most %d", maxWizardHostnames)
	}
	seen := map[string]bool{}
	for _, h := range rt.Hostnames {
		// The pattern takes an IPv4 address too; the Gateway API does not.
		if _, err := netip.ParseAddr(h); err == nil || len(h) > 253 || !routeHostname.MatchString(h) {
			add("hostnames: %q is not a hostname", truncate(h, 64))
		}
		if seen[h] {
			add("hostnames: %q is listed twice", truncate(h, 64))
		}
		seen[h] = true
	}
	if len(rt.Rules) < 1 || len(rt.Rules) > maxWizardRules {
		add("rules: 1 to %d", maxWizardRules)
	}
	if rt.redirects() {
		return append(out, redirectProblems(rt)...)
	}
	for i, rule := range rt.Rules {
		if len(rule.Matches) > maxWizardMatches {
			add("rules[%d].matches: at most %d", i, maxWizardMatches)
		}
		for _, m := range rule.Matches {
			if m.Path == nil {
				continue
			}
			if m.Path.Type != nil && *m.Path.Type != string(gatewayv1.PathMatchPathPrefix) && *m.Path.Type != string(gatewayv1.PathMatchExact) {
				add("rules[%d].matches: path type is PathPrefix or Exact", i)
			}
			if v := m.Path.Value; v != nil && (len(*v) > 1024 || !strings.HasPrefix(*v, "/") || strings.ContainsAny(*v, "?#%\\ \t\r\n") || strings.Contains(*v, "//")) {
				add("rules[%d].matches: path is an absolute path of up to 1024 characters without ?, #, %%, \\, spaces or //", i)
			}
		}
		if len(rule.BackendRefs) < 1 || len(rule.BackendRefs) > maxWizardBackends {
			add("rules[%d].backendRefs: 1 to %d Services", i, maxWizardBackends)
		}
		for _, b := range rule.BackendRefs {
			// A Service of the route's own namespace, as the API server
			// defaults group and kind; anything else takes kubectl.
			if b.Group != nil && *b.Group != "" || b.Kind != nil && *b.Kind != "Service" {
				add("rules[%d].backendRefs: only a Service", i)
			}
			if len(b.Name) > 63 || !dnsLabel.MatchString(b.Name) {
				add("rules[%d].backendRefs: name is not a Service name", i)
			}
			if b.Port == nil || *b.Port < 1 || *b.Port > 65535 {
				add("rules[%d].backendRefs: port is required, 1 to 65535", i)
			}
			if b.Weight != nil && (*b.Weight < 0 || *b.Weight > 1000000) {
				add("rules[%d].backendRefs: weight is 0 to 1000000", i)
			}
		}
	}
	return out
}

// redirectProblems: one rule for every path (as the API server defaults
// none), one RequestRedirect to https with 301, no backends; named
// hostnames, so it takes no other site's plain requests; a listener named,
// so that the guard can tell it is HTTP.
func redirectProblems(rt wizardRoute) []string {
	var out []string
	add := func(s string) { out = append(out, s) }
	if len(rt.Rules) != 1 {
		add("rules: a redirect to HTTPS is one rule")
		return out
	}
	r := rt.Rules[0]
	if len(r.BackendRefs) > 0 {
		add("rules[0]: a redirect to HTTPS has no backendRefs")
	}
	if len(r.Matches) > 1 || len(r.Matches) == 1 && !everyPath(r.Matches[0]) {
		add("rules[0].matches: a redirect to HTTPS takes every path (PathPrefix /)")
	}
	if len(r.Filters) != 1 || r.Filters[0].Type != "RequestRedirect" || r.Filters[0].RequestRedirect == nil {
		add("rules[0].filters: one RequestRedirect")
	} else if d := r.Filters[0].RequestRedirect; d.Scheme == nil || *d.Scheme != "https" || d.StatusCode == nil || *d.StatusCode != 301 {
		add("rules[0].filters: the redirect is scheme https, statusCode 301")
	}
	if len(rt.Hostnames) == 0 {
		add("hostnames: a redirect to HTTPS names its hostnames")
	}
	for _, p := range rt.ParentRefs {
		if p.SectionName == nil || p.Port != nil {
			add("parentRefs: a redirect to HTTPS names its HTTP listener (sectionName), without port")
		}
	}
	return out
}

func everyPath(m wizardMatch) bool {
	return m.Path != nil && (m.Path.Type == nil || *m.Path.Type == string(gatewayv1.PathMatchPathPrefix)) && m.Path.Value != nil && *m.Path.Value == "/"
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// reach is what decides which traffic a route takes and where it goes: its
// Gateways and listeners (defaults spelled out), hostnames, matches and
// backends. A change in any
// of them may move traffic from a better protected route, or off one.
func reach(rt wizardRoute, ns string) string {
	type parent struct {
		NS, Name, Section string
		Port              int32
	}
	var ps []parent
	for _, p := range rt.ParentRefs {
		q := parent{NS: ns, Name: p.Name}
		if p.Namespace != nil {
			q.NS = *p.Namespace
		}
		if p.SectionName != nil {
			q.Section = *p.SectionName
		}
		if p.Port != nil {
			q.Port = *p.Port
		}
		ps = append(ps, q)
	}
	var matches [][]wizardMatch
	// Services by name and port; defaults and weights do not change where
	// traffic may go.
	var backends [][]string
	for _, r := range rt.Rules {
		matches = append(matches, r.Matches)
		var bs []string
		for _, b := range r.BackendRefs {
			port := int32(0)
			if b.Port != nil {
				port = *b.Port
			}
			bs = append(bs, fmt.Sprintf("%s:%d", b.Name, port))
		}
		backends = append(backends, bs)
	}
	out, _ := json.Marshal([]any{ps, rt.Hostnames, matches, backends})
	return string(out)
}

// guardRoute refuses a route that would share traffic with another one,
// which the wizard cannot weigh: the other may be held by an AuthPolicy or
// by route-level WAF and access policies the new one does not inherit, or
// belong to another tenant. Other routes are HTTPRoutes and GRPCRoutes of
// every namespace. Refused: hostnames overlapping those of a route on the
// same Gateway; a backend Service whose Pods another route already serves,
// through that Service or another (samePods), through a ReferenceGrant too;
// a create whose name policies already target with
// settings of their own (left over, they would apply unseen). For accounts
// also: a Gateway in a namespace the account does not see, and the
// cluster's own kube-* namespaces. A redirect to HTTPS goes on an HTTP
// listener of a Gateway that has an HTTPS one on 443; it and a route of
// the same namespace on another port of that Gateway take different
// connections, so their hostnames may be the same (the HTTPS route and its
// redirect), and only such routes that may take the redirect's port count
// against it (portApart). Another namespace's routes count on the whole
// Gateway, as for any route.
func guardRoute(r *http.Request, g guardContext, ns, name string, spec []byte) (int, string) {
	rd := g.rd
	var rt wizardRoute
	if json.Unmarshal(spec, &rt) != nil || len(rt.ParentRefs) != 1 {
		return http.StatusBadRequest, "the spec does not read"
	}
	gwNS, gwName := ns, rt.ParentRefs[0].Name
	if rt.ParentRefs[0].Namespace != nil {
		gwNS = *rt.ParentRefs[0].Namespace
	}
	if acct, ok := accountOf(r); ok {
		// The cluster's own and the control plane's: their Services (the
		// challenge service among them) trust what only their own routes set.
		for _, n := range []string{ns, gwNS} {
			if strings.HasPrefix(n, "kube-") || g.ownNamespace != "" && n == g.ownNamespace {
				return http.StatusForbidden, "accounts do not add routes in or to the cluster's kube-* namespaces or the control plane's"
			}
		}
		if !acct.Sees(gwNS) {
			return http.StatusForbidden, "the Gateway is in a namespace this account does not see"
		}
	}
	// The Gateway, read when a redirect is in play; nil when it cannot be,
	// which counts every route of it against every other, as before.
	var gw *gatewayv1.Gateway
	gwRead := false
	readGateway := func() *gatewayv1.Gateway {
		if !gwRead {
			gwRead = true
			var g gatewayv1.Gateway
			if rd.Get(r.Context(), client.ObjectKey{Namespace: gwNS, Name: gwName}, &g) == nil {
				gw = &g
			}
		}
		return gw
	}
	if rt.redirects() {
		// One answer for every way it fails, so that a caller learns
		// nothing of a Gateway's listeners it may not read (review L-1).
		// The redirect names no port, so it goes to 443 (review M-1).
		g := readGateway()
		l := listenerNamed(g, rt.ParentRefs[0].SectionName)
		if l == nil || l.Protocol != gatewayv1.HTTPProtocolType || !slices.ContainsFunc(g.Spec.Listeners, func(l gatewayv1.Listener) bool {
			return l.Protocol == gatewayv1.HTTPSProtocolType && l.Port == 443
		}) {
			return http.StatusConflict, "a redirect to HTTPS goes on an HTTP listener of a Gateway with an HTTPS listener on port 443"
		}
	}
	others, err := otherRoutes(r, rd)
	if err != nil {
		return http.StatusServiceUnavailable, "the other routes could not be read; nothing was written"
	}
	services := map[string]bool{}
	for _, rule := range rt.Rules {
		for _, b := range rule.BackendRefs {
			services[ns+"/"+b.Name] = true
		}
	}
	pods := &podReader{ctx: r.Context(), rd: rd, slices: g.slices, seen: map[string]backendPods{}}
	mine := map[string]backendPods{}
	for svc := range services {
		b, err := pods.read(svc)
		if err != nil {
			return http.StatusServiceUnavailable, "the backend Services could not be read; nothing was written"
		}
		if _, isAcct := accountOf(r); isAcct {
			// Unseen, its Pods cannot be compared; an ExternalName one can
			// name a protected Service's in-cluster address.
			if !b.found {
				return http.StatusConflict, "the backend Service does not exist; create it first"
			}
			if b.external {
				return http.StatusForbidden, "accounts do not route to ExternalName Services"
			}
		}
		mine[svc] = b
	}
	if g.op == opReplace {
		// A Service let go here could be picked up by a new route without
		// this one's protection; moving backends takes kubectl.
		var stored gatewayv1.HTTPRoute
		if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &stored); err != nil {
			return http.StatusConflict, "the route is not yet known here; read it again"
		}
		had := map[string]bool{}
		for _, rule := range stored.Spec.Rules {
			for _, b := range rule.BackendRefs {
				svc := kube.ServiceOf(ns, b.BackendObjectReference)
				had[svc.Namespace+"/"+svc.Name] = true
			}
		}
		if !maps.Equal(had, services) {
			return http.StatusConflict, "the wizard does not change a route's backend Services; use kubectl"
		}
	}
	for _, o := range others {
		if o.kind == "HTTPRoute" && o.ns == ns && o.name == name {
			continue
		}
		// A redirect has no Services to share (review L-2).
		for _, svc := range o.services {
			if len(services) == 0 {
				break
			}
			shared := services[svc]
			if !shared {
				theirs, err := pods.read(svc)
				if err != nil {
					return http.StatusServiceUnavailable, "the backend Services could not be read; nothing was written"
				}
				for _, b := range mine {
					if samePods(b, theirs) {
						shared = true
						break
					}
				}
			}
			if shared {
				if o.ns == ns {
					return http.StatusConflict, fmt.Sprintf("the Service's Pods are already served by %s %s, whose protection (authentication, route policies) a second route would not have; change that route instead", o.kind, o.name)
				}
				return http.StatusConflict, "the Service's Pods are already served by a route of another namespace; a second route would not have its protection"
			}
		}
		if !o.attachedTo(gwNS, gwName) {
			continue
		}
		// Only the namespace's own routes stand apart by port: another
		// tenant's HTTPS-only name is not to be taken on port 80, nor its
		// redirect's users caught on 443 (review H-1, H-2).
		if o.ns == ns && (rt.redirects() || o.redirects) && portApart(readGateway(), rt.ParentRefs[0], rt.redirects(), o, gwNS, gwName) {
			continue
		}
		if hostnamesOverlap(rt.Hostnames, o.hostnames) {
			if o.ns == ns {
				return http.StatusConflict, fmt.Sprintf("%s %s on the same Gateway already takes these hostnames; change that route instead", o.kind, o.name)
			}
			// Another tenant's route is not named.
			return http.StatusConflict, "a route of another namespace on the same Gateway already takes these hostnames"
		}
	}
	if g.op == opCreate {
		if why, err := leftoverPolicies(r, rd, ns, name); err != nil {
			return http.StatusServiceUnavailable, "the policies could not be read; nothing was written"
		} else if why != "" {
			return http.StatusConflict, why
		}
	}
	return 0, ""
}

// otherRoute is what the guard compares of an HTTPRoute or GRPCRoute.
type otherRoute struct {
	kind, ns, name string
	parents        []gatewayv1.ParentReference
	hostnames      []gatewayv1.Hostname
	// services are namespace/name of the Services it sends to.
	services []string
	// redirects: an HTTPRoute whose every rule redirects and none has a
	// backend, which takes traffic only to send it elsewhere.
	redirects bool
}

func listenerNamed(g *gatewayv1.Gateway, section *string) *gatewayv1.Listener {
	if g == nil || section == nil {
		return nil
	}
	for i := range g.Spec.Listeners {
		if string(g.Spec.Listeners[i].Name) == *section {
			return &g.Spec.Listeners[i]
		}
	}
	return nil
}

// portApart: of the new route and another on the same Gateway, one a
// redirect, the redirect takes its listener's port only, and the other
// none of it. Anything not known for sure (no Gateway, a listener not
// found, a route on every listener) is not apart.
func portApart(g *gatewayv1.Gateway, mine wizardParent, mineRedirects bool, o otherRoute, gwNS, gwName string) bool {
	if g == nil {
		return false
	}
	takes := func(section *string, port *int32, p gatewayv1.PortNumber) bool {
		if section != nil {
			l := listenerNamed(g, section)
			return l == nil || l.Port == p
		}
		return port == nil || gatewayv1.PortNumber(*port) == p
	}
	var theirs []gatewayv1.ParentReference
	for _, p := range o.parents {
		pns := o.ns
		if p.Namespace != nil {
			pns = string(*p.Namespace)
		}
		if (p.Kind == nil || *p.Kind == "Gateway") && pns == gwNS && string(p.Name) == gwName {
			theirs = append(theirs, p)
		}
	}
	if mineRedirects {
		l := listenerNamed(g, mine.SectionName)
		if l == nil {
			return false
		}
		for _, p := range theirs {
			var port *int32
			if p.Port != nil {
				port = new32(int32(*p.Port))
			}
			if takes((*string)(p.SectionName), port, l.Port) {
				return false
			}
		}
		return true
	}
	// The other redirects: each of its listeners against the new route.
	for _, p := range theirs {
		l := listenerNamed(g, (*string)(p.SectionName))
		if l == nil || takes(mine.SectionName, mine.Port, l.Port) {
			return false
		}
	}
	return len(theirs) > 0
}

func new32(v int32) *int32 { return &v }

func (o otherRoute) attachedTo(gwNS, gwName string) bool {
	for _, p := range o.parents {
		pns := o.ns
		if p.Namespace != nil {
			pns = string(*p.Namespace)
		}
		if (p.Kind == nil || *p.Kind == "Gateway") && pns == gwNS && string(p.Name) == gwName {
			return true
		}
	}
	return false
}

func otherRoutes(r *http.Request, rd client.Reader) ([]otherRoute, error) {
	var out []otherRoute
	add := func(kind string, o client.Object, parents []gatewayv1.ParentReference, hostnames []gatewayv1.Hostname) {
		or := otherRoute{kind: kind, ns: o.GetNamespace(), name: o.GetName(), parents: parents, hostnames: hostnames}
		if h, ok := o.(*gatewayv1.HTTPRoute); ok {
			or.redirects = onlyRedirects(h)
		}
		for _, svc := range kube.RouteServices(o) {
			or.services = append(or.services, svc.Namespace+"/"+svc.Name)
		}
		out = append(out, or)
	}
	var hs gatewayv1.HTTPRouteList
	if err := rd.List(r.Context(), &hs); err != nil {
		return nil, err
	}
	for i := range hs.Items {
		add("HTTPRoute", &hs.Items[i], hs.Items[i].Spec.ParentRefs, hs.Items[i].Spec.Hostnames)
	}
	// An installation without a route kind has none to compare.
	missing := func(err error) bool { return meta.IsNoMatchError(err) || runtime.IsNotRegisteredError(err) }
	var gs gatewayv1.GRPCRouteList
	if err := rd.List(r.Context(), &gs); err != nil && !missing(err) {
		return nil, err
	}
	for i := range gs.Items {
		add("GRPCRoute", &gs.Items[i], gs.Items[i].Spec.ParentRefs, gs.Items[i].Spec.Hostnames)
	}
	// TLS and TCP routes take no HTTP traffic, so only their Services
	// count: one passed through or over TCP does its own authentication.
	var ts gatewayv1.TLSRouteList
	if err := rd.List(r.Context(), &ts); err != nil && !missing(err) {
		return nil, err
	}
	for i := range ts.Items {
		add("TLSRoute", &ts.Items[i], nil, nil)
	}
	var cs gatewayv1.TCPRouteList
	if err := rd.List(r.Context(), &cs); err != nil && !missing(err) {
		return nil, err
	}
	for i := range cs.Items {
		add("TCPRoute", &cs.Items[i], nil, nil)
	}
	return out, nil
}

func onlyRedirects(h *gatewayv1.HTTPRoute) bool {
	for _, r := range h.Spec.Rules {
		if len(r.BackendRefs) > 0 || !slices.ContainsFunc(r.Filters, func(f gatewayv1.HTTPRouteFilter) bool { return f.Type == gatewayv1.HTTPRouteFilterRequestRedirect }) {
			return false
		}
	}
	return len(h.Spec.Rules) > 0
}

// leftoverPolicies: a WAF or access policy already aimed at the name, with
// settings of its own, would apply to the new route unseen; the wizard's
// own policy is created first with nothing but its target.
func leftoverPolicies(r *http.Request, rd client.Reader, ns, name string) (string, error) {
	var wafs v1alpha1.WAFPolicyList
	if err := rd.List(r.Context(), &wafs, client.InNamespace(ns)); err != nil {
		return "", err
	}
	for _, p := range wafs.Items {
		if p.Spec.TargetRef.Kind == "HTTPRoute" && p.Spec.TargetRef.Name == name && !reflect.DeepEqual(p.Spec, v1alpha1.WAFPolicySpec{TargetRef: p.Spec.TargetRef}) {
			return fmt.Sprintf("WAF policy %s already targets %s with settings of its own; delete it or name the application otherwise", p.Name, name), nil
		}
	}
	var auth v1alpha1.AuthPolicyList
	if err := rd.List(r.Context(), &auth, client.InNamespace(ns)); err != nil && !meta.IsNoMatchError(err) {
		return "", err
	}
	for _, p := range auth.Items {
		if p.Spec.TargetRef.Name == name {
			return fmt.Sprintf("auth policy %s already targets %s; delete it or name the application otherwise", p.Name, name), nil
		}
	}
	var acc v1alpha1.AccessPolicyList
	if err := rd.List(r.Context(), &acc, client.InNamespace(ns)); err != nil {
		return "", err
	}
	for _, p := range acc.Items {
		if p.Spec.TargetRef.Kind == "HTTPRoute" && p.Spec.TargetRef.Name == name {
			return fmt.Sprintf("access policy %s already targets %s; delete it or name the application otherwise", p.Name, name), nil
		}
	}
	return "", nil
}

// hostnamesOverlap: no hostnames take every one; otherwise equal, or one
// under the other's wildcard.
func hostnamesOverlap(a []string, b []gatewayv1.Hostname) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	for _, x := range a {
		for _, y := range b {
			if hostCovers(x, string(y)) || hostCovers(string(y), x) {
				return true
			}
		}
	}
	return false
}

func hostCovers(pattern, host string) bool {
	if pattern == host {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	// A wildcard host is the names under it.
	return strings.HasSuffix(strings.TrimPrefix(host, "*."), pattern[1:])
}

// routes names the resource for writes; reads have their own views.
var routes = policyKind{resource: "httproutes"}

var routeWrites = writeKind{
	kind:       "HTTPRoute",
	apiVersion: gatewayGroup + "/v1",
	group:      gatewayGroup,
	specType:   reflect.TypeFor[wizardRoute](),
	check: func(spec []byte) ([]string, error) {
		var rt wizardRoute
		if err := decodeStrict(spec, &rt); err != nil {
			return nil, err
		}
		return wizardProblems(rt), nil
	},
	// A route moved to another Gateway or listener leaves the policies that
	// applied through the old one; other hostnames or matches may draw
	// traffic from another route. Its own policy still follows it by name.
	relax: func(before, after []byte) (bool, bool) {
		var b, a wizardRoute
		if before != nil && json.Unmarshal(before, &b) != nil || after != nil && json.Unmarshal(after, &a) != nil {
			return true, true
		}
		if before == nil || after == nil {
			return false, false
		}
		return reach(b, "") != reach(a, ""), false
	},
	fromJSON: func(obj []byte) (policyView, error) {
		var rt gatewayv1.HTTPRoute
		if err := json.Unmarshal(obj, &rt); err != nil {
			return policyView{}, err
		}
		return view(rt.ObjectMeta, rt.Spec, nil), nil
	},
	current: func(r *http.Request, rd client.Reader, ns, name string) (string, string, []byte, error) {
		var rt gatewayv1.HTTPRoute
		if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &rt); err != nil {
			return "", "", nil, err
		}
		spec, err := json.Marshal(rt.Spec)
		return rt.ResourceVersion, string(rt.UID), spec, err
	},
	guard: guardRoute,
	editable: func(spec []byte) string {
		// What the wizard cannot say would be dropped by a replace.
		var rt wizardRoute
		dec := json.NewDecoder(bytes.NewReader(spec))
		dec.DisallowUnknownFields()
		if dec.Decode(&rt) != nil || len(wizardProblems(rt)) > 0 {
			return "this route uses more than the wizard writes (filters, other namespaces' or external backends, more matches); change it with kubectl"
		}
		return ""
	},
}
