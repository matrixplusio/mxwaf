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
// plane for the UI's accounts, is no wider than the wizard. The fields with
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
	BackendRefs []wizardBackend `json:"backendRefs"`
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
// cluster's own kube-* namespaces.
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
		for _, svc := range o.services {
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
}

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
