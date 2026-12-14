package mgmtapi

import (
	"context"
	"net/http"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// routeKind is a route resource the API lists, read through the Reader.
type routeKind struct {
	kind, resource string
	// inspected: its rules pass the WAF, so their modes are given.
	inspected bool
	list      func(ctx context.Context, r client.Reader, opts ...client.ListOption) ([]routeObject, error)
}

// routeObject is a route of any kind in the form the summaries work on.
type routeObject struct {
	meta      metav1.ObjectMeta
	hostnames []gatewayv1.Hostname
	parents   []gatewayv1.RouteParentStatus
	// owner names the route as the snapshot does.
	owner policy.ObjectRef
}

var httpRouteKind = routeKind{kind: "HTTPRoute", resource: "httproutes", inspected: true,
	list: func(ctx context.Context, r client.Reader, opts ...client.ListOption) ([]routeObject, error) {
		var l gatewayv1.HTTPRouteList
		if err := r.List(ctx, &l, opts...); err != nil {
			return nil, err
		}
		out := make([]routeObject, 0, len(l.Items))
		for _, x := range l.Items {
			out = append(out, routeObject{x.ObjectMeta, x.Spec.Hostnames, x.Status.Parents, policy.ObjectRef{Namespace: x.Namespace, Name: x.Name}})
		}
		return out, nil
	}}

// otherRouteKinds are listed only where the cluster serves them
// (Config.Kinds). TLS and TCP routes forward without the WAF.
var otherRouteKinds = []routeKind{
	{kind: "GRPCRoute", resource: "grpcroutes", inspected: true,
		list: func(ctx context.Context, r client.Reader, opts ...client.ListOption) ([]routeObject, error) {
			var l gatewayv1.GRPCRouteList
			if err := r.List(ctx, &l, opts...); err != nil {
				return nil, err
			}
			out := make([]routeObject, 0, len(l.Items))
			for _, x := range l.Items {
				out = append(out, routeObject{x.ObjectMeta, x.Spec.Hostnames, x.Status.Parents, policy.GRPCRouteRef(x.Namespace, x.Name)})
			}
			return out, nil
		}},
	{kind: "TLSRoute", resource: "tlsroutes",
		list: func(ctx context.Context, r client.Reader, opts ...client.ListOption) ([]routeObject, error) {
			var l gatewayv1.TLSRouteList
			if err := r.List(ctx, &l, opts...); err != nil {
				return nil, err
			}
			out := make([]routeObject, 0, len(l.Items))
			for _, x := range l.Items {
				out = append(out, routeObject{meta: x.ObjectMeta, hostnames: x.Spec.Hostnames, parents: x.Status.Parents})
			}
			return out, nil
		}},
	{kind: "TCPRoute", resource: "tcproutes",
		list: func(ctx context.Context, r client.Reader, opts ...client.ListOption) ([]routeObject, error) {
			var l gatewayv1.TCPRouteList
			if err := r.List(ctx, &l, opts...); err != nil {
				return nil, err
			}
			out := make([]routeObject, 0, len(l.Items))
			for _, x := range l.Items {
				out = append(out, routeObject{meta: x.ObjectMeta, parents: x.Status.Parents})
			}
			return out, nil
		}},
}

// routeKindsServed are the route kinds this API lists, for /info.
func (s *server) routeKindsServed() []string {
	out := []string{httpRouteKind.kind}
	for _, k := range s.servedRouteKinds()[1:] {
		out = append(out, k.kind)
	}
	return out
}

// servedRouteKinds are HTTPRoute and those of otherRouteKinds the cluster
// serves; file mode has HTTPRoutes only.
func (s *server) servedRouteKinds() []routeKind {
	out := []routeKind{httpRouteKind}
	if s.cfg.File != nil {
		return out
	}
	for _, k := range otherRouteKinds {
		if s.cfg.Kinds[k.kind] {
			out = append(out, k)
		}
	}
	return out
}

// summary is a route as the lists give it; only, when set, keeps the entry
// for that Gateway alone.
func (s *server) summary(k routeKind, o routeObject, counts stateCounts, only *policy.ObjectRef) routeSummary {
	sum := routeSummary{Metadata: view(o.meta, nil, nil).Metadata, Gateways: []routeGatewayView{}}
	if k.kind != httpRouteKind.kind {
		sum.Kind = k.kind
	}
	for _, h := range o.hostnames {
		sum.Hostnames = append(sum.Hostnames, string(h))
	}
	for _, p := range routeParents(o.meta.Namespace, o.parents) {
		if only != nil && p.gateway != *only {
			continue
		}
		if !k.inspected {
			// Forwarded routes are not in the snapshot's attachments: served
			// says that the Gateway took the route and this replica has a
			// configuration for it, and no rule counts are given.
			sum.Gateways = append(sum.Gateways, routeGatewayView{Gateway: refOf(p.gateway), Accepted: p.accepted, SectionNames: p.sections, Served: p.accepted && s.snapshotOf(p.gateway) != nil})
			continue
		}
		sum.Gateways = append(sum.Gateways, counts.gatewayEntry(s, p, o.owner, true))
	}
	return sum
}

// listKindRoutes lists one namespace's routes of a kind other than
// HTTPRoute, as summaries.
func (s *server) listKindRoutes(k routeKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ns, _, ok := pathNames(r)
		if !ok {
			problem(w, r, http.StatusForbidden, "")
			return
		}
		if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: k.resource, Verb: "list", Namespace: ns}) != 0 {
			return
		}
		limit, after, query, ok := s.paging(w, r, k.resource+"\x00"+ns)
		if !ok {
			return
		}
		routes, err := k.list(r.Context(), s.cfg.Reader, client.InNamespace(ns))
		if err != nil {
			s.cfg.Log.Error(err, "listing", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		slices.SortFunc(routes, func(a, b routeObject) int { return strings.Compare(a.meta.Name, b.meta.Name) })
		start := 0
		for start < len(routes) && after != "" && routes[start].meta.Name <= after {
			start++
		}
		routes = routes[start:]
		counts := stateCounts{}
		items := []routeSummary{}
		for i := 0; i < len(routes) && i < limit; i++ {
			items = append(items, s.summary(k, routes[i], counts, nil))
		}
		body := map[string]any{"items": items}
		if len(routes) > limit {
			body["continue"] = s.pages.token(userOf(r), query, routes[limit-1].meta.Name)
		}
		writeJSON(w, http.StatusOK, body)
	}
}

// routeScope is where a caller may list one kind of route: everywhere, or
// in the namespaces of in. An account's namespaces are its own (may); a
// Kubernetes identity without cluster-wide list is checked in the first
// maxNamespaceChecks namespaces of the cluster by name.
type routeScope struct {
	all bool
	in  map[string]bool
	may func(ns string) bool
}

func (c routeScope) allows(ns string) bool {
	switch {
	case c.all:
		return true
	case c.may != nil:
		return c.may(ns)
	}
	return c.in[ns]
}

// gatewayRoutes lists the routes of every served kind attached to one
// Gateway, in any namespace, that the caller may list. Routes the caller
// may not list are left out without a trace, not counted.
//
// Which namespaces are checked follows from the caller and the cluster's
// namespaces alone, never from the routes found: any tenant can point a
// route at a shared Gateway, so checks driven by the attached routes would
// let their number, or a cap on it, or the time they take, tell how many
// namespaces others have there (and a tenant could push the page past the
// cap for everyone). An identity checked namespace by namespace sees the
// first maxNamespaceChecks of them, and truncated says when there are more.
func (s *server) gatewayRoutes(w http.ResponseWriter, r *http.Request) {
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "gateways", Verb: "get", Namespace: ns, Name: name}) != 0 {
		return
	}
	limit, after, query, ok := s.paging(w, r, "gatewayroutes\x00"+ns+"\x00"+name)
	if !ok {
		return
	}
	if _, ok := s.servedGatewayObject(w, r, ns, name); !ok {
		return
	}
	gw := policy.ObjectRef{Namespace: ns, Name: name}
	type entry struct {
		key  string
		kind routeKind
		obj  routeObject
	}
	var all []entry
	u := userOf(r)
	var names []string
	truncated := false
	for _, k := range s.servedRouteKinds() {
		scope, err := s.routeScope(r, u, k, &names, &truncated)
		if err != nil {
			s.unanswered(w, r, err)
			return
		}
		routes, err := k.list(r.Context(), s.cfg.Reader)
		if err != nil {
			s.cfg.Log.Error(err, "listing", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		for _, o := range routes {
			if !scope.allows(o.meta.Namespace) || !slices.ContainsFunc(routeParents(o.meta.Namespace, o.parents), func(p parent) bool { return p.gateway == gw }) {
				continue
			}
			all = append(all, entry{key: k.kind + "/" + o.meta.Namespace + "/" + o.meta.Name, kind: k, obj: o})
		}
	}
	slices.SortFunc(all, func(a, b entry) int { return strings.Compare(a.key, b.key) })
	start := 0
	for start < len(all) && after != "" && all[start].key <= after {
		start++
	}
	all = all[start:]
	counts := stateCounts{}
	items := []routeSummary{}
	for i := 0; i < len(all) && i < limit; i++ {
		items = append(items, s.summary(all[i].kind, all[i].obj, counts, &gw))
	}
	body := map[string]any{"items": items, "truncated": truncated}
	if len(all) > limit {
		body["continue"] = s.pages.token(userOf(r), query, all[limit-1].key)
	}
	writeJSON(w, http.StatusOK, body)
}

// routeScope works out where u may list routes of kind k. names caches the
// cluster's namespaces across kinds, and truncated is set when some were
// beyond the checks.
func (s *server) routeScope(r *http.Request, u User, k routeKind, names *[]string, truncated *bool) (routeScope, error) {
	ctx := r.Context()
	clusterWide, err := s.cfg.Authz.Allowed(ctx, u, Attributes{Group: gatewayGroup, Resource: k.resource, Verb: "list"})
	if err != nil || clusterWide {
		return routeScope{all: clusterWide}, err
	}
	if u.account != nil {
		// Decided from the account itself, without a review per namespace,
		// so neither a cap nor the time depends on how many there are.
		acct := *u.account
		return routeScope{may: func(ns string) bool {
			return accountAllows(acct, Attributes{Group: gatewayGroup, Resource: k.resource, Verb: "list", Namespace: ns})
		}}, nil
	}
	if *names == nil {
		var list corev1.NamespaceList
		if err := s.cfg.Reader.List(ctx, &list); err != nil {
			return routeScope{}, err
		}
		got := make([]string, 0, len(list.Items))
		for i := range list.Items {
			got = append(got, list.Items[i].Name)
		}
		slices.Sort(got)
		if len(got) > maxNamespaceChecks {
			got = got[:maxNamespaceChecks]
			*truncated = true
		}
		*names = got
	}
	scope := routeScope{in: map[string]bool{}}
	for _, ns := range *names {
		ok, err := s.cfg.Authz.Allowed(ctx, u, Attributes{Group: gatewayGroup, Resource: k.resource, Verb: "list", Namespace: ns})
		if err != nil {
			return routeScope{}, err
		}
		scope.in[ns] = ok
	}
	return scope, nil
}

// routeSpecView is what an HTTPRoute asks for, as the application pages
// show it. Header and query values are left out: a match or a header set
// on the way may carry a token, and the pages need only the names.
type routeSpecView struct {
	Rules []routeRuleView `json:"rules"`
}

type routeRuleView struct {
	Name     string        `json:"name,omitempty"`
	Matches  []routeMatch  `json:"matches"`
	Backends []backendView `json:"backends"`
	Filters  []filterView  `json:"filters,omitempty"`
	Timeouts *timeoutsView `json:"timeouts,omitempty"`
	// Retry and SessionPersistence say only that the rule sets them.
	Retry              bool `json:"retry,omitempty"`
	SessionPersistence bool `json:"sessionPersistence,omitempty"`
}

type routeMatch struct {
	Path        *pathView `json:"path,omitempty"`
	Method      string    `json:"method,omitempty"`
	Headers     []string  `json:"headers,omitempty"`
	QueryParams []string  `json:"queryParams,omitempty"`
}

type pathView struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

type backendView struct {
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Port      *int32 `json:"port,omitempty"`
	Weight    *int32 `json:"weight,omitempty"`
	// Filters are the backend's own, by type.
	Filters []string `json:"filters,omitempty"`
}

type timeoutsView struct {
	Request        string `json:"request,omitempty"`
	BackendRequest string `json:"backendRequest,omitempty"`
}

type filterView struct {
	Type string `json:"type"`
	// Redirect and rewrite.
	Scheme     string    `json:"scheme,omitempty"`
	Hostname   string    `json:"hostname,omitempty"`
	Port       *int32    `json:"port,omitempty"`
	Path       *pathView `json:"path,omitempty"`
	StatusCode *int      `json:"statusCode,omitempty"`
	// Header modifiers, by name only.
	Set    []string `json:"set,omitempty"`
	Add    []string `json:"add,omitempty"`
	Remove []string `json:"remove,omitempty"`
	// Mirror and external authorisation.
	Backend *backendView `json:"backend,omitempty"`
	Percent *int32       `json:"percent,omitempty"`
	// CORS.
	AllowOrigins     []string `json:"allowOrigins,omitempty"`
	AllowCredentials *bool    `json:"allowCredentials,omitempty"`
	// ExtensionRef.
	Extension *refKindView `json:"extension,omitempty"`
}

type refKindView struct {
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
}

func routeSpec(rt *gatewayv1.HTTPRoute) routeSpecView {
	out := routeSpecView{Rules: []routeRuleView{}}
	for _, rule := range rt.Spec.Rules {
		rv := routeRuleView{Matches: []routeMatch{}, Backends: []backendView{}, Retry: rule.Retry != nil, SessionPersistence: rule.SessionPersistence != nil}
		if rule.Name != nil {
			rv.Name = string(*rule.Name)
		}
		for _, m := range rule.Matches {
			mv := routeMatch{}
			if m.Path != nil {
				pv := &pathView{Type: string(gatewayv1.PathMatchPathPrefix)}
				if m.Path.Type != nil {
					pv.Type = string(*m.Path.Type)
				}
				if m.Path.Value != nil {
					pv.Value = *m.Path.Value
				}
				mv.Path = pv
			}
			if m.Method != nil {
				mv.Method = string(*m.Method)
			}
			for _, h := range m.Headers {
				mv.Headers = append(mv.Headers, string(h.Name))
			}
			for _, q := range m.QueryParams {
				mv.QueryParams = append(mv.QueryParams, string(q.Name))
			}
			rv.Matches = append(rv.Matches, mv)
		}
		for _, b := range rule.BackendRefs {
			bv := backendOf(rt.Namespace, b.BackendObjectReference)
			bv.Weight = b.Weight
			for _, f := range b.Filters {
				bv.Filters = append(bv.Filters, string(f.Type))
			}
			rv.Backends = append(rv.Backends, bv)
		}
		for _, f := range rule.Filters {
			rv.Filters = append(rv.Filters, filterOf(rt.Namespace, f))
		}
		if t := rule.Timeouts; t != nil {
			tv := &timeoutsView{}
			if t.Request != nil {
				tv.Request = string(*t.Request)
			}
			if t.BackendRequest != nil {
				tv.BackendRequest = string(*t.BackendRequest)
			}
			rv.Timeouts = tv
		}
		out.Rules = append(out.Rules, rv)
	}
	return out
}

// backendOf names a backend; group and kind are left out for a Service,
// the namespace for the route's own.
func backendOf(namespace string, b gatewayv1.BackendObjectReference) backendView {
	bv := backendView{Name: string(b.Name)}
	if b.Group != nil && *b.Group != "" {
		bv.Group = string(*b.Group)
	}
	if b.Kind != nil && (*b.Kind != "Service" || bv.Group != "") {
		bv.Kind = string(*b.Kind)
	}
	if b.Namespace != nil && string(*b.Namespace) != namespace {
		bv.Namespace = string(*b.Namespace)
	}
	if b.Port != nil {
		p := int32(*b.Port)
		bv.Port = &p
	}
	return bv
}

func filterOf(namespace string, f gatewayv1.HTTPRouteFilter) filterView {
	fv := filterView{Type: string(f.Type)}
	path := func(p *gatewayv1.HTTPPathModifier) *pathView {
		if p == nil {
			return nil
		}
		pv := &pathView{Type: string(p.Type)}
		switch {
		case p.ReplaceFullPath != nil:
			pv.Value = *p.ReplaceFullPath
		case p.ReplacePrefixMatch != nil:
			pv.Value = *p.ReplacePrefixMatch
		}
		return pv
	}
	headers := func(h *gatewayv1.HTTPHeaderFilter) {
		if h == nil {
			return
		}
		for _, x := range h.Set {
			fv.Set = append(fv.Set, string(x.Name))
		}
		for _, x := range h.Add {
			fv.Add = append(fv.Add, string(x.Name))
		}
		fv.Remove = append(fv.Remove, h.Remove...)
	}
	switch {
	case f.RequestRedirect != nil:
		x := f.RequestRedirect
		if x.Scheme != nil {
			fv.Scheme = *x.Scheme
		}
		if x.Hostname != nil {
			fv.Hostname = string(*x.Hostname)
		}
		if x.Port != nil {
			p := int32(*x.Port)
			fv.Port = &p
		}
		fv.Path, fv.StatusCode = path(x.Path), x.StatusCode
	case f.URLRewrite != nil:
		if f.URLRewrite.Hostname != nil {
			fv.Hostname = string(*f.URLRewrite.Hostname)
		}
		fv.Path = path(f.URLRewrite.Path)
	case f.RequestHeaderModifier != nil:
		headers(f.RequestHeaderModifier)
	case f.ResponseHeaderModifier != nil:
		headers(f.ResponseHeaderModifier)
	case f.RequestMirror != nil:
		b := backendOf(namespace, f.RequestMirror.BackendRef)
		fv.Backend, fv.Percent = &b, f.RequestMirror.Percent
	case f.CORS != nil:
		for _, o := range f.CORS.AllowOrigins {
			fv.AllowOrigins = append(fv.AllowOrigins, string(o))
		}
		fv.AllowCredentials = f.CORS.AllowCredentials
	case f.ExternalAuth != nil:
		b := backendOf(namespace, f.ExternalAuth.BackendRef)
		fv.Backend = &b
	case f.ExtensionRef != nil:
		fv.Extension = &refKindView{Group: string(f.ExtensionRef.Group), Kind: string(f.ExtensionRef.Kind), Name: string(f.ExtensionRef.Name)}
	}
	return fv
}
