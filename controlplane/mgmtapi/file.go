package mgmtapi

import (
	"context"
	"errors"
	"fmt"
	corev1 "k8s.io/api/core/v1"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// FileGateway is one gateway of the configuration file in effect.
type FileGateway struct {
	Gateway  fileconfig.Gateway
	Snapshot *snapshot.Snapshot
}

// FileState is the configuration file as handed to the proxies.
type FileState struct {
	Gateways []FileGateway
	// Problem is why the file as it is now is not the one in effect, or
	// empty: the gateways then show an earlier file.
	Problem string
}

// FileSource returns the file's state.
type FileSource func() FileState

// fileMode adapts a file to what the API reads: Gateways, HTTPRoutes and
// policies are made up from it in the namespace "file", with the control
// plane's own class. Nothing is written back.
type fileMode struct{ source FileSource }

const fileClass = "mxwaf"

func (f fileMode) Snapshot(namespace, name string) *snapshot.Snapshot {
	if namespace != fileconfig.Namespace {
		return nil
	}
	for _, g := range f.source().Gateways {
		if g.Gateway.Model.Name == name {
			return g.Snapshot
		}
	}
	return nil
}

func fileMeta(name string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: fileconfig.Namespace, Name: name}
}

func fileGateway(g envoycfg.Gateway, problem string) gatewayv1.Gateway {
	out := gatewayv1.Gateway{ObjectMeta: fileMeta(g.Name), Spec: gatewayv1.GatewaySpec{GatewayClassName: fileClass}}
	for _, l := range g.Listeners {
		proto := gatewayv1.HTTPProtocolType
		if l.TLS != nil {
			proto = gatewayv1.HTTPSProtocolType
		}
		out.Spec.Listeners = append(out.Spec.Listeners, gatewayv1.Listener{Name: gatewayv1.SectionName(l.Name), Port: gatewayv1.PortNumber(l.Port), Protocol: proto})
	}
	// Programmed means handed to the xDS cache, as in Kubernetes mode. A
	// file refused or not fully delivered since says so: what is shown is
	// then an earlier file.
	programmed := metav1.Condition{Type: string(gatewayv1.GatewayConditionProgrammed), Status: metav1.ConditionTrue, Reason: "Programmed"}
	if problem != "" {
		programmed = metav1.Condition{Type: string(gatewayv1.GatewayConditionProgrammed), Status: metav1.ConditionFalse, Reason: "Invalid",
			Message: clipMessage("the configuration file as it is now was not put into effect, or not in full; this gateway may show an earlier one: " + problem)}
	}
	out.Status.Conditions = []metav1.Condition{
		{Type: string(gatewayv1.GatewayConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted"},
		programmed,
	}
	return out
}

// fileRoutes are the routes of the file, one per owner, with the
// hostnames of the routes generated for it and one parent per gateway.
func fileRoutes(gws []FileGateway) []gatewayv1.HTTPRoute {
	byName := map[string]*gatewayv1.HTTPRoute{}
	var names []string
	for _, g := range gws {
		for _, l := range g.Gateway.Model.Listeners {
			for _, r := range l.Routes {
				owner, ok := g.Gateway.RouteOwner[r.Name]
				if !ok {
					continue
				}
				rt, seen := byName[owner.Name]
				if !seen {
					rt = &gatewayv1.HTTPRoute{ObjectMeta: fileMeta(owner.Name)}
					byName[owner.Name] = rt
					names = append(names, owner.Name)
				}
				for _, h := range r.Hostnames {
					if !slices.Contains(rt.Spec.Hostnames, gatewayv1.Hostname(h)) {
						rt.Spec.Hostnames = append(rt.Spec.Hostnames, gatewayv1.Hostname(h))
					}
				}
				ns := gatewayv1.Namespace(fileconfig.Namespace)
				gw := gatewayv1.ObjectName(g.Gateway.Model.Name)
				if !slices.ContainsFunc(rt.Status.Parents, func(p gatewayv1.RouteParentStatus) bool { return p.ParentRef.Name == gw }) {
					rt.Status.Parents = append(rt.Status.Parents, gatewayv1.RouteParentStatus{
						ParentRef: gatewayv1.ParentReference{Namespace: &ns, Name: gw}, ControllerName: controller.ControllerName,
						Conditions: []metav1.Condition{{Type: string(gatewayv1.RouteConditionAccepted), Status: metav1.ConditionTrue, Reason: "Accepted"}},
					})
				}
			}
		}
	}
	out := make([]gatewayv1.HTTPRoute, 0, len(names))
	for _, n := range names {
		out = append(out, *byName[n])
	}
	return out
}

var errFileKind = errors.New("not available in file mode")

// Get and List make fileMode a client.Reader for the kinds the views read.
func (f fileMode) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	notFound := func(resource string) error {
		return apierrors.NewNotFound(schema.GroupResource{Group: gatewayGroup, Resource: resource}, key.Name)
	}
	switch o := obj.(type) {
	case *corev1.Namespace:
		// The one namespace of file mode. It has no creation time: all
		// events under it are this host's.
		if key.Name != fileconfig.Namespace {
			return apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, key.Name)
		}
		*o = corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fileconfig.Namespace}}
		return nil
	case *gatewayv1.GatewayClass:
		if key.Name != fileClass {
			return notFound("gatewayclasses")
		}
		*o = fileGatewayClass()
		return nil
	case *gatewayv1.Gateway:
		if key.Namespace == fileconfig.Namespace {
			st := f.source()
			for _, g := range st.Gateways {
				if g.Gateway.Model.Name == key.Name {
					*o = fileGateway(g.Gateway.Model, st.Problem)
					return nil
				}
			}
		}
		return notFound("gateways")
	case *gatewayv1.HTTPRoute:
		if key.Namespace == fileconfig.Namespace {
			for _, rt := range fileRoutes(f.source().Gateways) {
				if rt.Name == key.Name {
					*o = rt
					return nil
				}
			}
		}
		return notFound("httproutes")
	}
	return fmt.Errorf("%T: %w", obj, errFileKind)
}

func (f fileMode) List(_ context.Context, list client.ObjectList, opts ...client.ListOption) error {
	var lo client.ListOptions
	lo.ApplyOptions(opts)
	inFile := lo.Namespace == "" || lo.Namespace == fileconfig.Namespace
	switch l := list.(type) {
	case *corev1.NamespaceList:
		l.Items = []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: fileconfig.Namespace}}}
		return nil
	case *gatewayv1.GatewayClassList:
		l.Items = []gatewayv1.GatewayClass{fileGatewayClass()}
		return nil
	case *gatewayv1.GatewayList:
		l.Items = nil
		if inFile {
			st := f.source()
			for _, g := range st.Gateways {
				l.Items = append(l.Items, fileGateway(g.Gateway.Model, st.Problem))
			}
		}
		return nil
	case *gatewayv1.HTTPRouteList:
		l.Items = nil
		if inFile {
			l.Items = fileRoutes(f.source().Gateways)
		}
		return nil
	}
	return fmt.Errorf("%T: %w", list, errFileKind)
}

func fileGatewayClass() gatewayv1.GatewayClass {
	return gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: fileClass}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}}
}

// filePolicies are the policies of the file, each with its status: applied
// when some route of its gateway was merged from it.
func filePolicies[S any](gws []FileGateway, of func(fileconfig.Gateway) []policy.Policy[S], used func(*snapshot.Snapshot, policy.ObjectRef) bool, spec func(S, policy.Target) any) []policyView {
	var out []policyView
	for _, g := range gws {
		for _, p := range of(g.Gateway) {
			cond := metav1.Condition{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted"}
			if !used(g.Snapshot, p.Meta.Ref()) {
				cond = metav1.Condition{Type: "Accepted", Status: metav1.ConditionFalse, Reason: "NotApplied",
					Message: "not applied to any route; see the routes' reasons"}
			}
			out = append(out, view(fileMeta(p.Meta.Name), spec(p.Spec, p.Meta.Target), []metav1.Condition{cond}))
		}
	}
	slices.SortFunc(out, func(a, b policyView) int { return strings.Compare(a.Metadata.Name, b.Metadata.Name) })
	return out
}

func (f fileMode) kinds() (waf, access policyKind) {
	list := func(all func() []policyView) func(*http.Request, client.Reader, string) ([]policyView, error) {
		return func(_ *http.Request, _ client.Reader, ns string) ([]policyView, error) {
			if ns != fileconfig.Namespace {
				return nil, nil
			}
			return all(), nil
		}
	}
	get := func(resource string, all func() []policyView) func(*http.Request, client.Reader, string, string) (policyView, error) {
		return func(_ *http.Request, _ client.Reader, ns, name string) (policyView, error) {
			if ns == fileconfig.Namespace {
				for _, v := range all() {
					if v.Metadata.Name == name {
						return v, nil
					}
				}
			}
			return policyView{}, apierrors.NewNotFound(schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: resource}, name)
		}
	}
	wafs := func() []policyView {
		return filePolicies(f.source().Gateways, func(g fileconfig.Gateway) []policy.Policy[policy.WAFSpec] { return g.Policies },
			func(s *snapshot.Snapshot, ref policy.ObjectRef) bool { _, ok := s.WAFPolicies[ref]; return ok }, wafSpecView)
	}
	accesses := func() []policyView {
		return filePolicies(f.source().Gateways, func(g fileconfig.Gateway) []policy.Policy[policy.AccessSpec] { return g.Access },
			func(s *snapshot.Snapshot, ref policy.ObjectRef) bool { _, ok := s.AccessPolicies[ref]; return ok }, accessSpecView)
	}
	return policyKind{resource: "wafpolicies", list: list(wafs), get: get("wafpolicies", wafs)},
		policyKind{resource: "accesspolicies", list: list(accesses), get: get("accesspolicies", accesses)}
}

func targetView(t policy.Target) map[string]string {
	switch t.Scope {
	case policy.ScopeGateway:
		return map[string]string{"group": v1alpha1.GatewayAPIGroup, "kind": v1alpha1.KindGateway, "name": t.Name}
	case policy.ScopeRoute:
		return map[string]string{"group": v1alpha1.GatewayAPIGroup, "kind": v1alpha1.KindHTTPRoute, "name": t.Name}
	}
	return map[string]string{"group": "", "kind": v1alpha1.KindNamespace}
}

// enumView spells a set value as the resource does; a value the file
// left unset is left out, and one not understood is said to be so rather
// than shown as unset.
func enumView(out map[string]any, field string, v fmt.Stringer, unset bool) {
	if unset {
		return
	}
	s := v.String()
	if s == "" || s == "unset" || s == "invalid" {
		out[field] = "Invalid"
		return
	}
	out[field] = cap1(s)
}

func wafSpecView(s policy.WAFSpec, t policy.Target) any {
	out := map[string]any{"targetRef": targetView(t)}
	enumView(out, "mode", s.Mode, s.Mode == policy.ModeUnset)
	enumView(out, "level", s.Level, s.Level == policy.LevelUnset)
	enumView(out, "onEngineError", s.OnEngineError, s.OnEngineError == policy.FailureUnset)
	enumView(out, "semantic", s.Semantic, s.Semantic == policy.SemanticUnset)
	enumView(out, "unparsedBody", s.UnparsedBody, s.UnparsedBody == policy.UnparsedUnset)
	enumView(out, "malformedBody", s.MalformedBody, s.MalformedBody == policy.ReadFailureUnset)
	enumView(out, "ambiguousContentType", s.AmbiguousContentType, s.AmbiguousContentType == policy.ReadFailureUnset)
	enumView(out, "tooManyArguments", s.TooManyArguments, s.TooManyArguments == policy.ReadFailureUnset)
	enumView(out, "encodedBody", s.EncodedBody, s.EncodedBody == policy.ReadFailureUnset)
	enumView(out, "rawScan", s.RawScan, s.RawScan == policy.RawScanUnset)
	if s.OverInspectLimit != policy.OverLimitUnset {
		out["overInspectLimit"] = overLimitName(s.OverInspectLimit)
	}
	if s.MaxBodyBytes != 0 {
		out["maxBodyBytes"] = s.MaxBodyBytes
	}
	if s.InspectBodyBytes != 0 {
		out["inspectBodyBytes"] = s.InspectBodyBytes
	}
	if len(s.ExcludedRules) > 0 {
		out["excludedRules"] = s.ExcludedRules
	}
	if len(s.ExcludedTargets) > 0 {
		var ts []map[string]any
		for _, x := range s.ExcludedTargets {
			ts = append(ts, map[string]any{"rule": x.Rule, "target": x.Target})
		}
		out["excludedTargets"] = ts
	}
	if s.Context != policy.ContextUnset || s.Definition != nil || s.UnknownParameters != policy.UnknownUnset || s.ContextOnFailure != policy.ContextFailureUnset {
		c := map[string]any{}
		enumView(c, "mode", s.Context, s.Context == policy.ContextUnset)
		enumView(c, "unknownParameters", s.UnknownParameters, s.UnknownParameters == policy.UnknownUnset)
		enumView(c, "onFailure", s.ContextOnFailure, s.ContextOnFailure == policy.ContextFailureUnset)
		if d := s.Definition; d != nil {
			c["definition"] = map[string]any{"path": d.Ref, "base": d.Base}
		}
		out["context"] = c
	}
	if len(s.ExcludedSemantic) > 0 {
		var es []map[string]string
		for _, x := range s.ExcludedSemantic {
			es = append(es, map[string]string{"kind": x.Kind, "target": x.Target})
		}
		out["excludedSemantic"] = es
	}
	return out
}

// accessSpecView keeps an empty allow list: in a file it means nobody,
// which leaving it out would show as no restriction.
func accessSpecView(s policy.AccessSpec, t policy.Target) any {
	out := map[string]any{"targetRef": targetView(t)}
	if s.Allow != nil {
		out["allow"] = append([]string{}, s.Allow...)
	}
	if len(s.Deny) > 0 {
		out["deny"] = s.Deny
	}
	return out
}

// fileHost answers what file mode refuses before anything else is
// looked at: a Host other than the loopback names or the names the
// installation lists (DNS rebinding: a page on any other name must not be
// able to reach the API through a browser on this host).
func fileHost(next http.Handler, allowed []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) && !listedHost(r.Host, allowed) {
			problem(w, r, http.StatusMisdirectedRequest, "file mode answers only requests to localhost, 127.0.0.1, [::1] and the names the installation allows")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ParseAllowedHosts reads a comma-separated list of the names and
// addresses, without a port, that file mode answers besides the loopback
// ones, as listedHost compares them: names in lower case, addresses as
// netip writes them. No wildcards: each name is one the installation
// owns, or a page on a name it does not could rebind to this host.
func ParseAllowedHosts(v string) ([]string, error) {
	var out []string
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		if a, err := netip.ParseAddr(strings.Trim(f, "[]")); err == nil {
			if a.Zone() != "" || a.Is4In6() || a.IsUnspecified() {
				return nil, fmt.Errorf("%q: an address with no zone, IPv4 written as IPv4, and not 0.0.0.0 or ::", f)
			}
			out = append(out, a.String())
			continue
		}
		name := strings.ToLower(f)
		if !dnsName(name) {
			return nil, fmt.Errorf("%q is neither an address nor a host name such as waf.example.internal (no port, no wildcard, no trailing dot)", f)
		}
		out = append(out, name)
	}
	if len(out) > 32 {
		return nil, errors.New("at most 32 names")
	}
	return out, nil
}

func dnsName(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// listedHost: the Host header names one of allowed, as ParseAllowedHosts
// wrote them, with or without a port. Names compare without regard to
// case, as browsers send them in lower case anyway.
func listedHost(h string, allowed []string) bool {
	if len(allowed) == 0 {
		return false
	}
	host := h
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 || (end+1 < len(h) && !validPort(h[end+1:])) {
			return false
		}
		a, err := netip.ParseAddr(h[1:end])
		if err != nil || a.Zone() != "" || !a.Is6() {
			return false
		}
		host = a.String()
	} else {
		if i := strings.LastIndexByte(h, ':'); i >= 0 {
			if !validPort(h[i:]) {
				return false
			}
			host = h[:i]
		}
		host = strings.ToLower(host)
		// An IPv4 address only in its usual spelling, as written in the
		// list: no leading zeros or other forms some resolvers take.
		if a, err := netip.ParseAddr(host); err == nil && a.String() != host {
			return false
		}
	}
	return slices.Contains(allowed, host)
}

// fileReadOnly refuses writes but, on a host, to the /host paths, which
// accounts edit the file through, to the accounts themselves, and to the
// alerting and sign-in settings.
func fileReadOnly(next http.Handler, host bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		hostWrite := host && (strings.HasPrefix(p, apiPrefix+"/host/") || p == apiPrefix+"/accounts" || strings.HasPrefix(p, apiPrefix+"/accounts/") ||
			p == apiPrefix+"/settings/alerting" || p == apiPrefix+"/settings/alerting/test" || p == apiPrefix+"/settings/appearance" || p == apiPrefix+"/settings/retention" || p == apiPrefix+"/settings/access-log" ||
			p == apiPrefix+"/settings/login-security" || p == apiPrefix+"/settings/login-security/restore" ||
			p == apiPrefix+"/settings/traffic" || p == apiPrefix+"/settings/geoip/download" || p == apiPrefix+"/settings/geoip/upload" ||
			p == apiPrefix+"/settings/api-tokens" || strings.HasPrefix(p, apiPrefix+"/settings/api-tokens/"))
		if r.Method != http.MethodGet && !hostWrite {
			w.Header().Set("Allow", "GET")
			problem(w, r, http.StatusMethodNotAllowed, "the control plane runs in file mode; changes are made in the file")
			return
		}
		if rest, ok := strings.CutPrefix(r.URL.Path, apiPrefix+"/namespaces/"); ok {
			if ns, _, _ := strings.Cut(rest, "/"); ns != fileconfig.Namespace {
				problem(w, r, http.StatusNotFound, "")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// loopbackHost accepts localhost, 127.0.0.1 and [::1], with or without a
// port, and nothing else: no other loopback spelling, no trailing dot.
func loopbackHost(h string) bool {
	host := h
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 || (end+1 < len(h) && !validPort(h[end+1:])) {
			return false
		}
		a, err := netip.ParseAddr(h[1:end])
		return err == nil && a == netip.IPv6Loopback() && a.Zone() == ""
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		if !validPort(h[i:]) {
			return false
		}
		host = h[:i]
	}
	return host == "localhost" || host == "127.0.0.1"
}

func validPort(p string) bool {
	if len(p) < 2 || len(p) > 6 || p[0] != ':' {
		return false
	}
	return strings.Trim(p[1:], "0123456789") == ""
}
