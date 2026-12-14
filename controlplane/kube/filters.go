package kube

import (
	"fmt"
	"strconv"
	"strings"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

// Gateway API's bound on the filters of a rule or a backend, repeated because
// objects are not trusted to have been through the API server.
const maxFilters = 16

// ruleFilters is what a rule's filters ask for. The model checks the values
// (names, syntax, sizes, the headers no route may change); this side checks
// what only the objects show: the filter kinds, how they combine, and what
// the mirrors refer to.
type ruleFilters struct {
	request, response envoycfg.HeaderMods
	redirect          *envoycfg.Redirect
	rewrite           *envoycfg.Rewrite
	mirrors           []gatewayv1.HTTPRequestMirrorFilter
	cors              *envoycfg.CORS
	// direct names the ConfigMap of the route's namespace holding the
	// rule's direct response (directresponse.go).
	direct string
}

// filterKinds says which of a filter's settings are present. Exactly the
// one its type names must be, or the filter is not what it says it is.
func filterKinds(f gatewayv1.HTTPRouteFilter) []gatewayv1.HTTPRouteFilterType {
	var set []gatewayv1.HTTPRouteFilterType
	if f.RequestHeaderModifier != nil {
		set = append(set, gatewayv1.HTTPRouteFilterRequestHeaderModifier)
	}
	if f.ResponseHeaderModifier != nil {
		set = append(set, gatewayv1.HTTPRouteFilterResponseHeaderModifier)
	}
	if f.RequestMirror != nil {
		set = append(set, gatewayv1.HTTPRouteFilterRequestMirror)
	}
	if f.RequestRedirect != nil {
		set = append(set, gatewayv1.HTTPRouteFilterRequestRedirect)
	}
	if f.URLRewrite != nil {
		set = append(set, gatewayv1.HTTPRouteFilterURLRewrite)
	}
	if f.CORS != nil {
		set = append(set, gatewayv1.HTTPRouteFilterCORS)
	}
	if f.ExternalAuth != nil {
		set = append(set, gatewayv1.HTTPRouteFilterExternalAuth)
	}
	if f.ExtensionRef != nil {
		set = append(set, gatewayv1.HTTPRouteFilterExtensionRef)
	}
	return set
}

// filterProblem says why a filter is not served, or "". allowed are the types
// served where the filter is.
func filterProblem(f gatewayv1.HTTPRouteFilter, allowed []gatewayv1.HTTPRouteFilterType, where string) string {
	ok := false
	for _, t := range allowed {
		ok = ok || f.Type == t
	}
	if !ok {
		return "filter type " + quote(string(f.Type)) + " is not supported " + where
	}
	if kinds := filterKinds(f); len(kinds) != 1 || kinds[0] != f.Type {
		return "filter " + quote(string(f.Type)) + " must carry its own settings and no others"
	}
	return ""
}

// headerMods converts a header filter. Names are case-insensitive, so they
// are compared in lower case by the model.
func headerMods(h *gatewayv1.HTTPHeaderFilter) envoycfg.HeaderMods {
	var m envoycfg.HeaderMods
	for _, x := range h.Set {
		m.Set = append(m.Set, envoycfg.Header{Name: strings.ToLower(string(x.Name)), Value: x.Value})
	}
	for _, x := range h.Add {
		m.Add = append(m.Add, envoycfg.Header{Name: strings.ToLower(string(x.Name)), Value: x.Value})
	}
	for _, name := range h.Remove {
		m.Remove = append(m.Remove, strings.ToLower(name))
	}
	return m
}

// pathModifier converts a path change, or says why not.
func pathModifier(p *gatewayv1.HTTPPathModifier) (*envoycfg.PathRewrite, string) {
	if p == nil {
		return nil, ""
	}
	switch p.Type {
	case gatewayv1.FullPathHTTPPathModifier:
		if p.ReplaceFullPath == nil || p.ReplacePrefixMatch != nil {
			return nil, "a ReplaceFullPath path change needs replaceFullPath alone"
		}
		return &envoycfg.PathRewrite{Full: *p.ReplaceFullPath}, ""
	case gatewayv1.PrefixMatchHTTPPathModifier:
		if p.ReplacePrefixMatch == nil || p.ReplaceFullPath != nil {
			return nil, "a ReplacePrefixMatch path change needs replacePrefixMatch alone"
		}
		v := *p.ReplacePrefixMatch
		return &envoycfg.PathRewrite{Prefix: &v}, ""
	}
	return nil, "path change type " + quote(string(p.Type)) + " is not supported"
}

var (
	httpFilters = []gatewayv1.HTTPRouteFilterType{
		gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPRouteFilterResponseHeaderModifier,
		gatewayv1.HTTPRouteFilterRequestRedirect, gatewayv1.HTTPRouteFilterURLRewrite, gatewayv1.HTTPRouteFilterRequestMirror,
		gatewayv1.HTTPRouteFilterCORS, gatewayv1.HTTPRouteFilterExtensionRef,
	}
	// What Gateway API defines for GRPCRoute, ExtensionRef aside.
	grpcFilters = []gatewayv1.HTTPRouteFilterType{
		gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPRouteFilterResponseHeaderModifier,
		gatewayv1.HTTPRouteFilterRequestMirror,
	}
	backendFilters = []gatewayv1.HTTPRouteFilterType{
		gatewayv1.HTTPRouteFilterRequestHeaderModifier, gatewayv1.HTTPRouteFilterResponseHeaderModifier,
	}
)

// parseRuleFilters reads a rule's filters and its backends' filters, or says
// why the rule cannot be served as written. Anything not understood is a
// reason: a filter dropped would serve the rule without what its owner asked
// for.
func parseRuleFilters(rule gatewayv1.HTTPRouteRule, grpc bool) (ruleFilters, []string) {
	var rf ruleFilters
	var reasons []string
	if len(rule.Filters) > maxFilters {
		return rf, []string{fmt.Sprintf("more than %d filters", maxFilters)}
	}
	allowed, where := httpFilters, "on an HTTPRoute rule"
	if grpc {
		allowed, where = grpcFilters, "on a GRPCRoute rule"
	}
	seen := map[gatewayv1.HTTPRouteFilterType]bool{}
	for fi, f := range rule.Filters {
		if p := filterProblem(f, allowed, where); p != "" {
			reasons = append(reasons, "filter "+strconv.Itoa(fi)+": "+p)
			continue
		}
		// Gateway API allows each filter once in a rule, mirrors aside.
		if seen[f.Type] && f.Type != gatewayv1.HTTPRouteFilterRequestMirror {
			reasons = append(reasons, "filter "+quote(string(f.Type))+" is given more than once")
			continue
		}
		seen[f.Type] = true
		switch f.Type {
		case gatewayv1.HTTPRouteFilterRequestHeaderModifier:
			rf.request = headerMods(f.RequestHeaderModifier)
			reasons = append(reasons, envoycfg.HeaderModProblems("request headers", rf.request, true)...)
		case gatewayv1.HTTPRouteFilterResponseHeaderModifier:
			rf.response = headerMods(f.ResponseHeaderModifier)
			reasons = append(reasons, envoycfg.HeaderModProblems("response headers", rf.response, false)...)
		case gatewayv1.HTTPRouteFilterRequestRedirect:
			d := f.RequestRedirect
			out := &envoycfg.Redirect{Status: 302}
			if d.Scheme != nil {
				out.Scheme = *d.Scheme
			}
			if d.Hostname != nil {
				out.Hostname = string(*d.Hostname)
			}
			if d.Port != nil {
				if *d.Port < 1 || *d.Port > 65535 {
					reasons = append(reasons, "the redirect port is out of range")
					continue
				}
				out.Port = uint32(*d.Port)
			}
			if d.StatusCode != nil {
				if *d.StatusCode < 0 || *d.StatusCode > 999 {
					reasons = append(reasons, "the redirect status is out of range")
					continue
				}
				out.Status = uint32(*d.StatusCode)
			}
			var why string
			if out.Path, why = pathModifier(d.Path); why != "" {
				reasons = append(reasons, "redirect: "+why)
				continue
			}
			rf.redirect = out
		case gatewayv1.HTTPRouteFilterURLRewrite:
			w := f.URLRewrite
			out := &envoycfg.Rewrite{}
			if w.Hostname != nil {
				out.Hostname = string(*w.Hostname)
			}
			var why string
			if out.Path, why = pathModifier(w.Path); why != "" {
				reasons = append(reasons, "rewrite: "+why)
				continue
			}
			rf.rewrite = out
		case gatewayv1.HTTPRouteFilterRequestMirror:
			rf.mirrors = append(rf.mirrors, *f.RequestMirror)
		case gatewayv1.HTTPRouteFilterCORS:
			var why []string
			if rf.cors, why = parseCORS(f.CORS); len(why) > 0 {
				reasons = append(reasons, "CORS: "+strings.Join(why, "; "))
			}
		case gatewayv1.HTTPRouteFilterExtensionRef:
			if why := extensionRefProblem(f.ExtensionRef); why != "" {
				reasons = append(reasons, "filter "+strconv.Itoa(fi)+": "+why)
				continue
			}
			rf.direct = string(f.ExtensionRef.Name)
		}
	}
	if seen[gatewayv1.HTTPRouteFilterExtensionRef] {
		// A direct response is the whole answer, as a redirect is.
		for _, t := range []gatewayv1.HTTPRouteFilterType{gatewayv1.HTTPRouteFilterRequestRedirect, gatewayv1.HTTPRouteFilterURLRewrite, gatewayv1.HTTPRouteFilterRequestMirror} {
			if seen[t] {
				reasons = append(reasons, "a direct response (ExtensionRef) and "+string(t)+" cannot be combined")
			}
		}
		if len(rule.BackendRefs) > 0 {
			reasons = append(reasons, "a rule that answers directly cannot have backends")
		}
	}
	if seen[gatewayv1.HTTPRouteFilterRequestRedirect] {
		// A redirect is the whole answer: there is nothing to forward, so
		// nothing to rewrite or mirror, and backends would be ignored.
		if seen[gatewayv1.HTTPRouteFilterURLRewrite] {
			reasons = append(reasons, "RequestRedirect and URLRewrite cannot be combined")
		}
		if seen[gatewayv1.HTTPRouteFilterRequestMirror] {
			reasons = append(reasons, "RequestRedirect and RequestMirror cannot be combined")
		}
		if len(rule.BackendRefs) > 0 {
			reasons = append(reasons, "a rule that redirects cannot have backends")
		}
	}
	// Gateway API's own rule: a prefix replacement needs exactly one match,
	// and that a PathPrefix one. With several, which prefix is replaced would
	// depend on which match a request took. No match, a match without a
	// path, or a path without a type, are what the API server defaults to a
	// PathPrefix match, as matchOf reads them.
	replacesPrefix := rf.redirect != nil && rf.redirect.Path != nil && rf.redirect.Path.Prefix != nil ||
		rf.rewrite != nil && rf.rewrite.Path != nil && rf.rewrite.Path.Prefix != nil
	if replacesPrefix {
		ok := len(rule.Matches) == 0
		if len(rule.Matches) == 1 {
			p := rule.Matches[0].Path
			ok = p == nil || p.Type == nil || *p.Type == gatewayv1.PathMatchPathPrefix
		}
		if !ok {
			reasons = append(reasons, "ReplacePrefixMatch needs exactly one match, a PathPrefix one")
		}
	}
	if len(rf.mirrors) > envoycfg.MaxMirrorsPerRoute {
		reasons = append(reasons, fmt.Sprintf("more than %d mirrors", envoycfg.MaxMirrorsPerRoute))
	}
	// Checked here, not only once the backends resolve: a backend that is
	// invalid today would otherwise hide its filters' faults until it is not.
	type target struct {
		ns, name string
		port     int32
	}
	// Per Service port: listed, and whether with filters.
	listed := map[target]bool{}
	for bi, b := range rule.BackendRefs {
		req, resp, why := backendHeaderMods(b.Filters)
		if why != "" {
			reasons = append(reasons, "backend "+strconv.Itoa(bi)+": "+why)
			continue
		}
		for _, p := range append(envoycfg.HeaderModProblems("request headers", req, true), envoycfg.HeaderModProblems("response headers", resp, false)...) {
			reasons = append(reasons, "backend "+strconv.Itoa(bi)+": "+p)
		}
		t := target{name: string(b.Name)}
		if b.Namespace != nil {
			t.ns = string(*b.Namespace)
		}
		if b.Port != nil {
			t.port = int32(*b.Port)
		}
		// The same Service port twice is merged into one backend, which can
		// carry one set of header changes only.
		withFilters := len(b.Filters) > 0
		if before, seen := listed[t]; seen && (before || withFilters) {
			reasons = append(reasons, "the same Service is listed twice with backend filters")
		}
		listed[t] = listed[t] || withFilters
	}
	return rf, reasons
}

// backendHeaderMods reads a backend's own filters: header changes alone.
func backendHeaderMods(filters []gatewayv1.HTTPRouteFilter) (req, resp envoycfg.HeaderMods, why string) {
	if len(filters) > maxFilters {
		return req, resp, fmt.Sprintf("more than %d filters", maxFilters)
	}
	seen := map[gatewayv1.HTTPRouteFilterType]bool{}
	for _, f := range filters {
		if p := filterProblem(f, backendFilters, "on a backend"); p != "" {
			return req, resp, p
		}
		if seen[f.Type] {
			return req, resp, "filter " + quote(string(f.Type)) + " is given more than once"
		}
		seen[f.Type] = true
		if f.Type == gatewayv1.HTTPRouteFilterRequestHeaderModifier {
			req = headerMods(f.RequestHeaderModifier)
		} else {
			resp = headerMods(f.ResponseHeaderModifier)
		}
	}
	return req, resp, ""
}

// resolveMirror turns a mirror into a backend, as a backend reference is
// resolved: the same Services, addresses and quotas. A mirror receives a
// copy of every request it is given, body included, so it is held to the
// same boundary: the route's own namespace, or another that grants the
// route's kind and namespace its Service with a ReferenceGrant. kind and
// namespace are the route's.
//
// A share that is not valid is the rule's fault and comes back as invalid.
// A reference that does not resolve comes back as unresolved, with the
// ResolvedRefs reason: Gateway API drops that mirror alone, and the route
// keeps serving.
func resolveMirror(in Input, kind, namespace string, m gatewayv1.HTTPRequestMirrorFilter, grpc bool) (out envoycfg.Mirror, notes []string, invalid, unresolved, code string) {
	notFound := string(gatewayv1.RouteReasonBackendNotFound)
	switch {
	case m.Percent != nil && m.Fraction != nil:
		return out, nil, "percent and fraction cannot both be set", "", ""
	case m.Percent != nil && (*m.Percent < 0 || *m.Percent > 100):
		return out, nil, "the percent is out of range", "", ""
	}
	out.PerMillion = 1_000_000
	switch {
	case m.Percent != nil:
		out.PerMillion = uint32(*m.Percent) * 10_000
	case m.Fraction != nil:
		num, den := int64(m.Fraction.Numerator), int64(100)
		if m.Fraction.Denominator != nil {
			den = int64(*m.Fraction.Denominator)
		}
		if den < 1 || num < 0 || num > den {
			return out, nil, "the fraction is out of range", "", ""
		}
		// Envoy takes shares per hundred, ten thousand or million.
		out.PerMillion = uint32(num * 1_000_000 / den)
		if num*1_000_000%den != 0 {
			notes = append(notes, fmt.Sprintf("mirror fraction %d/%d is applied as %d per million", num, den, out.PerMillion))
		}
	}
	ref := m.BackendRef
	switch {
	case ref.Group != nil && *ref.Group != "":
		return out, nil, "", "group " + quote(string(*ref.Group)) + " is not supported", string(gatewayv1.RouteReasonInvalidKind)
	case ref.Kind != nil && *ref.Kind != "Service":
		return out, nil, "", "kind " + quote(string(*ref.Kind)) + " is not supported", string(gatewayv1.RouteReasonInvalidKind)
	}
	// As for a backend: another namespace needs its consent, checked before
	// the Service is looked up so that the answer tells nothing about it.
	target := backendNamespace(namespace, gatewayv1.HTTPBackendRef{BackendRef: gatewayv1.BackendRef{BackendObjectReference: ref}})
	switch {
	case !dnsLabel(target):
		return out, nil, "", "the mirror's namespace is not a valid name", notFound
	case !ServiceGranted(in.Grants, kind, namespace, target, string(ref.Name)):
		return out, nil, "", "the mirror is in another namespace, and no ReferenceGrant there permits it", string(gatewayv1.RouteReasonRefNotPermitted)
	case ref.Port == nil:
		return out, nil, "", "no port", notFound
	case *ref.Port < 1 || *ref.Port > 65535:
		return out, nil, "", "the port is out of range", notFound
	}
	b, reason, why, more := resolveBackend(in, namespace, target, string(ref.Name), *ref.Port, grpc)
	if reason != "" {
		if why != "" {
			return out, nil, "", reason, string(why)
		}
		return out, nil, "", reason, notFound
	}
	// The generator's own checks, such as addresses a backend must not have.
	probe := envoycfg.Route{Name: "probe", PathPrefix: "/", Backend: b, GRPC: grpc}
	if problems := envoycfg.ValidateRoute(probe, false); len(problems) > 0 {
		return out, nil, "", strings.Join(problems, "; "), notFound
	}
	out.Backend = b
	return out, append(notes, more...), "", "", ""
}
