package kube

import (
	"regexp"
	"strconv"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// source is a route of either kind in the form the conversion works on. A
// GRPCRoute becomes an HTTPRoute with the same parents, hostnames and
// backends, and its gRPC method matches turned into paths, so that both
// kinds share one set of rules for attachment, hostnames, conflicts and
// quotas.
type source struct {
	kind  string
	route *gatewayv1.HTTPRoute
	grpc  bool
	// matchProblems says why a gRPC match cannot be served, by rule and
	// match; its place in route holds an empty match.
	matchProblems map[[2]int]string
}

// GRPCRouteRef names a GRPCRoute as route owners and attachments do.
func GRPCRouteRef(namespace, name string) policy.ObjectRef {
	return policy.GRPCRouteRef(namespace, name)
}

func (s source) ref() policy.ObjectRef {
	if s.grpc {
		return GRPCRouteRef(s.route.Namespace, s.route.Name)
	}
	return policy.ObjectRef{Namespace: s.route.Namespace, Name: s.route.Name}
}

// What a gRPC service and method may be, as Gateway API's own validation
// has it; checked again because objects are not trusted to have been
// through the API server.
var (
	grpcService = regexp.MustCompile(`^(?i)\.?[a-z_][a-z_0-9]*(\.[a-z_][a-z_0-9]*)*$`)
	grpcMethod  = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*$`)
)

func fromGRPC(g *gatewayv1.GRPCRoute) source {
	h := &gatewayv1.HTTPRoute{ObjectMeta: g.ObjectMeta}
	h.Spec.CommonRouteSpec = g.Spec.CommonRouteSpec
	h.Spec.Hostnames = g.Spec.Hostnames
	s := source{kind: "GRPCRoute", route: h, grpc: true, matchProblems: map[[2]int]string{}}
	for ri, gr := range g.Spec.Rules {
		var r gatewayv1.HTTPRouteRule
		r.Filters = fromGRPCFilters(gr.Filters)
		r.SessionPersistence = gr.SessionPersistence
		for _, b := range gr.BackendRefs {
			r.BackendRefs = append(r.BackendRefs, gatewayv1.HTTPBackendRef{
				BackendRef: b.BackendRef,
				Filters:    fromGRPCFilters(b.Filters),
			})
		}
		for mi, gm := range gr.Matches {
			m, reason := grpcMatch(gm)
			if reason != "" {
				s.matchProblems[[2]int{ri, mi}] = reason
			}
			r.Matches = append(r.Matches, m)
		}
		h.Spec.Rules = append(h.Spec.Rules, r)
	}
	return s
}

// fromGRPCFilters carries a GRPCRoute's filters over as the HTTPRoute
// filters of the same names and settings. A type that is not one of them
// keeps its name and loses its settings, so that it is refused, with its
// name, rather than ignored.
func fromGRPCFilters(fs []gatewayv1.GRPCRouteFilter) []gatewayv1.HTTPRouteFilter {
	if fs == nil {
		return nil
	}
	out := make([]gatewayv1.HTTPRouteFilter, len(fs))
	for i, f := range fs {
		h := gatewayv1.HTTPRouteFilter{Type: gatewayv1.HTTPRouteFilterType(f.Type)}
		switch f.Type {
		case gatewayv1.GRPCRouteFilterRequestHeaderModifier, gatewayv1.GRPCRouteFilterResponseHeaderModifier, gatewayv1.GRPCRouteFilterRequestMirror:
			h.RequestHeaderModifier, h.ResponseHeaderModifier, h.RequestMirror = f.RequestHeaderModifier, f.ResponseHeaderModifier, f.RequestMirror
		}
		h.ExtensionRef = f.ExtensionRef
		out[i] = h
	}
	return out
}

// grpcMatch turns a gRPC match into a path and headers. A gRPC method is
// the path /service/method. A method without its service would need a
// regular expression, which is not supported (see envoycfg).
func grpcMatch(gm gatewayv1.GRPCRouteMatch) (gatewayv1.HTTPRouteMatch, string) {
	var m gatewayv1.HTTPRouteMatch
	for _, h := range gm.Headers {
		hm := gatewayv1.HTTPHeaderMatch{Name: gatewayv1.HTTPHeaderName(h.Name), Value: h.Value}
		if h.Type != nil {
			t := gatewayv1.HeaderMatchType(*h.Type)
			hm.Type = &t
		}
		m.Headers = append(m.Headers, hm)
	}
	mm := gm.Method
	if mm == nil {
		return m, ""
	}
	if mm.Type != nil && *mm.Type != gatewayv1.GRPCMethodMatchExact {
		return gatewayv1.HTTPRouteMatch{}, "method match type " + quote(string(*mm.Type)) + " is not supported"
	}
	service, method := "", ""
	if mm.Service != nil {
		service = *mm.Service
	}
	if mm.Method != nil {
		method = *mm.Method
	}
	switch {
	case service == "" && method == "":
		return gatewayv1.HTTPRouteMatch{}, "a method match needs a service or a method"
	case service == "":
		return gatewayv1.HTTPRouteMatch{}, "a method match without its service is not supported"
	case !grpcService.MatchString(service) || len(service) > 1000:
		return gatewayv1.HTTPRouteMatch{}, "service " + quote(service) + " is not a valid gRPC service name"
	case method != "" && !grpcMethod.MatchString(method):
		return gatewayv1.HTTPRouteMatch{}, "method " + quote(method) + " is not a valid gRPC method name"
	}
	exact, prefix := gatewayv1.PathMatchExact, gatewayv1.PathMatchPathPrefix
	if method != "" {
		m.Path = &gatewayv1.HTTPPathMatch{Type: &exact, Value: ptrTo("/" + service + "/" + method)}
	} else {
		m.Path = &gatewayv1.HTTPPathMatch{Type: &prefix, Value: ptrTo("/" + service)}
	}
	return m, ""
}

func ptrTo[T any](v T) *T { return &v }

// grpcRouteName is the generated name of a gRPC route's rule and match,
// apart from the names an HTTPRoute of the same name gets.
func grpcRouteName(namespace, name string, rule, match int) string {
	return joinName(namespace, name, ".g"+strconv.Itoa(rule)+"-m"+strconv.Itoa(match))
}
