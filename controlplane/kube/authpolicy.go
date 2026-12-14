package kube

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// JWKSKey is the key of a ConfigMap holding a JSON Web Key Set.
const JWKSKey = "jwks.json"

// Reasons of an AuthPolicy's Accepted condition.
const (
	AuthPolicyAccepted       = "Accepted"
	AuthPolicyInvalid        = "Invalid"
	AuthPolicyConflicted     = "Conflicted"
	AuthPolicyTargetNotFound = "TargetNotFound"
)

// defaultExtAuthTimeout is a check's timeout when the policy sets none.
const defaultExtAuthTimeout = time.Second

// AuthOutcome is what the AuthPolicy in effect on a route asks: Auth, or,
// when Problem is set, that the route answer 503. A route a policy targets
// is never served without what it asks for.
type AuthOutcome struct {
	Policy  policy.ObjectRef
	Auth    *envoycfg.RouteAuth
	Problem string
}

// AuthStatus is what an AuthPolicy's status says.
type AuthStatus struct {
	Reason, Message string
}

// AuthPolicies is the outcome of resolving every AuthPolicy.
type AuthPolicies struct {
	byRoute map[policy.ObjectRef]AuthOutcome
	Status  map[policy.ObjectRef]AuthStatus
}

// For gives the policy in effect on an HTTPRoute.
func (a AuthPolicies) For(route policy.ObjectRef) (AuthOutcome, bool) {
	o, ok := a.byRoute[route]
	return o, ok
}

// HostPattern is one entry of the installation's allow-list of hosts that
// keys may be fetched from: an exact host name, or with Wildcard any name
// strictly below Host. Port 443 unless one is given.
type HostPattern struct {
	Host     string
	Wildcard bool
	Port     uint32
}

// HostAllowlist is that list; empty allows no URL.
type HostAllowlist []HostPattern

// ParseHostAllowlist reads "host[:port],*.domain[:port],...". Names only,
// with at least one dot: no addresses, no single labels such as a Service
// name, which would reach into the cluster.
func ParseHostAllowlist(s string) (HostAllowlist, error) {
	var out HostAllowlist
	for _, e := range strings.Split(s, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		p := HostPattern{Port: 443}
		host := e
		if h, port, ok := strings.Cut(e, ":"); ok {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("%q: the port is not valid", e)
			}
			host, p.Port = h, uint32(n)
		}
		if rest, ok := strings.CutPrefix(host, "*."); ok {
			p.Wildcard, host = true, rest
		}
		if !externalHostName(host) {
			return nil, fmt.Errorf("%q: not a host name with a dot (addresses are not accepted)", e)
		}
		p.Host = host
		out = append(out, p)
	}
	return out, nil
}

// externalHostName accepts a lower-case DNS name with at least one dot and
// not an address in any spelling.
func externalHostName(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil || !dnsName(h) || !strings.Contains(h, ".") || h != strings.ToLower(h) {
		return false
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	return strings.Trim(last, "0123456789") != "" && !strings.HasPrefix(last, "0x")
}

// Allows says whether keys may be fetched from host on port.
func (a HostAllowlist) Allows(host string, port uint32) bool {
	for _, p := range a {
		if p.Port != port {
			continue
		}
		if p.Host == host && !p.Wildcard || p.Wildcard && strings.HasSuffix(host, "."+p.Host) {
			return true
		}
	}
	return false
}

// AuthConfigMapRefs lists the ConfigMaps the policies name, for reading.
func AuthConfigMapRefs(items []v1alpha1.AuthPolicy) []policy.ObjectRef {
	var out []policy.ObjectRef
	add := func(ns, name string) {
		r := policy.ObjectRef{Namespace: ns, Name: name}
		if !containsRef(out, r) {
			out = append(out, r)
		}
	}
	keys := func(ns string, k v1alpha1.JWKSSource) {
		if k.ConfigMapRef != nil {
			add(ns, k.ConfigMapRef.Name)
		}
		for _, c := range k.CACertificateRefs {
			add(ns, c.Name)
		}
	}
	for i := range items {
		p := &items[i]
		if p.Spec.JWT != nil {
			for _, pr := range p.Spec.JWT.Providers {
				keys(p.Namespace, pr.JWKS)
			}
		}
		if o := p.Spec.OIDC; o != nil {
			keys(p.Namespace, o.JWKS)
			for _, c := range o.CACertificateRefs {
				add(p.Namespace, c.Name)
			}
		}
	}
	return out
}

// AuthServiceRefs gives, by the HTTPRoute each policy targets, the Services
// it names (keys from a Service, the authorization service), in any
// namespace: whether a grant allows one is for the reader to judge, as for
// a route's backends.
func AuthServiceRefs(items []v1alpha1.AuthPolicy) map[policy.ObjectRef][]policy.ObjectRef {
	out := map[policy.ObjectRef][]policy.ObjectRef{}
	for i := range items {
		p := &items[i]
		route := policy.ObjectRef{Namespace: p.Namespace, Name: p.Spec.TargetRef.Name}
		add := func(b *v1alpha1.AuthBackendRef) {
			if b == nil {
				return
			}
			ns := p.Namespace
			if b.Namespace != nil && *b.Namespace != "" {
				ns = *b.Namespace
			}
			ref := policy.ObjectRef{Namespace: ns, Name: b.Name}
			if !containsRef(out[route], ref) {
				out[route] = append(out[route], ref)
			}
		}
		if p.Spec.JWT != nil {
			for _, pr := range p.Spec.JWT.Providers {
				add(pr.JWKS.BackendRef)
			}
		}
		if p.Spec.ExtAuth != nil {
			add(&p.Spec.ExtAuth.BackendRef)
		}
		if p.Spec.OIDC != nil {
			add(p.Spec.OIDC.JWKS.BackendRef)
		}
	}
	return out
}

// ResolveAuthPolicies works out the policy in effect on each HTTPRoute. A
// policy reaches only a route of its own namespace. Of several on one route
// the oldest takes it (then the first by name), valid or not: a newer one
// cannot take a route over, and an invalid one closes it (503) rather than
// leave it without authentication.
func ResolveAuthPolicies(items []v1alpha1.AuthPolicy, in Input, allow HostAllowlist) AuthPolicies {
	return ResolveAuthPoliciesPast(items, in, allow, nil)
}

// ResolveAuthPoliciesPast is ResolveAuthPolicies with the policies past
// their namespace's quota: each, unread, closes its route (503) like an
// invalid one, rather than leave it without authentication.
func ResolveAuthPoliciesPast(items []v1alpha1.AuthPolicy, in Input, allow HostAllowlist, past map[policy.ObjectRef]string) AuthPolicies {
	out := AuthPolicies{byRoute: map[policy.ObjectRef]AuthOutcome{}, Status: map[policy.ObjectRef]AuthStatus{}}
	order := make([]*v1alpha1.AuthPolicy, 0, len(items))
	for i := range items {
		order = append(order, &items[i])
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			return a.CreationTimestamp.Before(&b.CreationTimestamp)
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	// Whether a target exists is a fact of the cluster, not of the Gateway
	// being looked at: judged by in.Routes alone, each Gateway would call
	// the routes of the others missing, and their writes would undo each
	// other's.
	routes := in.ClusterHTTPRoutes
	if routes == nil {
		routes = map[policy.ObjectRef]bool{}
		for _, r := range in.Routes {
			if r != nil {
				routes[policy.ObjectRef{Namespace: r.Namespace, Name: r.Name}] = true
			}
		}
	}
	for _, p := range order {
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		t := p.Spec.TargetRef
		if t.Group != gatewayv1.GroupName || t.Kind != "HTTPRoute" || !dnsName(t.Name) {
			out.Status[ref] = AuthStatus{AuthPolicyInvalid, "the target must be an HTTPRoute of the policy's namespace"}
			continue
		}
		target := policy.ObjectRef{Namespace: p.Namespace, Name: t.Name}
		if prev, taken := out.byRoute[target]; taken {
			out.Status[ref] = AuthStatus{AuthPolicyConflicted, "AuthPolicy " + safe(prev.Policy.Name) + " is older and targets the same route"}
			continue
		}
		if why, over := past[ref]; over {
			out.byRoute[target] = AuthOutcome{Policy: ref, Problem: why}
			out.Status[ref] = AuthStatus{ReasonOverQuota, why + "; the route answers 503"}
			continue
		}
		auth, problem := judgeAuth(p, in, allow)
		o := AuthOutcome{Policy: ref, Auth: auth, Problem: problem}
		if problem != "" {
			o.Auth = nil
		}
		out.byRoute[target] = o
		switch {
		case problem != "":
			out.Status[ref] = AuthStatus{AuthPolicyInvalid, problem + "; the route answers 503"}
		case !routes[target]:
			out.Status[ref] = AuthStatus{AuthPolicyTargetNotFound, "HTTPRoute " + safe(t.Name) + " does not exist"}
		default:
			out.Status[ref] = AuthStatus{AuthPolicyAccepted, "applied to the route wherever it is served"}
		}
	}
	return out
}

// judgeAuth checks one policy and gives the route's authentication, or
// says why it cannot be applied.
func judgeAuth(p *v1alpha1.AuthPolicy, in Input, allow HostAllowlist) (*envoycfg.RouteAuth, string) {
	s := p.Spec
	if s.JWT == nil && s.ExtAuth == nil && s.OIDC == nil {
		return nil, "none of jwt, extAuth and oidc is set"
	}
	auth := &envoycfg.RouteAuth{}
	if s.OIDC != nil {
		o, problem := judgeOIDC(p, in)
		if problem != "" {
			return nil, "oidc: " + problem
		}
		auth.OIDC = o
	}
	if s.JWT != nil {
		j := &envoycfg.JWTAuth{Policy: joinName(p.Namespace, p.Name, "")}
		if n := len(s.JWT.Providers); n == 0 || n > envoycfg.MaxJWTProviders {
			return nil, fmt.Sprintf("jwt: 1 to %d providers", envoycfg.MaxJWTProviders)
		}
		for _, pr := range s.JWT.Providers {
			provider, problem := judgeProvider(p.Namespace, pr, in, allow)
			if problem != "" {
				return nil, "jwt provider " + quote(pr.Name) + ": " + problem
			}
			j.Providers = append(j.Providers, provider)
		}
		auth.JWT = j
	}
	if e := s.ExtAuth; e != nil {
		ext, problem := judgeExtAuth(p.Namespace, e, in)
		if problem != "" {
			return nil, "extAuth: " + problem
		}
		auth.ExtAuth = ext
	}
	// What is left to check is the generator's; a probe route asks it. A
	// sign-in's host names come from the route it is applied to, and a
	// route not yet seen has none: the probe gives it one.
	probeAuth := auth.Clone()
	if probeAuth.OIDC != nil && len(probeAuth.OIDC.Domains) == 0 {
		probeAuth.OIDC.Domains = []string{"probe.invalid"}
	}
	probe := envoycfg.Route{Name: "probe", PathPrefix: "/", Backend: envoycfg.Backend{Name: "probe", Endpoints: []envoycfg.Endpoint{{Host: "192.0.2.1", Port: 80}}}, Auth: probeAuth}
	if problems := envoycfg.ValidateRoute(probe, false); len(problems) > 0 {
		return nil, strings.Join(problems, "; ")
	}
	return auth, ""
}

// authService resolves a Service reference of a policy as a route's backend
// would be: in the policy's namespace, or another with a ReferenceGrant for
// HTTPRoutes of the policy's namespace.
func authService(namespace string, ref v1alpha1.AuthBackendRef, in Input, grpc bool) (envoycfg.Backend, string, string) {
	ns := namespace
	if ref.Namespace != nil && *ref.Namespace != "" {
		ns = *ref.Namespace
	}
	if !dnsLabel(ns) || !dnsLabel(ref.Name) {
		return envoycfg.Backend{}, "", "the Service reference is not valid"
	}
	if !ServiceGranted(in.Grants, "HTTPRoute", namespace, ns, ref.Name) {
		return envoycfg.Backend{}, "", "Service " + safe(ns) + "/" + safe(ref.Name) + " is in another namespace and no ReferenceGrant allows it"
	}
	if ref.Port < 1 || ref.Port > 65535 {
		return envoycfg.Backend{}, "", "the port is out of range"
	}
	// Its authority is the Service's cluster name, which an alias does not
	// answer to; and what authenticates is kept inside the cluster.
	if in.Services[policy.ObjectRef{Namespace: ns, Name: ref.Name}].ExternalName {
		return envoycfg.Backend{}, "", "Service " + safe(ns) + "/" + safe(ref.Name) + " is of type ExternalName, which authentication does not use"
	}
	b, problem, _, _ := resolveBackend(in, namespace, ns, ref.Name, ref.Port, grpc)
	if problem != "" {
		return envoycfg.Backend{}, "", problem
	}
	return b, ref.Name + "." + ns + ".svc", ""
}

func judgeProvider(namespace string, pr v1alpha1.JWTProvider, in Input, allow HostAllowlist) (envoycfg.JWTProvider, string) {
	out := envoycfg.JWTProvider{Name: pr.Name, Issuer: pr.Issuer, Audiences: slices.Clone(pr.Audiences), ForwardToken: pr.ForwardToken}
	seen := map[string]bool{}
	for _, c := range pr.ClaimToHeaders {
		if seen[c.Header] {
			return out, "header " + quote(c.Header) + " is named twice"
		}
		seen[c.Header] = true
		out.ClaimHeaders = append(out.ClaimHeaders, envoycfg.ClaimHeader{Claim: c.Claim, Header: c.Header})
	}
	k := pr.JWKS
	n := 0
	for _, set := range []bool{k.ConfigMapRef != nil, k.BackendRef != nil, k.URI != ""} {
		if set {
			n++
		}
	}
	if n != 1 {
		return out, "jwks: exactly one of configMapRef, backendRef and uri"
	}
	if len(k.CACertificateRefs) > 0 && k.URI == "" {
		return out, "jwks: caCertificateRefs go with uri only"
	}
	switch {
	case k.ConfigMapRef != nil:
		if !in.ConfigMapsReadable {
			return out, "this installation does not read ConfigMaps (gateway.backendTLSPolicy is false); fetch the keys from a Service or URL instead"
		}
		v, ok := in.ConfigMaps[policy.ObjectRef{Namespace: namespace, Name: k.ConfigMapRef.Name}][JWKSKey]
		if !ok {
			return out, "ConfigMap " + safe(k.ConfigMapRef.Name) + " does not exist or has no " + JWKSKey
		}
		if err := envoycfg.CheckJWKS([]byte(v)); err != nil {
			return out, "ConfigMap " + safe(k.ConfigMapRef.Name) + ": " + err.Error()
		}
		out.LocalJWKS = v
	case k.BackendRef != nil:
		b, authority, problem := authService(namespace, *k.BackendRef, in, false)
		if problem != "" {
			return out, "jwks: " + problem
		}
		scheme := "http"
		if b.TLS != nil {
			scheme = "https"
		}
		out.RemoteJWKS = &envoycfg.RemoteJWKS{URI: scheme + "://" + authority + ":" + strconv.Itoa(int(k.BackendRef.Port)) + k.Path, Backend: b}
	default:
		remote, problem := externalJWKS(namespace, k, in, allow)
		if problem != "" {
			return out, "jwks: " + problem
		}
		out.RemoteJWKS = remote
	}
	return out, ""
}

// externalJWKS checks a key URL outside the cluster: HTTPS to a host the
// installation allows, verified with the policy's CA certificates (the
// gateway image's own CA bundle is not relied on) and the host name.
func externalJWKS(namespace string, k v1alpha1.JWKSSource, in Input, allow HostAllowlist) (*envoycfg.RemoteJWKS, string) {
	u, err := url.Parse(k.URI)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" || u.Path[0] != '/' {
		return nil, "the uri must be https://host[:port]/path, without credentials, query or fragment"
	}
	host := u.Hostname()
	if !externalHostName(host) {
		return nil, "the uri's host must be a lower-case host name, not an address"
	}
	port := uint32(443)
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return nil, "the uri's port is not valid"
		}
		port = uint32(n)
	}
	if !allow.Allows(host, port) {
		return nil, "host " + quote(host) + " port " + strconv.Itoa(int(port)) + " is not in the installation's allow-list for key URLs (controlplane.auth.jwksAllowedHosts)"
	}
	if len(k.CACertificateRefs) == 0 || len(k.CACertificateRefs) > 8 {
		return nil, "an https uri needs 1 to 8 caCertificateRefs"
	}
	if !in.ConfigMapsReadable {
		return nil, "this installation does not read ConfigMaps (gateway.backendTLSPolicy is false), so the CA certificates cannot be had"
	}
	var bundle []byte
	for _, c := range k.CACertificateRefs {
		pem, ok := in.ConfigMaps[policy.ObjectRef{Namespace: namespace, Name: c.Name}][CAKey]
		if !ok {
			return nil, "ConfigMap " + safe(c.Name) + " does not exist or has no " + CAKey
		}
		if err := envoycfg.CheckCABundle([]byte(pem)); err != nil {
			return nil, "ConfigMap " + safe(c.Name) + ": " + err.Error()
		}
		bundle = append(bundle, strings.TrimSpace(pem)+"\n"...)
	}
	if err := envoycfg.CheckCABundle(bundle); err != nil {
		return nil, "the CA certificates together: " + err.Error()
	}
	b := envoycfg.Backend{
		Name: externalJWKSName(host, port, bundle),
		// Fully qualified, so that the proxy's resolver looks up this name
		// and not a cluster name under its search domains, which a tenant
		// with a namespace named as its last label could answer. The TLS
		// name is the host as written.
		Endpoints: []envoycfg.Endpoint{{Host: host + ".", Port: port}},
		TLS:       &envoycfg.UpstreamTLS{ServerName: host, CAPEM: bundle},
	}
	uri := "https://" + host
	if port != 443 {
		uri += ":" + strconv.Itoa(int(port))
	}
	return &envoycfg.RemoteJWKS{URI: uri + u.EscapedPath(), Backend: b}, ""
}

// externalJWKSName names the cluster keys are fetched through from outside
// the cluster. Policies of different namespaces may name the same URL with
// different CAs, and one name is one cluster: the digest of everything that
// shapes the connection (host, port, CA) keeps each policy on the CA it
// gave, rather than on whichever policy came first. The name ends in
// "jwks", which no Service backend's does.
func externalJWKSName(host string, port uint32, ca []byte) string {
	h := sha256.New()
	h.Write([]byte(host))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(int(port))))
	h.Write([]byte{0})
	h.Write(ca)
	sum := hex.EncodeToString(h.Sum(nil))
	name := host + "." + strconv.Itoa(int(port)) + ".x" + sum[:24] + ".jwks"
	if len(name) > 253 {
		name = "x" + sum + ".jwks"
	}
	return name
}

func judgeExtAuth(namespace string, e *v1alpha1.ExtAuth, in Input) (*envoycfg.ExtAuth, string) {
	var grpc bool
	switch e.Protocol {
	case v1alpha1.ExtAuthProtocolGRPC:
		grpc = true
	case v1alpha1.ExtAuthProtocolHTTP:
	default:
		return nil, "protocol must be GRPC or HTTP"
	}
	if e.HTTP != nil && grpc {
		return nil, "http goes with protocol HTTP only"
	}
	timeout := defaultExtAuthTimeout
	if e.Timeout != nil {
		d, ok := parseDuration(gatewayv1.Duration(*e.Timeout))
		if !ok || d < envoycfg.MinExtAuthTimeout || d > envoycfg.MaxExtAuthTimeout {
			return nil, "timeout must be from 100ms to 10s"
		}
		timeout = d
	}
	b, authority, problem := authService(namespace, e.BackendRef, in, grpc)
	if problem != "" {
		return nil, problem
	}
	out := &envoycfg.ExtAuth{GRPC: grpc, Backend: b, Authority: authority, Timeout: timeout}
	if e.HTTP != nil {
		out.PathPrefix = e.HTTP.Path
		out.ResponseHeaders = slices.Clone(e.HTTP.AllowedResponseHeaders)
	}
	return out, ""
}
