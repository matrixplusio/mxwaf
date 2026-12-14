package kube

import (
	"crypto/hkdf"
	"crypto/sha256"
	"net/url"
	"slices"
	"strconv"
	"strings"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// OIDCInput is what the sign-ins of AuthPolicies need from the
// installation: the hosts their endpoints may be on, the master key their
// cookie keys are derived from, and the client secrets they name.
type OIDCInput struct {
	Allowed HostAllowlist
	// Key is the master key; without it no sign-in is applied.
	Key []byte
	// ClientSecrets are the client-secret entries of the Secrets of type
	// mxwaf.matrixplus.io/oidc-client the policies name; a Secret of
	// another type is not here.
	ClientSecrets map[policy.ObjectRef][]byte
}

// OIDCSecretRefs lists the Secrets the policies' sign-ins name.
func OIDCSecretRefs(items []v1alpha1.AuthPolicy) []policy.ObjectRef {
	var out []policy.ObjectRef
	for i := range items {
		p := &items[i]
		if p.Spec.OIDC == nil {
			continue
		}
		r := policy.ObjectRef{Namespace: p.Namespace, Name: p.Spec.OIDC.ClientSecretRef.Name}
		if !containsRef(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// OIDCCookieKey derives a policy's cookie key from the master key and the
// policy's UID: the same on every replica, another for a policy made again
// under the same name, so that its old cookies stop working.
func OIDCCookieKey(master []byte, uid string) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, "mxwaf-oidc-hmac/"+uid, envoycfg.OIDCHMACKeyBytes)
}

// externalEndpoint checks an endpoint of the provider: https to a host the
// installation allows. It gives the endpoint as written out again from its
// parts, which is what the proxy gets: Envoy parses the authorization
// endpoint when it loads the routes and refuses the whole route table over
// one it cannot parse, and Go's parser lets some through ("host:" without a
// port, for one).
func externalEndpoint(raw, what string, allow HostAllowlist) (uri, host string, port uint32, problem string) {
	if !envoycfg.URLChars(raw) {
		return "", "", 0, what + " holds a character a URL may not, unescaped"
	}
	u, err := url.Parse(raw)
	if err != nil || strings.HasSuffix(u.Host, ":") || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" || u.Path[0] != '/' {
		return "", "", 0, what + " must be https://host[:port]/path, without credentials, query or fragment"
	}
	host = u.Hostname()
	if !externalHostName(host) {
		return "", "", 0, what + "'s host must be a lower-case host name, not an address"
	}
	port = 443
	if ps := u.Port(); ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return "", "", 0, what + "'s port is not valid"
		}
		port = uint32(n)
	}
	if !allow.Allows(host, port) {
		return "", "", 0, what + ": host " + quote(host) + " port " + strconv.Itoa(int(port)) + " is not in the installation's allow-list for sign-in providers (controlplane.auth.oidcAllowedHosts)"
	}
	uri = "https://" + host
	if port != 443 {
		uri += ":" + strconv.Itoa(int(port))
	}
	return uri + u.EscapedPath(), host, port, ""
}

// routeHostnames are the host names an HTTPRoute names, which a sign-in's
// redirects are held to.
func routeHostnames(in Input, ref policy.ObjectRef) ([]string, bool) {
	hostnames := func(r *gatewayv1.HTTPRoute) []string {
		var out []string
		for _, h := range r.Spec.Hostnames {
			out = append(out, strings.ToLower(string(h)))
		}
		return out
	}
	if in.AuthRoutes != nil {
		if r := in.AuthRoutes[ref]; r != nil {
			return hostnames(r), true
		}
		return nil, false
	}
	for _, r := range in.Routes {
		if r != nil && r.Namespace == ref.Namespace && r.Name == ref.Name {
			return hostnames(r), true
		}
	}
	return nil, false
}

func judgeOIDC(p *v1alpha1.AuthPolicy, in Input) (*envoycfg.OIDCAuth, string) {
	o := p.Spec.OIDC
	if p.Spec.JWT != nil {
		return nil, "jwt and oidc exclude each other: signing in takes the Authorization header"
	}
	if len(in.OIDC.Key) == 0 {
		return nil, "this installation has no OIDC key (controlplane.auth.oidcAllowedHosts unset)"
	}
	if p.UID == "" {
		return nil, "the policy has no UID yet"
	}
	out := &envoycfg.OIDCAuth{
		Policy:                joinName(p.Namespace, p.Name, ""),
		ClientID:              o.ClientID,
		AuthorizationEndpoint: o.AuthorizationEndpoint,
		TokenEndpoint:         o.TokenEndpoint,
		EndSessionEndpoint:    o.EndSessionEndpoint,
		Scopes:                slices.Clone(o.Scopes),
		RedirectPath:          o.RedirectPath,
		SignoutPath:           o.SignoutPath,
	}
	if out.RedirectPath == "" {
		out.RedirectPath = envoycfg.DefaultOIDCRedirectPath
	}
	if out.SignoutPath == "" {
		out.SignoutPath = envoycfg.DefaultOIDCSignoutPath
	}
	if !slices.Contains(o.Scopes, "openid") {
		return nil, "the scopes must include openid"
	}
	hosts, found := routeHostnames(in, policy.ObjectRef{Namespace: p.Namespace, Name: p.Spec.TargetRef.Name})
	if found && len(hosts) == 0 {
		return nil, "the HTTPRoute names no hostnames: a sign-in needs them, as its redirects may go to them alone"
	}
	out.Domains = hosts
	var problem string
	if out.AuthorizationEndpoint, _, _, problem = externalEndpoint(o.AuthorizationEndpoint, "the authorization endpoint", in.OIDC.Allowed); problem != "" {
		return nil, problem
	}
	if o.EndSessionEndpoint != "" {
		if out.EndSessionEndpoint, _, _, problem = externalEndpoint(o.EndSessionEndpoint, "the end session endpoint", in.OIDC.Allowed); problem != "" {
			return nil, problem
		}
	}
	var host string
	var port uint32
	if out.TokenEndpoint, host, port, problem = externalEndpoint(o.TokenEndpoint, "the token endpoint", in.OIDC.Allowed); problem != "" {
		return nil, problem
	}
	bundle, problem := caBundle(p.Namespace, o.CACertificateRefs, in)
	if problem != "" {
		return nil, problem
	}
	out.IdP = envoycfg.Backend{
		Name: externalIdPName(host, port, bundle),
		// Fully qualified, so that the proxy's resolver looks up this name
		// and not a cluster name under its search domains, which a tenant
		// with a namespace named as its last label could answer. The TLS
		// name is the host as written.
		Endpoints: []envoycfg.Endpoint{{Host: host + ".", Port: port}},
		TLS:       &envoycfg.UpstreamTLS{ServerName: host, CAPEM: bundle},
	}
	secret, ok := in.OIDC.ClientSecrets[policy.ObjectRef{Namespace: p.Namespace, Name: o.ClientSecretRef.Name}]
	if !ok || len(secret) == 0 {
		return nil, "Secret " + safe(o.ClientSecretRef.Name) + " does not exist, is not of type " + v1alpha1.OIDCClientSecretType + ", or has no " + v1alpha1.OIDCClientSecretKey
	}
	key, err := OIDCCookieKey(in.OIDC.Key, string(p.UID))
	if err != nil {
		return nil, "the cookie key could not be derived"
	}
	out.ClientSecret, out.HMACKey = slices.Clone(secret), key
	out.SecretSum = envoycfg.OIDCSecretSum(out.ClientSecret, out.HMACKey)
	// The ID token's keys and claims, as a JWT provider's; the audience is
	// the client ID.
	provider, problem := judgeProvider(p.Namespace, v1alpha1.JWTProvider{
		Name: "oidc", Issuer: o.Issuer, Audiences: []string{o.ClientID}, JWKS: o.JWKS, ClaimToHeaders: o.ClaimToHeaders,
	}, in, in.OIDC.Allowed)
	if problem != "" {
		return nil, "ID token keys: " + strings.ReplaceAll(problem, "for key URLs (controlplane.auth.jwksAllowedHosts)", "for sign-in providers (controlplane.auth.oidcAllowedHosts)")
	}
	out.IDToken = provider
	return out, ""
}

// caBundle joins a policy's CA certificates (ca.crt of each ConfigMap).
func caBundle(namespace string, refs []v1alpha1.LocalConfigMapRef, in Input) ([]byte, string) {
	if len(refs) == 0 || len(refs) > 8 {
		return nil, "1 to 8 caCertificateRefs are needed"
	}
	if !in.ConfigMapsReadable {
		return nil, "this installation does not read ConfigMaps (gateway.backendTLSPolicy is false), so the CA certificates cannot be had"
	}
	var bundle []byte
	for _, c := range refs {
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
	return bundle, ""
}

// externalIdPName names the cluster a provider's token endpoint is reached
// through, as externalJWKSName does for keys, ending in "oidc".
func externalIdPName(host string, port uint32, ca []byte) string {
	n := externalJWKSName(host, port, ca)
	return strings.TrimSuffix(n, ".jwks") + ".oidc"
}
