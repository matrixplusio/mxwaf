package mgmtapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

// authOnlyOIDC is why the API writes AuthPolicies' sign-in alone: a JWT or
// an authorization service stays with kubectl, where the one who writes it
// also holds the keys and the service it names.
const authOnlyOIDC = "the API writes an AuthPolicy's sign-in (oidc) only; jwt and extAuth are written with kubectl"

// authWrites writes AuthPolicies whose spec is a sign-in. The client
// secret is never written here: the policy names a Secret of its namespace
// that the installer makes, and its status says whether it is usable.
var authWrites = writeKind{
	kind:     "AuthPolicy",
	specType: reflect.TypeFor[v1alpha1.AuthPolicySpec](),
	check: func(spec []byte) ([]string, error) {
		var s v1alpha1.AuthPolicySpec
		if err := decodeStrict(spec, &s); err != nil {
			return nil, err
		}
		return authProblems(s), nil
	},
	relax: func(before, after []byte) (bool, bool) {
		var b, a v1alpha1.AuthPolicySpec
		if before != nil && json.Unmarshal(before, &b) != nil || after != nil && json.Unmarshal(after, &a) != nil {
			return true, true
		}
		switch {
		case after == nil:
			// The route loses its sign-in, or another policy on it, held
			// back as conflicting, takes over.
			return true, false
		case before == nil:
			return false, false
		}
		// Any change can widen who signs in (another issuer, client or key
		// set) or move the sign-in off a route.
		bs, _ := json.Marshal(b)
		as, _ := json.Marshal(a)
		return !bytes.Equal(bs, as), false
	},
	fromJSON: func(obj []byte) (policyView, error) {
		var p v1alpha1.AuthPolicy
		if err := json.Unmarshal(obj, &p); err != nil {
			return policyView{}, err
		}
		return view(p.ObjectMeta, p.Spec, p.Status.Conditions), nil
	},
	current: func(r *http.Request, rd client.Reader, ns, name string) (string, string, []byte, error) {
		var p v1alpha1.AuthPolicy
		if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
			return "", "", nil, err
		}
		spec, err := json.Marshal(p.Spec)
		return p.ResourceVersion, string(p.UID), spec, err
	},
	// A replace writes the whole spec: a policy with a JWT or an
	// authorization service would lose them.
	editable: func(spec []byte) string { return kubectlOnly(spec, "edit") },
	// Nor are they removed: the route would be left without them.
	removable: func(spec []byte) string { return kubectlOnly(spec, "delete") },
	guard:     authGuard,
}

func kubectlOnly(spec []byte, verb string) string {
	var s v1alpha1.AuthPolicySpec
	if json.Unmarshal(spec, &s) != nil {
		return "the stored policy does not read; " + verb + " it with kubectl"
	}
	if s.JWT != nil || s.ExtAuth != nil {
		return "this policy has jwt or extAuth, which the API does not write; " + verb + " it with kubectl"
	}
	return ""
}

// authGuard keeps a write to its own route. Of several AuthPolicies on one
// route the oldest applies, so a sign-in moved, or made, onto a route that
// another policy holds could take over from a JWT or an authorization
// service: one route has one policy here, and a replace keeps its target.
// Not reading the cache refuses.
func authGuard(r *http.Request, g guardContext, ns, name string, spec []byte) (int, string) {
	var s v1alpha1.AuthPolicySpec
	if json.Unmarshal(spec, &s) != nil {
		return http.StatusUnprocessableEntity, "the spec does not read"
	}
	var l v1alpha1.AuthPolicyList
	if err := g.rd.List(r.Context(), &l, client.InNamespace(ns)); err != nil {
		return http.StatusServiceUnavailable, "the AuthPolicies of the namespace could not be read; try again"
	}
	var own *v1alpha1.AuthPolicy
	for i := range l.Items {
		p := &l.Items[i]
		if p.Name == name {
			own = p
			continue
		}
		if p.Spec.TargetRef.Name == s.TargetRef.Name {
			return http.StatusConflict, "AuthPolicy " + p.Name + " already applies to HTTPRoute " + s.TargetRef.Name + "; a route takes one"
		}
	}
	if g.op == opReplace {
		if own == nil {
			return http.StatusConflict, "the object is not yet known here; read it again"
		}
		if own.Spec.TargetRef != s.TargetRef {
			return http.StatusConflict, "a sign-in keeps its route: delete it and create one for the other route"
		}
	}
	return 0, ""
}

// authProblems are what the control plane can tell of a sign-in without
// the cluster: the rest (the Secret, CA and keys, the allow-list, the
// route) is judged when the policy is applied, in its status.
func authProblems(s v1alpha1.AuthPolicySpec) []string {
	if s.JWT != nil || s.ExtAuth != nil {
		return []string{authOnlyOIDC}
	}
	o := s.OIDC
	if o == nil {
		return []string{"oidc is required"}
	}
	var out []string
	if s.TargetRef.Group != "gateway.networking.k8s.io" || s.TargetRef.Kind != "HTTPRoute" || s.TargetRef.Name == "" {
		out = append(out, "targetRef must name an HTTPRoute of the namespace")
	}
	if !dnsSubdomain(o.ClientSecretRef.Name) {
		out = append(out, "clientSecretRef.name must be a Secret name (a DNS-1123 subdomain)")
	}
	for _, c := range append(slices.Clone(o.CACertificateRefs), o.JWKS.CACertificateRefs...) {
		if !dnsSubdomain(c.Name) {
			out = append(out, "caCertificateRefs names must be ConfigMap names (DNS-1123 subdomains)")
			break
		}
	}
	if c := o.JWKS.ConfigMapRef; c != nil && !dnsSubdomain(c.Name) {
		out = append(out, "jwks.configMapRef.name must be a ConfigMap name (a DNS-1123 subdomain)")
	}
	for _, e := range []struct{ what, v string }{
		{"authorizationEndpoint", o.AuthorizationEndpoint}, {"tokenEndpoint", o.TokenEndpoint}, {"endSessionEndpoint", o.EndSessionEndpoint},
	} {
		if e.v == "" && e.what == "endSessionEndpoint" {
			continue
		}
		if !strings.HasPrefix(e.v, "https://") || !envoycfg.URLChars(e.v) || strings.ContainsAny(e.v, "?#") {
			out = append(out, e.what+" must be https://host[:port]/path, without query or fragment")
		}
	}
	if o.Issuer == "" || o.ClientID == "" {
		out = append(out, "issuer and clientID are required")
	}
	// Keys from a Service of another namespace need its ReferenceGrant;
	// accounts write as the control plane, so the API keeps to the policy's
	// own namespace and leaves the rest to kubectl.
	if r := o.JWKS.BackendRef; r != nil && r.Namespace != nil && *r.Namespace != "" {
		out = append(out, "jwks.backendRef.namespace is written with kubectl; the API takes a Service of the policy's namespace")
	}
	if len(o.CACertificateRefs) == 0 {
		out = append(out, "caCertificateRefs are required: they verify the token endpoint")
	}
	if !slices.Contains(o.Scopes, "openid") {
		out = append(out, "the scopes must include openid")
	}
	redirect, signout := o.RedirectPath, o.SignoutPath
	if redirect == "" {
		redirect = envoycfg.DefaultOIDCRedirectPath
	}
	if signout == "" {
		signout = envoycfg.DefaultOIDCSignoutPath
	}
	if redirect == signout {
		out = append(out, "redirectPath and signoutPath must differ")
	}
	return out
}

var dnsSubdomainRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

func dnsSubdomain(s string) bool { return len(s) <= 253 && dnsSubdomainRE.MatchString(s) }
