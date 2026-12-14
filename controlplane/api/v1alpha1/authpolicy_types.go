package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The limits below are checked again by the control plane, which does not
// rely on the API server having applied them.

// AuthPolicyTargetRef names an HTTPRoute of the policy's own namespace.
type AuthPolicyTargetRef struct {
	// +kubebuilder:validation:Enum=gateway.networking.k8s.io
	Group string `json:"group"`
	// +kubebuilder:validation:Enum=HTTPRoute
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// AuthBackendRef names a Service port in the cluster. Another namespace's
// Service needs a ReferenceGrant there from HTTPRoutes of the policy's
// namespace, as a route's backend would.
type AuthBackendRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +optional
	Namespace *string `json:"namespace,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`
}

// LocalConfigMapRef names a ConfigMap of the policy's own namespace: a
// DNS-1123 subdomain, as Kubernetes names one; nothing else could be found,
// and a name is also what the console copies into a shell command.
type LocalConfigMapRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
}

// JWKSSource is where a provider's public keys come from: exactly one of a
// ConfigMap (key jwks.json), a Service in the cluster, or an HTTPS URL whose
// host the installation allows (--jwks-allowed-hosts).
//
// +kubebuilder:validation:XValidation:rule="(has(self.configMapRef) ? 1 : 0) + (has(self.backendRef) ? 1 : 0) + (has(self.uri) ? 1 : 0) == 1",message="exactly one of configMapRef, backendRef and uri"
// +kubebuilder:validation:XValidation:rule="has(self.path) == has(self.backendRef)",message="path goes with backendRef, and only with it"
// +kubebuilder:validation:XValidation:rule="has(self.caCertificateRefs) == has(self.uri)",message="caCertificateRefs go with uri, and only with it"
type JWKSSource struct {
	// ConfigMapRef holds the keys under jwks.json, checked by the control
	// plane before delivery.
	// +optional
	ConfigMapRef *LocalConfigMapRef `json:"configMapRef,omitempty"`
	// BackendRef serves the keys at Path. TLS to it is what a
	// BackendTLSPolicy for the port says, plain HTTP otherwise.
	// +optional
	BackendRef *AuthBackendRef `json:"backendRef,omitempty"`
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^/[A-Za-z0-9._~/%:@+=,-]*$`
	// +optional
	Path string `json:"path,omitempty"`
	// URI is https://host[:port]/path. The certificate is verified against
	// CACertificateRefs (ca.crt) and the host name.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://`
	// +optional
	URI string `json:"uri,omitempty"`
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	// +optional
	CACertificateRefs []LocalConfigMapRef `json:"caCertificateRefs,omitempty"`
}

// ClaimToHeader copies a top-level string or number claim of a verified
// token into the request header x-mxwaf-claim-<header>.
type ClaimToHeader struct {
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_-]{1,64}$`
	Claim string `json:"claim"`
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,30}[a-z0-9])?$`
	Header string `json:"header"`
}

// JWTProvider accepts tokens of one issuer for one of the audiences, signed
// by one of its keys. Only asymmetric keys, each naming its algorithm.
type JWTProvider struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Issuer string `json:"issuer"`
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	// +listType=atomic
	Audiences []string   `json:"audiences"`
	JWKS      JWKSSource `json:"jwks"`
	// ForwardToken keeps the Authorization header on the way to the
	// backend; by default it is removed once the token is verified.
	// +optional
	ForwardToken bool `json:"forwardToken,omitempty"`
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	// +optional
	ClaimToHeaders []ClaimToHeader `json:"claimToHeaders,omitempty"`
}

// JWTAuth requires a valid bearer token from one of the providers.
type JWTAuth struct {
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +listType=map
	// +listMapKey=name
	Providers []JWTProvider `json:"providers"`
}

// ExtAuthProtocol is how the authorization service is spoken to.
// +kubebuilder:validation:Enum=GRPC;HTTP
type ExtAuthProtocol string

const (
	ExtAuthProtocolGRPC ExtAuthProtocol = "GRPC"
	ExtAuthProtocolHTTP ExtAuthProtocol = "HTTP"
)

// ExtAuthHTTP is what applies to an HTTP authorization service.
type ExtAuthHTTP struct {
	// Path is put in front of the request's path in the check request.
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:Pattern=`^/[A-Za-z0-9._~/%:@+=,-]*$`
	// +optional
	Path string `json:"path,omitempty"`
	// AllowedResponseHeaders are the headers of the service's answer that
	// are passed on to the backend when it allows the request.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]{0,62}[a-z0-9])?$`
	// +listType=atomic
	// +optional
	AllowedResponseHeaders []string `json:"allowedResponseHeaders,omitempty"`
}

// ExtAuth asks an authorization service in the cluster about each request.
// The service failing or not answering in time refuses the request (503).
//
// +kubebuilder:validation:XValidation:rule="!has(self.http) || self.protocol == 'HTTP'",message="http goes with protocol HTTP only"
// +kubebuilder:validation:XValidation:rule="!has(self.timeout) || duration(self.timeout) >= duration('100ms') && duration(self.timeout) <= duration('10s')",message="timeout must be from 100ms to 10s"
type ExtAuth struct {
	Protocol   ExtAuthProtocol `json:"protocol"`
	BackendRef AuthBackendRef  `json:"backendRef"`
	// Timeout of the check; 1s when not set.
	// +optional
	Timeout *Duration `json:"timeout,omitempty"`
	// +optional
	HTTP *ExtAuthHTTP `json:"http,omitempty"`
}

// OIDCClientSecretType is the type a Secret holding an OIDC client secret
// must have: the control plane caches Secrets of this type and TLS
// certificates, and no other.
const OIDCClientSecretType = "mxwaf.matrixplus.io/oidc-client"

// OIDCClientSecretKey is the key of the client secret in that Secret.
const OIDCClientSecretKey = "client-secret"

// LocalSecretRef names a Secret of the policy's own namespace, a DNS-1123
// subdomain as for LocalConfigMapRef.
type LocalSecretRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
}

// OIDCAuth signs browsers in with an OpenID Connect provider (authorization
// code flow with PKCE) before the route is served, and verifies the ID token
// it gives on every request. Every endpoint is HTTPS to a host the
// installation allows (--oidc-allowed-hosts); the token endpoint is verified
// with CACertificateRefs. Discovery is not used.
type OIDCAuth struct {
	// Issuer is the ID token's iss.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Issuer string `json:"issuer"`
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://`
	AuthorizationEndpoint string `json:"authorizationEndpoint"`
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://`
	TokenEndpoint string `json:"tokenEndpoint"`
	// EndSessionEndpoint, when set, is where signing out sends the browser.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://`
	// +optional
	EndSessionEndpoint string `json:"endSessionEndpoint,omitempty"`
	// CACertificateRefs verify the token endpoint (ca.crt).
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	CACertificateRefs []LocalConfigMapRef `json:"caCertificateRefs"`
	// ClientID is also the audience the ID token must carry.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[!-~]+$`
	ClientID string `json:"clientID"`
	// ClientSecretRef names a Secret of the policy's namespace, of type
	// mxwaf.matrixplus.io/oidc-client, holding client-secret.
	ClientSecretRef LocalSecretRef `json:"clientSecretRef"`
	// Scopes asked for; openid must be among them.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9._:/-]{1,64}$`
	// +listType=atomic
	Scopes []string `json:"scopes"`
	// RedirectPath is where the provider sends the browser back;
	// /.mxwaf/oidc/callback when not set.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^/[A-Za-z0-9._~/-]*$`
	// +optional
	RedirectPath string `json:"redirectPath,omitempty"`
	// SignoutPath ends the session; /.mxwaf/oidc/signout when not set.
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^/[A-Za-z0-9._~/-]*$`
	// +optional
	SignoutPath string `json:"signoutPath,omitempty"`
	// JWKS verifies the ID token's signature.
	JWKS JWKSSource `json:"jwks"`
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	// +optional
	ClaimToHeaders []ClaimToHeader `json:"claimToHeaders,omitempty"`
}

// AuthPolicySpec is what an AuthPolicy asks of the route it targets. With
// several sections, the sign-in or token is checked first, then the
// authorization service. oidc and jwt exclude each other: signing in takes
// the Authorization header a token would come in.
//
// +kubebuilder:validation:XValidation:rule="has(self.jwt) || has(self.extAuth) || has(self.oidc)",message="at least one of jwt, extAuth and oidc"
// +kubebuilder:validation:XValidation:rule="!(has(self.jwt) && has(self.oidc))",message="jwt and oidc exclude each other"
type AuthPolicySpec struct {
	TargetRef AuthPolicyTargetRef `json:"targetRef"`
	// +optional
	JWT *JWTAuth `json:"jwt,omitempty"`
	// +optional
	ExtAuth *ExtAuth `json:"extAuth,omitempty"`
	// +optional
	OIDC *OIDCAuth `json:"oidc,omitempty"`
}

// AuthPolicyStatus holds Accepted, with reason Accepted, Invalid,
// Conflicted or TargetNotFound.
type AuthPolicyStatus struct {
	// +kubebuilder:validation:MaxItems=8
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AuthPolicy requires authentication on an HTTPRoute of its namespace: a
// JWT or an OpenID Connect sign-in, an external authorization service, or
// both. A policy that cannot be
// applied makes the route answer 503 rather than serve without it.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=mxwaf
type AuthPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AuthPolicySpec   `json:"spec"`
	Status AuthPolicyStatus `json:"status,omitempty"`
}

// AuthPolicyList is a list of AuthPolicy.
//
// +kubebuilder:object:root=true
type AuthPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AuthPolicy `json:"items"`
}
