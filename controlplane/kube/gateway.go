package kube

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/defaults"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

const (
	gatewayGroup = "gateway.networking.k8s.io"

	// Shares of a gateway's limits that one namespace may use, so that it
	// cannot crowd the others out up to the gateway-wide limits. The limits
	// themselves are the generator's; beyond them it refuses the gateway.
	maxRoutesPerNamespace    = 2000
	maxHostnamesPerNamespace = 2000
	// Share of a port's route table (envoycfg.MaxRouteEntries) that the
	// hostnames named by one namespace's routes may take.
	maxEntriesPerNamespace = 40000
	// Share of envoycfg.MaxTotalEndpoints. A route can have up to
	// envoycfg.MaxBackendsPerRoute backends, so the route share alone would
	// let a few namespaces use up the gateway's endpoints.
	maxEndpointsPerNamespace = 20000
	// Share of envoycfg.MaxTotalClusters. A cluster, like its endpoints, is
	// charged to the namespace of the route that first uses it, which for a
	// Service in another namespace (with a ReferenceGrant) is not the
	// Service's: the namespace that publishes pays, and cannot use up the
	// share of the namespace whose Service it borrows.
	maxClustersPerNamespace = 2000

	// What the Gateway API itself allows per object. The API server enforces
	// these; they are repeated because objects are not trusted to have gone
	// through it, and the work below grows with their product.
	maxListeners = 64
	// Envoy serves several certificates on one name only when their key
	// types differ, e.g. RSA and ECDSA; a few is plenty.
	maxCertsPerListener = 4
	maxParentRefs       = 32
	maxRulesPerRoute    = 16
	maxMatchesPerRule   = 64

	// Bounds on what one conversion reports. The per-object and
	// per-namespace bounds keep one owner's broken routes from using up the
	// report for everyone else.
	maxDiagnostics             = 2000
	maxDiagnosticsPerNamespace = 50
	maxDiagnosticsPerObject    = 5
)

// Object names a Kubernetes object in a diagnostic.
type Object struct {
	Kind      string
	Namespace string
	Name      string
}

// Diagnostic reports something that was left out and why. Every route or
// listener that does not make it into the result has one.
type Diagnostic struct {
	Object  Object
	Message string
	// Listener names the listener a Gateway's diagnostic is about, or "":
	// those belong in that listener's status, not the Gateway's.
	Listener string
}

// Service is what the conversion needs to know about a Kubernetes Service.
type Service struct {
	// ClusterIP as in the Service's spec: an address, "None" for a headless
	// Service, or empty.
	ClusterIP string
	// ExternalName is true for a Service of that type, and ExternalHost
	// its externalName, in lower case without a trailing dot.
	ExternalName bool
	ExternalHost string
	Ports        []int32
	// PortNames gives each port's name, "" or absent for an unnamed one:
	// what its EndpointSlices name the port the Pods listen on, which may
	// differ from Pod to Pod (a named targetPort).
	PortNames map[int32]string
	// Selector: the Service selects Pods. Only then does the endpointslice
	// controller make its EndpointSlices; those of a Service without one
	// are written by someone else, whatever their labels say.
	Selector bool
	// AppProtocols gives each port's appProtocol, absent when it has none:
	// how the backend wants to be spoken to (see backendProtocol).
	AppProtocols map[int32]string
}

// Input is one Gateway and the objects needed to work out what it serves.
type Input struct {
	Gateway *gatewayv1.Gateway
	// Routes are candidate HTTPRoutes from any namespace; those that do not
	// refer to the Gateway are ignored.
	Routes []*gatewayv1.HTTPRoute
	// GRPCRoutes likewise. They are served by the same rules, with their
	// methods as paths (see grpcroute.go).
	GRPCRoutes []*gatewayv1.GRPCRoute
	// Services are the Services that routes may refer to. A Service missing
	// here does not exist as far as the conversion is concerned.
	Services map[policy.ObjectRef]Service
	// Endpoints, when not nil, makes each backend the ready endpoints of its
	// Service (see Endpoints); a Service missing here has none. Nil sends
	// requests to each Service's cluster IP instead, as the clusterIP
	// setting of the installation asks.
	Endpoints map[policy.ObjectRef]ServiceEndpoints
	// UnmanagedEndpointSlices lets the EndpointSlices of a Service without
	// a selector count; see Endpoints for why they do not by default.
	UnmanagedEndpointSlices bool
	// NamespaceLabels holds the labels of namespaces, for listeners that
	// admit routes by label selector. A namespace missing here matches no
	// selector.
	NamespaceLabels map[string]map[string]string
	// Secrets are the TLS Secrets listeners may refer to. Only Secrets of
	// type kubernetes.io/tls belong here.
	Secrets map[policy.ObjectRef]TLSSecret
	// OIDC is what the AuthPolicies' sign-ins need from the installation.
	OIDC OIDCInput
	// Grants are the ReferenceGrants that let a Gateway refer to a Secret,
	// or a route to a Service, in another namespace.
	Grants []Grant
	// WebSocketOff: the installation does not take WebSocket upgrades (see
	// envoycfg.Gateway.WebSocketOff); a Service port that asks for them is
	// then refused.
	WebSocketOff bool
	// GRPC says whether GRPCRoutes are served at all, for the kinds a
	// listener reports it supports.
	GRPC bool
	// TLSRoutes and TCPRoutes are candidate routes of those kinds; TLS and
	// TCP say whether the cluster has their resources at all. Without one,
	// listeners of that protocol are not served.
	TLSRoutes []*gatewayv1.TLSRoute
	TCPRoutes []*gatewayv1.TCPRoute
	TLS, TCP  bool
	// BackendTLS gives the TLS settings of the Service ports BackendTLSPolicies
	// target (see ResolveBackendTLS). A port missing here is spoken to in
	// plain text.
	BackendTLS map[ServicePort]BackendTLS
	// ConfigMaps holds, by namespace and name, the keys the control plane
	// keeps of ConfigMaps (ca.crt, jwks.json, the direct response keys)
	// that Gateways, AuthPolicies and route filters name. One missing does
	// not exist or has none of them.
	ConfigMaps map[policy.ObjectRef]map[string]string
	// ConfigMapsReadable: the installation reads ConfigMaps at all. Without
	// it, client certificate validation and keys from ConfigMaps cannot be
	// had, and what asks for them is not served.
	ConfigMapsReadable bool
	// Auth is the resolved AuthPolicies (ResolveAuthPolicies).
	Auth AuthPolicies
	// HTTP is what the Gateway's class opened beyond the protocol guards,
	// and its error pages (envoycfg.HTTPOptions); the zero value is strict.
	HTTP envoycfg.HTTPOptions
	// Settings are the Gateway's listener parameters, already laid over one
	// another from the install, class and GatewayPolicy layers and each layer
	// validated on its own; the zero value keeps every listener default.
	Settings policy.GatewaySettings
	// ClusterHTTPRoutes are every HTTPRoute of the cluster, whichever
	// Gateway it refers to, for whether a policy's target exists; nil
	// takes Routes instead.
	ClusterHTTPRoutes map[policy.ObjectRef]bool
	// AuthRoutes are the HTTPRoutes AuthPolicies target, read from the
	// cluster by name, for what a policy is judged on (a sign-in's host
	// names): the same for every Gateway's build and the status refresh,
	// so that their writes cannot undo each other's. Nil takes Routes.
	AuthRoutes map[policy.ObjectRef]*gatewayv1.HTTPRoute
	// ReservedPorts are the proxy's own ports (statistics, readiness, the
	// events sidecar's metrics), with what holds each. A listener on one
	// would fail to bind and take the Gateway's updates down with it.
	ReservedPorts map[int32]string
	// BackendPolicies are the resolved BackendPolicies, the same for every
	// Gateway (see ResolveBackendPolicies).
	BackendPolicies BackendPolicies
	// External is what the Gateway's class lets its routes reach outside
	// the cluster; the zero value allows nothing.
	External ExternalBackends
	// BackendConnections is the Gateway's proxies' client connection cap,
	// the default connection cap of each of its HTTP backends; 0 for none.
	BackendConnections uint32
	// Platform, when not nil, are the installation's default trusted
	// proxies (package defaults), for a Gateway without the trusted-proxies
	// annotation. Nil is no such layer: such a Gateway trusts none.
	Platform *PlatformProxies
}

// PlatformProxies are the installation's default trusted proxies.
type PlatformProxies struct {
	Ranges []netip.Prefix
	// Unknown: the installation's defaults have not been read since the
	// control plane started. No Gateway's configuration is updated: the WAF
	// values may come from them, and what a Gateway without the annotation
	// trusts does; guessing either way could serve a route weaker than it
	// was, make every client's address its proxy's, or let clients name
	// their own.
	Unknown bool
}

// Where a Gateway's trusted proxies come from (Result.TrustedProxiesFrom).
const (
	ProxiesFromGateway  = "gateway"
	ProxiesFromPlatform = "platform"
)

// ListenerStatus is what the Gateway's status says of one listener. Each
// reason is empty while its condition is in the listener's favour.
type ListenerStatus struct {
	Name string
	Port int32
	// Protocol is the listener's, in lower case (http, https, tls, tcp),
	// for naming its Service port.
	Protocol string
	// Note, when set, is the message of an Accepted condition that holds.
	Note string
	// SupportedKinds are the route kinds the listener takes, of those it
	// asks for (or of all it could take, when it names none).
	SupportedKinds []string
	// AttachedRoutes counts the routes the listener accepts, as Gateway API
	// does: whether or not they are served, so a route whose backends do not
	// resolve, or whose matches all belong to older routes, counts too.
	AttachedRoutes int32
	// NotAccepted: the listener cannot be served as written; Unresolved: a
	// reference it makes does not resolve; Conflicted: it contradicts
	// another listener. Reasons are Gateway API's.
	NotAccepted, Unresolved, Conflicted string
	Message                             string
	// Served: the proxies listen for it.
	Served bool
}

// Accepted says whether the listener is valid enough to generate
// configuration; its port is then part of the Gateway's Service.
func (l ListenerStatus) Accepted() bool { return l.NotAccepted == "" && l.Conflicted == "" }

// TLSSecret is a Secret of type kubernetes.io/tls.
type TLSSecret struct {
	Cert, Key []byte
}

// String keeps the key out of logs and messages.
func (TLSSecret) String() string { return "TLSSecret" }

// GoString does the same for %#v.
func (TLSSecret) GoString() string { return "TLSSecret" }

// Grant is one ReferenceGrant entry pair: objects of FromKind (a kind of
// gateway.networking.k8s.io) in FromNamespace may refer to objects of ToKind
// (of the core group) in Namespace, to all of them when Name is empty, else
// to that one. The kinds this implementation acts on are Gateway to Secret or
// ConfigMap, and HTTPRoute or GRPCRoute to Service.
type Grant struct {
	Namespace, FromKind, FromNamespace, ToKind, Name string
}

// RouteReasonQuotaExceeded is this implementation's reason for a route the
// Gateway's or its namespace's quotas leave out: none of Gateway API's
// reasons says that.
const RouteReasonQuotaExceeded gatewayv1.RouteConditionReason = "QuotaExceeded"

// ParentStatus is what became of one of a route's parent references to the
// Gateway.
type ParentStatus struct {
	Ref gatewayv1.ParentReference
	// Reason is Gateway API's reason for the reference's Accepted condition
	// when the route is not accepted through it; "" when it is.
	Reason string
}

// Result is the Gateway in the generator's terms.
type Result struct {
	// Parents gives, for each route that refers to the Gateway, one entry per
	// parent reference to it, in the route's order.
	Parents map[policy.ObjectRef][]ParentStatus
	Gateway envoycfg.Gateway
	// Attachments lists each HTTPRoute that is served, for policy resolution.
	Attachments []policy.Attachment
	// RouteOwner maps the name of each generated route to its HTTPRoute, so
	// that the route's effective policy can be attached to it.
	RouteOwner  map[string]policy.ObjectRef
	Diagnostics []Diagnostic
	// UnresolvedRefs gives, for each route with a rule whose backends are
	// invalid, the Gateway API reason for its ResolvedRefs condition.
	UnresolvedRefs map[policy.ObjectRef]string
	// RefsJudged are the routes whose backends were looked at, accepted or
	// not; only those get a ResolvedRefs condition.
	RefsJudged map[policy.ObjectRef]bool
	// Listeners has one entry per listener of the Gateway, by name, in the
	// Gateway's order; empty when the Gateway as a whole is not served.
	Listeners []ListenerStatus
	// EndpointsCut counts the backends served with fewer endpoints than they
	// have because the endpoint quotas ran out (see shareEndpoints).
	EndpointsCut int
	// TrustedProxiesFrom says where Gateway.TrustedProxies came from:
	// ProxiesFromGateway, ProxiesFromPlatform, or "" for none set anywhere.
	TrustedProxiesFrom string
	// served records, per port and hostname, the namespaces whose routes
	// are served there.
	served map[string]map[string]int
}

// dnsLabel reports whether s is a single DNS label. Namespaces and Service
// names are; generated names join them with dots, which is only unambiguous
// as long as they contain none.
func dnsLabel(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(s)-1
		if !ok {
			return false
		}
	}
	return true
}

// dnsName reports whether s is a dotted sequence of DNS labels.
func dnsName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !dnsLabel(label) {
			return false
		}
	}
	return true
}

// safe renders an object's name for a diagnostic: as is when it is a plain
// name, escaped and bounded otherwise.
func safe(s string) string {
	if len(s) <= 253 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-.") == "" {
		return s
	}
	return quote(s)
}

// specificity orders listener hostnames: none, then wildcards by length,
// then exact names.
func specificity(hostname string) int {
	switch {
	case hostname == "":
		return 0
	case strings.HasPrefix(hostname, "*."):
		return len(hostname)
	}
	return len(hostname) + 1<<16
}

// under reports whether host, exact or wildcard, falls under a listener
// hostname. An empty listener hostname takes everything.
func under(listenerHostname, host string) bool {
	return listenerHostname == "" || listenerHostname == host ||
		strings.HasPrefix(listenerHostname, "*.") && covers(listenerHostname, host)
}

func isBroad(host string) bool { return host == "*" || strings.HasPrefix(host, "*.") }

// joinName builds a generated name from a namespace and an object name. A
// name Kubernetes accepts can be long enough that the joined form exceeds
// what a name may be; the object name is then replaced by a digest of it, so
// that a legitimately named object is not refused for its length. The digest
// stays within the namespace prefix, so it cannot collide across owners.
func joinName(namespace, name, suffix string) string {
	joined := namespace + "." + name + suffix
	if len(joined) <= 253 {
		return joined
	}
	sum := sha256.Sum256([]byte(name))
	return namespace + ".x" + hex.EncodeToString(sum[:16]) + suffix
}

// slot is one listener of the Gateway as far as hostnames go. A listener
// that is not served still holds its hostname: nobody was admitted to it, so
// nobody may serve that hostname through a broader listener on the same port
// either. Dropping it altogether would hand its hostname to that listener.
type slot struct {
	listener gatewayv1.Listener
	hostname string
	served   bool
	https    bool
	protocol gatewayv1.ProtocolType
	// certs names the Gateway's secrets the listener serves.
	certs []string
	// clientCA, when set, verifies client certificates (frontendValidation).
	clientCA []byte
}

// Convert works out what a Gateway serves.
//
// Routes belong to many owners, so one owner's mistake must not take the
// Gateway down for the others: a route that is invalid, unsupported, over
// quota or in conflict is left out and reported, and the rest is kept.
//
// A route with any rule that cannot be served as written is left out as a
// whole. Leaving out only that rule would hand its requests to a broader rule
// next to it: "/internal" behind an authentication filter this implementation
// lacks would then be answered by the same route's plain "/" rule.
func Convert(in Input) Result {
	res := convert(in)
	// Routes of several namespaces under one hostname compete by Gateway
	// API's ranking: a more specific match, such as a longer path, a method
	// or a header, takes the request whoever owns it. Every cross-namespace
	// restriction tried opened another way to take over or switch off
	// someone else's routes, so none is applied; the Gateway's owner is
	// told where this can happen, and isolates tenants with listeners that
	// carry hostnames.
	var shared []string
	for key, namespaces := range res.served {
		if len(namespaces) > 1 {
			port, host, _ := strings.Cut(key, "\x00")
			shared = append(shared, quote(host)+" on port "+port)
		}
	}
	if len(shared) > 0 && len(res.Gateway.Listeners) > 0 {
		slices.Sort(shared)
		more := ""
		if len(shared) > maxSharedReported {
			more = fmt.Sprintf(" and %d more", len(shared)-maxSharedReported)
			shared = shared[:maxSharedReported]
		}
		res.Diagnostics = append(res.Diagnostics, Diagnostic{
			Object:  Object{Kind: "Gateway", Namespace: safe(in.Gateway.Namespace), Name: safe(in.Gateway.Name)},
			Message: "routes of several namespaces share " + strings.Join(shared, ", ") + more + "; they compete for its requests by how specific their matches are",
		})
	}
	return res
}

// maxSharedReported bounds the hostnames named in that message.
const maxSharedReported = 10

func convert(in Input) Result {
	gw := in.Gateway
	gwRef := policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name}
	gwObj := Object{Kind: "Gateway", Namespace: safe(gw.Namespace), Name: safe(gw.Name)}
	res := Result{
		Gateway:    envoycfg.Gateway{Name: gw.Namespace + "." + gw.Name},
		RouteOwner: map[string]policy.ObjectRef{},
	}
	perObject := map[Object]int{}
	perNamespaceDiag := map[string]int{}
	// verdict reports that a route is not served at all. It is the one
	// message its owner must not miss, so the per-object limit, which the
	// route's detail messages may already have used up, does not apply.
	var diag func(o Object, format string, args ...any)
	verdict := func(o Object, format string, args ...any) {
		if perObject[o] > maxDiagnosticsPerObject {
			perObject[o] = maxDiagnosticsPerObject - 1
		}
		diag(o, format, args...)
	}
	diag = func(o Object, format string, args ...any) {
		// Limits are checked before the message is built: once an owner is
		// over its share, its further problems must cost next to nothing.
		// The Gateway's own messages are bounded by its listener count and
		// are not charged to any share.
		msg := ""
		if o != gwObj {
			perObject[o]++
			switch {
			case perObject[o] > maxDiagnosticsPerObject+1:
				return
			case perObject[o] == maxDiagnosticsPerObject+1:
				msg = "further problems with this object omitted"
			}
			perNamespaceDiag[o.Namespace]++
			switch {
			case perNamespaceDiag[o.Namespace] > maxDiagnosticsPerNamespace+1:
				return
			case perNamespaceDiag[o.Namespace] == maxDiagnosticsPerNamespace+1:
				o, msg = Object{Kind: "Namespace", Name: o.Namespace}, "further problems in this namespace omitted"
			}
		}
		// The Gateway's own messages are few and are never crowded out.
		if o != gwObj && len(res.Diagnostics) > maxDiagnostics {
			return
		}
		if msg == "" {
			msg = fmt.Sprintf(format, args...)
		}
		if o == gwObj {
			res.Diagnostics = append(res.Diagnostics, Diagnostic{Object: o, Message: msg})
			return
		}
		switch {
		case len(res.Diagnostics) < maxDiagnostics:
			res.Diagnostics = append(res.Diagnostics, Diagnostic{Object: o, Message: msg})
		case len(res.Diagnostics) == maxDiagnostics:
			res.Diagnostics = append(res.Diagnostics, Diagnostic{Object: gwObj, Message: "further problems omitted"})
		}
	}
	if !dnsLabel(gw.Namespace) || !dnsName(gw.Name) {
		diag(gwObj, "the Gateway's namespace or name is not a valid name; nothing is served")
		res.Gateway = envoycfg.Gateway{}
		return res
	}
	res.Gateway.Name = joinName(gw.Namespace, gw.Name, "")
	if len(gw.Spec.Listeners) > maxListeners {
		diag(gwObj, "more than %d listeners; nothing is served", maxListeners)
		res.Gateway = envoycfg.Gateway{}
		return res
	}

	// A client certificate for backends is not implemented. Serving
	// without it would skip what the owner asked for. Client certificate
	// validation (frontend) is done per port below.
	if gw.Spec.TLS != nil && gw.Spec.TLS.Backend != nil {
		diag(gwObj, "a client certificate for backends (spec.tls.backend) is not supported; the Gateway's configuration is not updated")
		res.Gateway = envoycfg.Gateway{}
		return res
	}
	validations := map[int32]clientValidation{}
	secrets := map[string]envoycfg.Secret{}
	// Wrong trusted proxies either let clients choose their own address
	// through X-Forwarded-For or make every client look like the load
	// balancer; access policies are void either way. A value that cannot be
	// read is not replaced by a guess.
	// Before the installation's defaults were ever read, no Gateway is
	// updated, whatever it sets itself: built without them, a route that
	// follows the platform's Block would be served in Observe (review M-1).
	if in.Platform != nil && in.Platform.Unknown {
		diag(gwObj, "the installation's defaults could not be read yet; the Gateway's configuration is not updated until they are read")
		res.Gateway = envoycfg.Gateway{}
		return res
	}
	proxies, set, ok := trustedProxies(gw.Annotations)
	if !ok {
		diag(gwObj, "annotation %s must be empty (no proxy is trusted) or a comma-separated list of at most %d addresses or ranges without host bits, none of them /0, loopback, link-local, multicast or unspecified; the Gateway's configuration is not updated",
			v1alpha1.AnnotationTrustedProxies, envoycfg.MaxTrustedProxies)
		res.Gateway = envoycfg.Gateway{}
		return res
	}
	// The annotation, even empty, is the Gateway's own word and wins; without
	// it the installation's default applies.
	switch {
	case set:
		res.TrustedProxiesFrom = ProxiesFromGateway
		// Said as the platform's are: one rule for both (review L-6).
		for _, w := range proxyWarnings(proxies) {
			diag(gwObj, "annotation %s: %s", v1alpha1.AnnotationTrustedProxies, w)
		}
	case in.Platform != nil && len(in.Platform.Ranges) > 0:
		proxies = slices.Clone(in.Platform.Ranges)
		res.TrustedProxiesFrom = ProxiesFromPlatform
	}
	res.Gateway.TrustedProxies = proxies
	res.Gateway.HTTP = in.HTTP
	res.Gateway.Settings = in.Settings
	res.Gateway.WebSocketOff = in.WebSocketOff
	res.Gateway.BackendConnections = in.BackendConnections

	// Counted over every listener, including those left out below.
	names := map[gatewayv1.SectionName]int{}
	for _, l := range gw.Spec.Listeners {
		names[l.Name]++
	}
	// One status per listener name: the status list is keyed by it.
	seenName := map[string]bool{}
	res.Listeners = []ListenerStatus{}
	for _, l := range gw.Spec.Listeners {
		if !seenName[string(l.Name)] {
			seenName[string(l.Name)] = true
			res.Listeners = append(res.Listeners, ListenerStatus{Name: string(l.Name), Port: l.Port, Protocol: strings.ToLower(string(l.Protocol))})
		}
	}
	// Taken once the list is whole: it does not grow past here.
	statusOf := map[string]*ListenerStatus{}
	for i := range res.Listeners {
		statusOf[res.Listeners[i].Name] = &res.Listeners[i]
	}
	// listenerProblem says what keeps a listener from being served, in the
	// listener's status under a Gateway API reason, and in the diagnostics.
	listenerProblem := func(l gatewayv1.Listener, set func(*ListenerStatus), format string, args ...any) {
		diag(gwObj, "listener %s: "+format, append([]any{quote(string(l.Name))}, args...)...)
		res.Diagnostics[len(res.Diagnostics)-1].Listener = string(l.Name)
		st := statusOf[string(l.Name)]
		set(st)
		if st.Message == "" {
			st.Message = fmt.Sprintf(format, args...)
		}
	}
	notAccepted := func(reason gatewayv1.ListenerConditionReason) func(*ListenerStatus) {
		return func(st *ListenerStatus) {
			if st.NotAccepted == "" {
				st.NotAccepted = string(reason)
			}
		}
	}
	var slots []slot
	for _, l := range gw.Spec.Listeners {
		if l.Port < 1 || l.Port > 65535 {
			listenerProblem(l, notAccepted(gatewayv1.ListenerReasonPortUnavailable), "port %d is out of range; the listener is not served", l.Port)
			continue
		}
		if holder, taken := in.ReservedPorts[l.Port]; taken {
			// Not held either: nothing listens there for routes.
			listenerProblem(l, notAccepted(gatewayv1.ListenerReasonPortUnavailable), "port %d is the proxy's own, for %s; the listener is not served", l.Port, holder)
			continue
		}
		sl := slot{listener: l, served: true, protocol: l.Protocol}
		// A TCP listener's hostname means nothing: one per port, whatever it
		// says (see the twins below).
		if l.Hostname != nil && l.Protocol != gatewayv1.TCPProtocolType {
			sl.hostname = string(*l.Hostname)
		}
		switch {
		case sl.hostname != "" && !dnsName(strings.TrimPrefix(sl.hostname, "*.")):
			listenerProblem(l, notAccepted(gatewayv1.ListenerReasonUnsupportedValue), "the hostname is not valid; the listener is not served")
			// An invalid hostname cannot be reserved either.
			continue
		case l.Protocol == gatewayv1.HTTPSProtocolType:
			sl.https = true
			certs, problem, reason, unresolved := resolveCerts(l, gw.Namespace, in, secrets)
			if problem != "" {
				set := notAccepted(reason)
				if unresolved {
					set = func(st *ListenerStatus) { st.Unresolved = string(reason) }
				}
				listenerProblem(l, set, "%s; the listener is not served", problem)
				sl.served = false
			}
			sl.certs = certs
			v, done := validations[l.Port]
			if !done {
				v = frontendValidation(gw, l.Port, in)
				validations[l.Port] = v
			}
			switch {
			case v.NotAccepted != "":
				reason, unresolved := v.NotAccepted, v.Unresolved
				listenerProblem(l, func(st *ListenerStatus) {
					if st.NotAccepted == "" {
						st.NotAccepted = string(reason)
					}
					if unresolved != "" && st.Unresolved == "" {
						st.Unresolved = string(unresolved)
					}
				}, "%s; the listener is not served", v.Message)
				sl.served = false
			case v.Unresolved != "":
				reason := v.Unresolved
				listenerProblem(l, func(st *ListenerStatus) {
					if st.Unresolved == "" {
						st.Unresolved = string(reason)
					}
				}, "%s; client certificates are verified with the other CA certificates", v.Message)
			}
			sl.clientCA = v.CA
		case l.Protocol == gatewayv1.TLSProtocolType || l.Protocol == gatewayv1.TCPProtocolType:
			if reason, problem := l4ListenerProblem(l, in); problem != "" {
				listenerProblem(l, notAccepted(reason), "%s; the listener is not served", problem)
				sl.served = false
			}
		case l.Protocol != gatewayv1.HTTPProtocolType:
			listenerProblem(l, notAccepted(gatewayv1.ListenerReasonUnsupportedProtocol), "protocol %s is not supported; the listener is not served", quote(string(l.Protocol)))
			sl.served = false
		case l.TLS != nil:
			listenerProblem(l, notAccepted(gatewayv1.ListenerReasonUnsupportedValue), "TLS settings on an HTTP listener; the listener is not served")
			sl.served = false
		}
		slots = append(slots, sl)
	}
	// One port speaks one protocol: plain HTTP, HTTPS, TLS passed through or
	// TCP. Listeners that disagree are all left unserved rather than one
	// protocol winning by order.
	protocols := map[int32]map[gatewayv1.ProtocolType]bool{}
	for _, sl := range slots {
		if protocols[sl.listener.Port] == nil {
			protocols[sl.listener.Port] = map[gatewayv1.ProtocolType]bool{}
		}
		protocols[sl.listener.Port][sl.protocol] = true
	}
	conflicted := func(reason gatewayv1.ListenerConditionReason) func(*ListenerStatus) {
		return func(st *ListenerStatus) { st.Conflicted = string(reason) }
	}
	for i, sl := range slots {
		if sl.served && len(protocols[sl.listener.Port]) > 1 {
			var names []string
			for p := range protocols[sl.listener.Port] {
				names = append(names, string(p))
			}
			slices.Sort(names)
			listenerProblem(sl.listener, conflicted(gatewayv1.ListenerReasonProtocolConflict), "port %d has listeners of more than one protocol (%s); none of them is served", sl.listener.Port, strings.Join(names, ", "))
			slots[i].served = false
		}
	}
	// Two listeners with the same port and hostname contradict each other
	// about who is admitted. Neither is served, rather than the union of
	// what they admit; their hostname stays held.
	// Every listener counts, served or not: a listener left out for another
	// reason still holds the hostname, so its twin must not serve it either.
	twins := map[string]int{}
	twinKey := func(sl slot) string { return strconv.Itoa(int(sl.listener.Port)) + "\x00" + sl.hostname }
	for _, sl := range slots {
		twins[twinKey(sl)]++
	}
	for i, sl := range slots {
		if !sl.served {
			continue
		}
		switch {
		case twins[twinKey(sl)] > 1:
			listenerProblem(sl.listener, conflicted(gatewayv1.ListenerReasonHostnameConflict), "another listener has the same port and hostname; neither is served")
			slots[i].served = false
		case names[sl.listener.Name] > 1:
			listenerProblem(sl.listener, notAccepted(gatewayv1.ListenerReasonUnsupportedValue), "the name is used more than once; none of them is served")
			slots[i].served = false
		}
	}
	// The kinds each listener reports. One naming only kinds that are not
	// served takes no route, as admits says; the status says why.
	for _, sl := range slots {
		st := statusOf[string(sl.listener.Name)]
		if st.NotAccepted != "" {
			continue
		}
		kinds, invalid := listenerKinds(sl.listener, in)
		st.SupportedKinds = kinds
		if invalid && st.Unresolved == "" {
			st.Unresolved = string(gatewayv1.ListenerReasonInvalidRouteKinds)
			if st.Message == "" {
				st.Message = "allowedRoutes names a route kind that is not supported"
			}
		}
	}
	for _, sl := range slots {
		if st := statusOf[string(sl.listener.Name)]; sl.served && names[sl.listener.Name] == 1 {
			st.Served = true
		}
	}

	// Oldest first, so that when two routes claim the same host and path the
	// older one keeps it, and so that quotas cut the newest. A newcomer must
	// not be able to take traffic away from an established route by copying
	// its match. A route without a timestamp has no claim to being older.
	routes := make([]source, 0, len(in.Routes)+len(in.GRPCRoutes))
	for _, r := range in.Routes {
		if r != nil {
			routes = append(routes, source{kind: "HTTPRoute", route: r})
		}
	}
	for _, g := range in.GRPCRoutes {
		if g != nil {
			routes = append(routes, fromGRPC(g))
		}
	}
	slices.SortStableFunc(routes, func(as, bs source) int {
		a, b := as.route, bs.route
		at, bt := a.CreationTimestamp.Time, b.CreationTimestamp.Time
		if at.IsZero() != bt.IsZero() {
			if at.IsZero() {
				return 1
			}
			return -1
		}
		if c := at.Compare(bt); c != 0 {
			return c
		}
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(as.kind, bs.kind)
	})

	type built struct {
		route envoycfg.Route
		// hosts is the set of hostnames; "*" stands for any host.
		hosts    map[string]bool
		excluded map[string]bool
		broad    bool
	}
	type attach struct {
		port     int32
		hosts    []string
		excluded []string
	}
	type candidate struct {
		rule, match int
		route       envoycfg.Route
	}
	byPort := map[int32]map[string]*built{}
	order := map[int32][]string{}
	// claimed records which route owns a host and match on a port.
	claimed := map[string]string{}
	seenRoute := map[policy.ObjectRef]bool{}
	// Per port: the distinct hostnames and the number of wildcard or
	// any-host routes, whose product the generator bounds.
	domains := map[int32]map[string]bool{}
	broadRoutes := map[int32]int{}
	// Per port: the (route, hostname) pairs, which with the product above
	// make up the size of the route table.
	pairs := map[int32]int{}
	totalRoutes, totalHostnames, totalEndpoints := 0, 0, 0
	routesIn, hostnamesIn, pairsIn := map[string]int{}, map[string]int{}, map[string]int{}
	endpointsIn := map[string]int{}
	// Routes that use each backend, so that a cluster is charged when its
	// first user comes in and given back when its last one goes.
	clusterUsers, clustersIn, totalClusters := map[string]int{}, map[string]int{}, 0
	// The endpoints each backend was charged with, as its first user brought
	// it in: every later user gets the same, so that one cluster has one set
	// of endpoints. Charged once per gateway, not per route or port.
	charged := map[string][]envoycfg.Endpoint{}
	// cutBackends are those given fewer endpoints than they have, for want
	// of quota.
	cutBackends := map[string]bool{}

	for _, src := range routes {
		r := src.route
		rObj := Object{Kind: src.kind, Namespace: safe(r.Namespace), Name: safe(r.Name)}
		rRef := src.ref()

		var parents []ParentStatus
		for _, ref := range r.Spec.ParentRefs {
			if refersTo(ref, r.Namespace, gw) {
				parents = append(parents, ParentStatus{Ref: ref})
			}
		}
		if len(parents) == 0 {
			continue
		}
		if seenRoute[rRef] {
			diag(rObj, "listed more than once; the repeat is ignored")
			continue
		}
		seenRoute[rRef] = true
		if res.Parents == nil {
			res.Parents = map[policy.ObjectRef][]ParentStatus{}
		}
		// Shares parents' backing array: the reasons set below land here.
		res.Parents[rRef] = parents
		// refuseRoute gives every reference the listeners accepted the
		// route's own reason; those they refused keep theirs.
		refuseRoute := func(reason gatewayv1.RouteConditionReason) {
			for i := range parents {
				if parents[i].Reason == "" {
					parents[i].Reason = string(reason)
				}
			}
		}
		tooBig := len(r.Spec.ParentRefs) > maxParentRefs || len(r.Spec.Rules) > maxRulesPerRoute
		for _, rule := range r.Spec.Rules {
			tooBig = tooBig || len(rule.Matches) > maxMatchesPerRule
		}
		if tooBig {
			refuseRoute(gatewayv1.RouteReasonUnsupportedValue)
			verdict(rObj, "the route is not served: more parent references, rules or matches than a route may have")
			continue
		}
		// Every reference gets a ResolvedRefs condition, accepted or not, so
		// the backends are judged before acceptance is. A route too big to
		// look at (above) is the one exception: nothing is claimed for it.
		if res.RefsJudged == nil {
			res.RefsJudged = map[policy.ObjectRef]bool{}
		}
		res.RefsJudged[rRef] = true
		if reason := backendRefsReason(in, src); reason != "" {
			if res.UnresolvedRefs == nil {
				res.UnresolvedRefs = map[policy.ObjectRef]string{}
			}
			res.UnresolvedRefs[rRef] = reason
		}
		if !dnsLabel(r.Namespace) || !dnsName(r.Name) {
			refuseRoute(gatewayv1.RouteReasonUnsupportedValue)
			verdict(rObj, "the route is not served: its namespace or name is not a valid name")
			continue
		}
		if len(r.Spec.Hostnames) > envoycfg.MaxHostnamesPerRoute {
			refuseRoute(gatewayv1.RouteReasonUnsupportedValue)
			verdict(rObj, "the route is not served: more than %d hostnames", envoycfg.MaxHostnamesPerRoute)
			continue
		}

		// Which listeners this route attaches to, and with which hostnames.
		var attached []attach
		// Listeners that accept the route: admitted, with a hostname in
		// common. This is what Gateway API counts as attached, served or not.
		var acceptedOn []string
		// What each listener said of the route, so that two references to
		// one listener are judged, and reported, once.
		const (
			unjudged = iota
			refused
			noHostname
			accepts
		)
		judged := map[string]int{}
		// Hostnames refused on one listener because they belong to another;
		// reported only if the route does not get them through that other.
		type refusal struct {
			port            int32
			host, owner, on string
		}
		var refusals []refusal
		for pi, ref := range parents {
			named := func(l gatewayv1.Listener) bool {
				return (ref.Ref.SectionName == nil || *ref.Ref.SectionName == l.Name) && (ref.Ref.Port == nil || *ref.Ref.Port == l.Port)
			}
			// Any listener of the Gateway, valid or not, is a match: one that
			// exists but is not accepted refuses the route, it is not missing.
			if !slices.ContainsFunc(gw.Spec.Listeners, named) {
				parents[pi].Reason = string(gatewayv1.RouteReasonNoMatchingParent)
				diag(rObj, "parent reference %d names no listener of this Gateway", pi)
				continue
			}
			allowed, hostOK := false, false
			for _, sl := range slots {
				l := sl.listener
				// A listener with unresolved references is still accepted,
				// and so are the routes it admits, though it is not served.
				if !named(l) || !statusOf[string(l.Name)].Accepted() {
					continue
				}
				name := string(l.Name)
				if judged[name] == unjudged {
					hosts, ok := intersectHostnames(l.Hostname, r.Spec.Hostnames)
					switch {
					case !admits(l, src.kind, gw.Namespace, r.Namespace, in.NamespaceLabels):
						judged[name] = refused
						diag(rObj, "listener %s does not admit this route", quote(name))
					case !ok:
						judged[name] = noHostname
						diag(rObj, "no hostname in common with listener %s", quote(name))
					default:
						judged[name] = accepts
						acceptedOn = append(acceptedOn, name)
						if !sl.served {
							break
						}
						// Listeners on one port are isolated from each other: a
						// hostname belongs to the most specific listener that covers
						// it, and only routes that listener admits may serve it.
						// Otherwise a route let in through a broad listener could
						// publish under a hostname whose own listener would have
						// refused it.
						a := attach{port: l.Port}
						mine := sl.hostname
						for _, h := range hosts {
							owner := mine
							if h != "*" {
								for _, o := range slots {
									if o.listener.Port == l.Port && under(o.hostname, h) && specificity(o.hostname) > specificity(owner) {
										owner = o.hostname
									}
								}
							}
							if owner != mine {
								refusals = append(refusals, refusal{port: l.Port, host: h, owner: owner, on: string(l.Name)})
								continue
							}
							a.hosts = append(a.hosts, h)
							// A wildcard or any-host pattern stays out of the
							// hostnames of more specific listeners beneath it.
							if isBroad(h) {
								for _, o := range slots {
									oh := o.hostname
									if o.listener.Port != l.Port || oh == "" || oh == mine || specificity(oh) <= specificity(mine) {
										continue
									}
									if (h == "*" || covers(h, oh)) && !slices.Contains(a.excluded, oh) {
										a.excluded = append(a.excluded, oh)
									}
								}
							}
						}
						if len(a.hosts) > 0 {
							attached = append(attached, a)
						}
					}
				}
				allowed = allowed || judged[name] != refused
				hostOK = hostOK || judged[name] == accepts
			}
			switch {
			case !allowed:
				parents[pi].Reason = string(gatewayv1.RouteReasonNotAllowedByListeners)
			case !hostOK:
				parents[pi].Reason = string(gatewayv1.RouteReasonNoMatchingListenerHostname)
			}
		}

		for _, f := range refusals {
			got := false
			for _, a := range attached {
				got = got || a.port == f.port && slices.Contains(a.hosts, f.host)
			}
			if !got {
				diag(rObj, "hostname %s on port %d belongs to the listener for %s, not to listener %s", quote(f.host), f.port, quote(f.owner), quote(f.on))
			}
		}
		if len(acceptedOn) == 0 {
			verdict(rObj, "the route is not served: no listener of this Gateway accepts it")
			continue
		}
		if len(r.Spec.Rules) == 0 {
			refuseRoute(gatewayv1.RouteReasonUnsupportedValue)
			verdict(rObj, "the route is not served: it has no rules")
			continue
		}

		// First pass: everything the route asks for must be servable as
		// written, on every listener it attaches to. Nothing is added yet.
		var cands []candidate
		sound := true
		refuse := func(format string, args ...any) {
			sound = false
			diag(rObj, format, args...)
		}
		for _, a := range attached {
			probe := envoycfg.Route{Name: "probe", PathPrefix: "/", Hostnames: a.hosts, ExcludeHostnames: a.excluded,
				Backend: envoycfg.Backend{Name: "probe", Endpoints: []envoycfg.Endpoint{{Host: "192.0.2.1", Port: 80}}}}
			if problems := envoycfg.ValidateRoute(probe, false); len(problems) > 0 {
				refuse("port %d: %s", a.port, strings.Join(problems, "; "))
			}
		}
		// Rules without a usable backend answer 500, which is only true if
		// the route ends up served; reported once that is known.
		type no500Rule struct {
			rule int
			why  string
		}
		// backendNotes are about backends served all the same, such as one
		// with more endpoints than are used.
		// partialNotes are invalid backends whose share alone answers 500.
		var no500, skipped, backendNotes, partialNotes []no500Rule
		unresolved := ""
		report := func(served bool) {
			for _, m := range skipped {
				diag(rObj, "rule %d: %s; it has weight 0 and is left out", m.rule, m.why)
			}
			for _, m := range partialNotes {
				if served {
					diag(rObj, "rule %d: %s; its share of the requests answers 500", m.rule, m.why)
				} else {
					diag(rObj, "rule %d: %s", m.rule, m.why)
				}
			}
			if served {
				for _, m := range backendNotes {
					diag(rObj, "rule %d: %s", m.rule, m.why)
				}
			}
			for _, m := range no500 {
				if served {
					diag(rObj, "rule %d answers 500: %s", m.rule, m.why)
				} else {
					diag(rObj, "rule %d: %s", m.rule, m.why)
				}
			}
			if unresolved != "" {
				if res.UnresolvedRefs == nil {
					res.UnresolvedRefs = map[policy.ObjectRef]string{}
				}
				res.UnresolvedRefs[rRef] = worseRefReason(res.UnresolvedRefs[rRef], unresolved)
			}
		}
		notServed := func(reason gatewayv1.RouteConditionReason, format string, args ...any) {
			refuseRoute(reason)
			report(false)
			verdict(rObj, format, args...)
		}
		// An AuthPolicy targets HTTPRoutes only. One that cannot be applied
		// closes the route: every match answers 503, keeping its path, so
		// the requests do not fall to a broader route without it either.
		var authOut AuthOutcome
		hasAuth := false
		if !src.grpc {
			authOut, hasAuth = in.Auth.For(rRef)
		}
		if hasAuth && authOut.Problem != "" {
			diag(rObj, "AuthPolicy %s cannot be applied (%s); the route answers 503", safe(authOut.Policy.Name), authOut.Problem)
		}
		index := 0
		for ri, rule := range r.Spec.Rules {
			if unsupported := unsupportedInRule(rule); len(unsupported) > 0 {
				refuse("rule %d: %s", ri, strings.Join(unsupported, "; "))
				continue
			}
			filters, problems := parseRuleFilters(rule, src.grpc)
			if len(problems) > 0 {
				refuse("rule %d: %s", ri, strings.Join(problems, "; "))
				continue
			}
			timing, reason := ruleTiming(rule)
			if reason != "" {
				refuse("rule %d: %s", ri, reason)
				continue
			}
			// A mirror that does not resolve is left out, alone, and the
			// route's ResolvedRefs says why, as Gateway API asks: a mirror's
			// Service going away must not take the route down, which would
			// hand its requests to broader routes, possibly another owner's.
			// An invalid share is the rule's own fault and refuses it.
			var mirrors []envoycfg.Mirror
			mirrorsOK := true
			for mi, m := range filters.mirrors {
				mirror, notes, invalidShare, why, code := resolveMirror(in, src.kind, r.Namespace, m, src.grpc)
				switch {
				case invalidShare != "":
					refuse("rule %d: mirror %d: %s", ri, mi, invalidShare)
					mirrorsOK = false
					continue
				case why != "":
					unresolved = worseRefReason(unresolved, code)
					backendNotes = append(backendNotes, no500Rule{ri, "mirror " + strconv.Itoa(mi) + ": " + why + "; it is left out"})
					continue
				}
				for _, n := range notes {
					backendNotes = append(backendNotes, no500Rule{ri, n})
				}
				mirrors = append(mirrors, mirror)
			}
			if !mirrorsOK {
				continue
			}
			redirects := filters.redirect != nil
			// invalid takes the whole rule down; partial are invalid backends
			// whose share alone answers 500, invalidWeight that share.
			var invalid, partial []string
			var invalidWeight uint32
			var usable []gatewayv1.HTTPBackendRef
			// A direct response that cannot be had answers 500, as Gateway
			// API asks of a custom filter that does not resolve: left out,
			// the rule's requests would fall to a broader route.
			var direct *envoycfg.Response
			if filters.direct != "" {
				var why string
				if direct, why = directResponseOf(in, r.Namespace, filters.direct); why != "" {
					invalid = append(invalid, why)
				}
			}
			if len(rule.BackendRefs) == 0 && !redirects && filters.direct == "" {
				invalid = append(invalid, "no backends")
			}
			for bi, ref := range rule.BackendRefs {
				why, code := backendRefProblem(in, src.kind, r.Namespace, ref, src.grpc)
				if len(why) == 0 {
					usable = append(usable, ref)
					continue
				}
				unresolved = worseRefReason(unresolved, code)
				msg := "backend " + strconv.Itoa(bi) + ": " + strings.Join(why, "; ")
				switch {
				case ref.Weight != nil && *ref.Weight == 0:
					// It is sent nothing either way, so it does not take the
					// rule down: a canary written ahead of its Service.
					skipped = append(skipped, no500Rule{ri, msg})
				case ref.Weight != nil && (*ref.Weight < 0 || *ref.Weight > envoycfg.MaxBackendWeight):
					// No share can be worked out from it.
					invalid = append(invalid, msg)
				default:
					// Its share answers 500 and the valid backends serve the
					// rest, as Gateway API asks. Bounded: at most
					// MaxBackendsPerRoute refs of at most MaxBackendWeight.
					w := uint32(1)
					if ref.Weight != nil {
						w = uint32(*ref.Weight)
					}
					invalidWeight += w
					partial = append(partial, msg)
				}
			}
			var backend envoycfg.Backend
			var split []envoycfg.WeightedBackend
			switch {
			case redirects:
				// Answered by the gateway; parseRuleFilters made sure there
				// are no backends to resolve.
			case len(invalid) > 0:
				invalid = append(invalid, partial...)
			case direct != nil:
				// Answered by the gateway; parseRuleFilters made sure there
				// are no backends to resolve.
			case len(usable) == 0:
				invalid = append(invalid, partial...)
				if len(invalid) == 0 {
					invalid = append(invalid, "every backend is invalid")
				}
			default:
				var reason string
				var notes []string
				if backend, split, notes, reason = ruleBackends(in, src.kind, r.Namespace, usable, src.grpc); reason != "" {
					invalid = append(append(invalid, reason), partial...)
					unresolved = worseRefReason(unresolved, string(gatewayv1.RouteReasonBackendNotFound))
					break
				}
				for _, n := range notes {
					backendNotes = append(backendNotes, no500Rule{ri, n})
				}
				if len(partial) == 0 {
					break
				}
				if len(split) == 0 {
					split, backend = []envoycfg.WeightedBackend{{Backend: backend, Weight: 1}}, envoycfg.Backend{}
				}
				if !slices.ContainsFunc(split, func(b envoycfg.WeightedBackend) bool { return b.Weight > 0 }) {
					// The valid backends are sent nothing: every request is
					// the invalid ones'.
					invalid = append(invalid, partial...)
					break
				}
				for _, p := range partial {
					partialNotes = append(partialNotes, no500Rule{ri, p})
				}
			}
			noBackend := len(invalid) > 0
			rewrite := filters.rewrite
			if noBackend && (rewrite != nil || len(mirrors) > 0) {
				// Nothing is forwarded, so there is nothing to rewrite or
				// mirror; the 500 is reported below.
				invalid = append(invalid, "its rewrite and mirrors do not apply")
				rewrite, mirrors = nil, nil
			}
			if noBackend {
				// The rule keeps its path and answers 500: left out, its
				// requests would fall to a broader route, possibly another
				// namespace's.
				backend, split, invalidWeight = envoycfg.Backend{}, nil, 0
				no500 = append(no500, no500Rule{ri, strings.Join(invalid, "; ")})
			}
			if len(split) > 0 && !slices.ContainsFunc(split, func(b envoycfg.WeightedBackend) bool { return b.Weight > 0 }) {
				// The status says Accepted; without this the owner would
				// not know the WAF is off on this rule.
				no500 = append(no500, no500Rule{ri, "every backend has weight 0, and the WAF does not inspect it"})
			}
			matches := rule.Matches
			if len(matches) == 0 {
				matches = []gatewayv1.HTTPRouteMatch{{}}
			}
			for mi, m := range matches {
				route, reason := matchOf(m)
				if p, bad := src.matchProblems[[2]int{ri, mi}]; bad {
					reason = p
				}
				if reason != "" {
					refuse("rule %d match %d: %s", ri, mi, reason)
					continue
				}
				route.Name = joinName(r.Namespace, r.Name, ".r"+strconv.Itoa(ri)+"-m"+strconv.Itoa(mi))
				if src.grpc {
					route.Name = grpcRouteName(r.Namespace, r.Name, ri, mi)
					route.GRPC = true
				}
				route.Backend, route.Split, route.NoBackend = backend, split, noBackend
				route.RequestHeaders, route.ResponseHeaders = filters.request, filters.response
				route.Redirect, route.Rewrite, route.Mirrors = filters.redirect, rewrite, mirrors
				if !noBackend && direct != nil {
					d := *direct
					route.DirectResponse = &d
				}
				route.CORS = filters.cors
				if len(split) > 0 {
					route.InvalidWeight = invalidWeight
				}
				route.RequestTimeout, route.BackendRequestTimeout, route.Retry = timing.request, timing.backend, timing.retry
				// Equally specific matches rank by age, as Gateway API asks.
				// The route's own timestamp, not its place among the
				// others, so that a route left out changes nobody's rank.
				// No timestamp ranks last.
				route.Order = math.MaxInt64
				if !r.CreationTimestamp.IsZero() {
					route.Order = int(r.CreationTimestamp.Unix())
				}
				route.Owner = r.Namespace + "/" + r.Name
				if hasAuth {
					if authOut.Problem != "" {
						route.Unavailable = true
					} else {
						route.Auth = authOut.Auth.Clone()
					}
				}
				route.Index = index
				index++
				c := candidate{rule: ri, match: mi, route: route}
				// Hostnames were checked once per listener above; the rest
				// of the route does not depend on them.
				if problems := envoycfg.ValidateRoute(c.route, false); len(problems) > 0 {
					refuse("rule %d match %d: %s", ri, mi, strings.Join(problems, "; "))
					continue
				}
				cands = append(cands, c)
			}
		}
		// A sign-in answers its redirect and sign-out paths itself, on every
		// host of the route, which its own matches may not cover.
		if hasAuth && authOut.Problem == "" && authOut.Auth != nil && authOut.Auth.OIDC != nil && len(cands) > 0 {
			o := authOut.Auth.OIDC
			for i, path := range []string{o.RedirectPath, o.SignoutPath} {
				route := envoycfg.Route{
					Name:      joinName(r.Namespace, r.Name, ".oidc-"+strconv.Itoa(i)),
					PathExact: path,
					// Not reached: the filter answers first.
					DirectResponse: &envoycfg.Response{Status: 404, ContentType: "text/plain"},
					Order:          cands[0].route.Order,
					Owner:          r.Namespace + "/" + r.Name,
					Index:          index,
					Auth:           authOut.Auth.Clone(),
				}
				index++
				if problems := envoycfg.ValidateRoute(route, false); len(problems) > 0 {
					refuse("sign-in path %s: %s", quote(path), strings.Join(problems, "; "))
					continue
				}
				cands = append(cands, candidate{rule: -1, match: i, route: route})
			}
		}
		if !sound {
			notServed(gatewayv1.RouteReasonUnsupportedValue, "the route is not served: every rule must be servable as written")
			continue
		}
		// A route needs one entry per rule match on every port it attaches
		// to. Checked up front, so that a route that cannot fit is turned
		// away before any work is done on it; otherwise each such route
		// would cost a full attempt and rollback.
		// Endpoints are not checked here: a backend is charged once, by its
		// first user, and a discovered one is cut to what is left rather than
		// keep a route out (see shareEndpoints).
		demand := 0
		donePort := map[int32]bool{}
		for _, a := range attached {
			if !donePort[a.port] {
				donePort[a.port] = true
				demand += len(cands)
			}
		}
		if totalRoutes+demand > envoycfg.MaxRoutes || routesIn[r.Namespace]+demand > maxRoutesPerNamespace {
			notServed(RouteReasonQuotaExceeded, "the route is not served: the gateway's or the namespace's route quota is used up")
			continue
		}
		newClusters := map[string]bool{}
		for _, c := range cands {
			for _, name := range envoycfg.BackendNames(c.route) {
				if clusterUsers[name] == 0 {
					newClusters[name] = true
				}
			}
		}
		if totalClusters+len(newClusters) > envoycfg.MaxTotalClusters || clustersIn[r.Namespace]+len(newClusters) > maxClustersPerNamespace {
			notServed(RouteReasonQuotaExceeded, "the route is not served: the gateway's or the namespace's backend quota is used up")
			continue
		}

		// Second pass: take what is free. A hostname and path that an older
		// route holds is skipped, and stays with that route. Running out of
		// quota is different: it would cut some of this route's rules and
		// leave their requests to its broader ones, so the route is then
		// left out as a whole and everything it took is given back.
		served := false
		var undo []func()
		overQuota := ""
	candidates:
		for _, c := range cands {
			name := c.route.Name
			for _, a := range attached {
				for _, h := range a.hosts {
					hostKey := strconv.Itoa(int(a.port)) + "\x00" + h
					key := hostKey + "\x00" + envoycfg.MatchKey(c.route)
					if owner, taken := claimed[key]; taken && owner != name {
						// Another owner's route is not named: this message
						// goes to the route's owner, who may not be allowed
						// to know what exists in other namespaces.
						who := "an older route"
						if o := res.RouteOwner[owner]; o.Namespace == r.Namespace {
							who = "route " + o.Name
						}
						diag(rObj, "rule %d match %d: host %s with the same match on port %d already belongs to %s", c.rule, c.match, quote(h), a.port, who)
						continue
					}
					b := byPort[a.port][name]
					if b != nil && b.hosts[h] {
						continue
					}
					if b == nil && (totalRoutes >= envoycfg.MaxRoutes || routesIn[r.Namespace] >= maxRoutesPerNamespace) {
						overQuota = "the gateway's or the namespace's route quota is used up"
						break candidates
					}
					names := envoycfg.BackendNames(c.route)
					fresh := 0
					for _, n := range names {
						if clusterUsers[n] == 0 {
							fresh++
						}
					}
					// Endpoints are charged once per backend, by its first
					// user; see shareEndpoints.
					eps := 0
					var newlyCharged map[string][]envoycfg.Endpoint
					var newlyCut []string
					if b == nil {
						room := min(envoycfg.MaxTotalEndpoints-totalEndpoints, maxEndpointsPerNamespace-endpointsIn[r.Namespace])
						shared, added, n, cut, notes, fits := shareEndpoints(c.route, charged, room)
						if !fits {
							overQuota = "the gateway's or the namespace's backend quota is used up"
							break candidates
						}
						c.route, newlyCharged, eps, newlyCut = shared, added, n, cut
						for _, note := range notes {
							if !slices.Contains(backendNotes, no500Rule{c.rule, note}) {
								backendNotes = append(backendNotes, no500Rule{c.rule, note})
							}
						}
					}
					if b == nil && (totalClusters+fresh > envoycfg.MaxTotalClusters || clustersIn[r.Namespace]+fresh > maxClustersPerNamespace) {
						overQuota = "the gateway's or the namespace's backend quota is used up"
						break candidates
					}

					// What accepting this hostname would add.
					newHosts, newExcluded, newDomains := 1, 0, 0
					if !domains[a.port][h] {
						newDomains++
					}
					for _, e := range a.excluded {
						if b == nil || !b.excluded[e] {
							newExcluded++
						}
						if !domains[a.port][e] {
							newDomains++
						}
					}
					// Entries are weighed by their matchers, as the
					// generator counts them.
					w := envoycfg.MatchWeight(c.route)
					newBroad := 0
					if isBroad(h) && (b == nil || !b.broad) {
						newBroad = w
					}
					haveHosts, haveExcluded := 0, 0
					if b != nil {
						haveHosts, haveExcluded = len(b.hosts), len(b.excluded)
					}
					switch {
					// The generator bounds the two lists separately.
					case haveHosts+newHosts > envoycfg.MaxHostnamesPerRoute, haveExcluded+newExcluded > envoycfg.MaxHostnamesPerRoute:
						overQuota = "it would be served under more hostnames than one route may have"
					// Charged per hostname that is new to the port, to the
					// namespace that brings it in; see MaxTotalHostnames.
					case totalHostnames+newDomains > envoycfg.MaxTotalHostnames, hostnamesIn[r.Namespace]+newDomains > maxHostnamesPerNamespace:
						overQuota = "the gateway's or the namespace's hostname quota is used up"
					case pairs[a.port]+w+(broadRoutes[a.port]+newBroad)*(len(domains[a.port])+newDomains) > envoycfg.MaxRouteEntries:
						overQuota = "the route table of port " + strconv.Itoa(int(a.port)) + " is full"
					case pairsIn[r.Namespace]+w > maxEntriesPerNamespace:
						overQuota = "the namespace's share of the route table is used up"
					}
					if overQuota != "" {
						break candidates
					}

					port := a.port
					if b == nil {
						totalRoutes++
						routesIn[r.Namespace]++
						totalEndpoints += eps
						endpointsIn[r.Namespace] += eps
						for n, e := range newlyCharged {
							charged[n] = e
						}
						for _, n := range newlyCut {
							cutBackends[n] = true
						}
						for _, n := range names {
							if clusterUsers[n]++; clusterUsers[n] == 1 {
								totalClusters++
								clustersIn[r.Namespace]++
							}
						}
						b = &built{route: c.route, hosts: map[string]bool{}, excluded: map[string]bool{}}
						if byPort[port] == nil {
							byPort[port] = map[string]*built{}
							domains[port] = map[string]bool{}
						}
						byPort[port][name] = b
						order[port] = append(order[port], name)
						undo = append(undo, func() {
							totalRoutes--
							routesIn[r.Namespace]--
							totalEndpoints -= eps
							endpointsIn[r.Namespace] -= eps
							for n := range newlyCharged {
								delete(charged, n)
							}
							for _, n := range newlyCut {
								delete(cutBackends, n)
							}
							for _, n := range names {
								if clusterUsers[n]--; clusterUsers[n] == 0 {
									delete(clusterUsers, n)
									totalClusters--
									clustersIn[r.Namespace]--
								}
							}
							delete(byPort[port], name)
							order[port] = order[port][:len(order[port])-1]
							delete(res.RouteOwner, name)
						})
					}
					wasBroad := b.broad
					var addedDomains, addedExcluded []string
					if !domains[port][h] {
						addedDomains = append(addedDomains, h)
					}
					for _, e := range a.excluded {
						if !b.excluded[e] {
							addedExcluded = append(addedExcluded, e)
						}
						if !domains[port][e] && !slices.Contains(addedDomains, e) {
							addedDomains = append(addedDomains, e)
						}
					}
					totalHostnames += newDomains
					hostnamesIn[r.Namespace] += newDomains
					pairs[port] += w
					pairsIn[r.Namespace] += w
					broadRoutes[port] += newBroad
					b.broad = b.broad || isBroad(h)
					b.hosts[h] = true
					for _, e := range addedExcluded {
						b.excluded[e] = true
					}
					for _, d := range addedDomains {
						domains[port][d] = true
					}
					claimed[key] = name
					if res.served == nil {
						res.served = map[string]map[string]int{}
					}
					if res.served[hostKey] == nil {
						res.served[hostKey] = map[string]int{}
					}
					res.served[hostKey][r.Namespace]++
					res.RouteOwner[name] = rRef
					served = true
					undo = append(undo, func() {
						if res.served[hostKey][r.Namespace]--; res.served[hostKey][r.Namespace] == 0 {
							delete(res.served[hostKey], r.Namespace)
						}
						totalHostnames -= newDomains
						hostnamesIn[r.Namespace] -= newDomains
						pairs[port] -= w
						pairsIn[r.Namespace] -= w
						broadRoutes[port] -= newBroad
						b.broad = wasBroad
						delete(b.hosts, h)
						for _, e := range addedExcluded {
							delete(b.excluded, e)
						}
						for _, d := range addedDomains {
							delete(domains[port], d)
						}
						delete(claimed, key)
					})
				}
			}
		}
		if overQuota != "" {
			// Entries were appended in order, so undoing in reverse restores
			// every counter and list exactly.
			for i := len(undo) - 1; i >= 0; i-- {
				undo[i]()
			}
			notServed(RouteReasonQuotaExceeded, "the route is not served: %s", overQuota)
			continue
		}
		report(served)
		if !served {
			// Accepted, so said in its status: without this the owner would
			// read the route as in effect.
			diag(rObj, "nothing of the route is served by this Gateway: the listeners that accept it are not served, or other listeners or older routes hold everything it asks for")
		}
		if served {
			res.Attachments = append(res.Attachments, policy.Attachment{Route: rRef, Gateway: gwRef})
		}
		for _, name := range acceptedOn {
			statusOf[name].AttachedRoutes++
		}
	}

	pass := &l4Pass{in: in, gw: gw, slots: slots, statusOf: statusOf, res: &res, diag: diag, verdict: verdict,
		totalRoutes: totalRoutes, totalHostnames: totalHostnames, totalEndpoints: totalEndpoints, totalClusters: totalClusters,
		routesIn: routesIn, hostnamesIn: hostnamesIn, endpointsIn: endpointsIn, clustersIn: clustersIn,
		clusterUsers: clusterUsers, charged: charged, cut: cutBackends}
	forwarded := convertL4(pass)
	for _, sl := range slots {
		if sl.protocol == gatewayv1.TLSProtocolType || sl.protocol == gatewayv1.TCPProtocolType {
			if st := statusOf[string(sl.listener.Name)]; st.Accepted() {
				st.Note = l4Note
			}
		}
	}

	// Listeners of a Gateway may share a port and differ only by hostname.
	// The proxy listens once per port, so they become one listener here.
	var ports []int32
	for _, sl := range slots {
		if sl.served && !slices.Contains(ports, sl.listener.Port) {
			ports = append(ports, sl.listener.Port)
		}
	}
	slices.Sort(ports)
	for _, p := range ports {
		l := envoycfg.Listener{Name: "p" + strconv.Itoa(int(p)), Port: uint32(p)}
		if fwd, l4 := forwarded[p]; l4 || slices.ContainsFunc(slots, func(sl slot) bool {
			return sl.served && sl.listener.Port == p && (sl.protocol == gatewayv1.TLSProtocolType || sl.protocol == gatewayv1.TCPProtocolType)
		}) {
			// Nothing to forward to: no listener, and connections to the
			// port are refused by the proxy's host.
			if fwd != nil && len(fwd.Routes) > 0 {
				l.L4 = fwd
				res.Gateway.Listeners = append(res.Gateway.Listeners, l)
			}
			continue
		}
		for _, sl := range slots {
			if !sl.served || !sl.https || sl.listener.Port != p {
				continue
			}
			if l.TLS == nil {
				l.TLS = &envoycfg.ListenerTLS{ClientCA: sl.clientCA}
			}
			l.TLS.Chains = append(l.TLS.Chains, envoycfg.TLSChain{ServerName: sl.hostname, Certificates: sl.certs})
			for _, c := range sl.certs {
				if !slices.ContainsFunc(res.Gateway.Secrets, func(s envoycfg.Secret) bool { return s.Name == c }) {
					res.Gateway.Secrets = append(res.Gateway.Secrets, secrets[c])
				}
			}
		}
		for _, name := range order[p] {
			b := byPort[p][name]
			r := b.route
			r.Hostnames, r.ExcludeHostnames = nil, nil
			// "*" is kept next to the names the route was attached under:
			// those are served in their own right, while "*" alone would be
			// kept out of them by the exclusions.
			if len(b.hosts) > 1 || !b.hosts["*"] {
				for h := range b.hosts {
					r.Hostnames = append(r.Hostnames, h)
				}
				slices.Sort(r.Hostnames)
			}
			for e := range b.excluded {
				r.ExcludeHostnames = append(r.ExcludeHostnames, e)
			}
			slices.Sort(r.ExcludeHostnames)
			l.Routes = append(l.Routes, r)
		}
		res.Gateway.Listeners = append(res.Gateway.Listeners, l)
	}
	res.EndpointsCut = len(cutBackends)
	// Everything above exists to keep the generator from refusing the
	// Gateway on a tenant's account. If it would refuse anyway, that is a
	// defect here, and it has to be visible rather than surface later as an
	// unexplained failure to update.
	if len(res.Gateway.Listeners) > 0 {
		if problems := res.Gateway.Validate(); len(problems) > 0 {
			diag(gwObj, "internal error: the converted gateway is not valid: %s", problems[0])
		}
	}
	return res
}

// resolveBackend turns a Service reference into a backend, or says why not,
// with notes for the route's status on a backend that is served all the same.
//
// The backend is the Service's ready endpoints (in.Endpoints), or with the
// clusterIP setting its cluster IP; never a DNS name. An ExternalName Service
// is an alias its owner can point anywhere, including at another namespace's
// Service or an internal address, which would make the rule against backends
// in other namespaces meaningless: it is served only within what the class
// allows (in.External), at addresses the control plane resolved and checked.
//
// namespace is the Service's, which the caller has checked the route may
// refer to; routeNamespace the route's, for naming the Service in messages.
// A problem comes with its Gateway API reason, BackendNotFound when empty.
func resolveBackend(in Input, routeNamespace, namespace, name string, port int32, grpc bool) (envoycfg.Backend, string, gatewayv1.RouteConditionReason, []string) {
	svc, ref, name, problem := lookupService(in, routeNamespace, namespace, name, port)
	if problem != "" {
		return envoycfg.Backend{}, problem, "", nil
	}
	where := "Service " + name + " port " + strconv.Itoa(int(port)) + ": "
	// A port a BackendTLSPolicy targets is spoken to in TLS, verified, or not
	// at all: never in plain text instead.
	bt, withTLS := in.BackendTLS[ServicePort{Namespace: ref.Namespace, Name: ref.Name, Port: port}]
	var http2 bool
	if withTLS {
		if bt.Problem != "" {
			return envoycfg.Backend{}, where + bt.Problem, "", nil
		}
		http2, problem = tlsBackendProtocol(svc.AppProtocols[port], grpc, in.WebSocketOff)
	} else {
		http2, problem = backendProtocol(svc.AppProtocols[port], grpc, in.WebSocketOff)
	}
	if problem != "" {
		return envoycfg.Backend{}, where + problem, gatewayv1.RouteReasonUnsupportedProtocol, nil
	}
	b := envoycfg.Backend{Name: ref.Namespace + "." + ref.Name + "." + strconv.Itoa(int(port))}
	// The same Service and port spoken to otherwise is another cluster, and
	// one name cannot be both.
	if withTLS {
		b.Name += ".tls"
		b.TLS = bt.TLS
	}
	if http2 {
		b.Name += ".h2"
		b.HTTP2 = true
	}
	return serviceEndpoints(in, b, svc, ref, name, port)
}

// lookupService finds the Service a backend names, or says why it cannot be
// one; name comes back as messages give it.
func lookupService(in Input, routeNamespace, namespace, name string, port int32) (Service, policy.ObjectRef, string, string) {
	ref := policy.ObjectRef{Namespace: namespace, Name: name}
	if !dnsLabel(name) {
		return Service{}, ref, name, "the backend name " + quote(name) + " is not a valid Service name"
	}
	svc, ok := in.Services[ref]
	if namespace != routeNamespace {
		name = namespace + "/" + name
	}
	switch {
	case !ok:
		return svc, ref, name, "Service " + name + " does not exist"
	case !slices.Contains(svc.Ports, port):
		return svc, ref, name, "Service " + name + " has no port " + strconv.Itoa(int(port))
	}
	return svc, ref, name, ""
}

// serviceEndpoints gives a backend its Service's endpoints, as the
// installation reaches backends.
func serviceEndpoints(in Input, b envoycfg.Backend, svc Service, ref policy.ObjectRef, name string, port int32) (envoycfg.Backend, string, gatewayv1.RouteConditionReason, []string) {
	b, problem, reason, notes := serviceAddresses(in, b, svc, ref, name, port)
	if problem == "" {
		var more []string
		b.Policy, more = backendPolicy(in.BackendPolicies, ServicePort{Namespace: ref.Namespace, Name: ref.Name, Port: port}, b, name)
		notes = append(notes, more...)
	}
	return b, problem, reason, notes
}

// serviceAddresses is serviceEndpoints without the BackendPolicy.
func serviceAddresses(in Input, b envoycfg.Backend, svc Service, ref policy.ObjectRef, name string, port int32) (envoycfg.Backend, string, gatewayv1.RouteConditionReason, []string) {
	p := uint32(port)
	if svc.ExternalName {
		b, problem, notes := externalAddresses(in, b, svc, name, port)
		return b, problem, "", notes
	}
	if in.Endpoints != nil {
		// A headless Service has endpoints like any other. None ready is
		// not a fault of the route: its share answers 503 until there are.
		b.Discovered = true
		if !svc.Selector && !in.UnmanagedEndpointSlices {
			// The managed-by label is only a label: anyone who may create
			// EndpointSlices can write it. The controller makes slices only
			// for Services with a selector, so for one without, any slice
			// is someone's own, pointing wherever they chose.
			return b, "", "", []string{"Service " + name + " has no selector: its EndpointSlices are not the endpointslice controller's and are not used, so its share answers 503"}
		}
		var notes []string
		b.Endpoints, notes = discoveredBackend(name, svc, in.Endpoints[ref], port, in.External)
		return b, "", "", notes
	}
	switch {
	case svc.ClusterIP == "" || svc.ClusterIP == "None":
		return envoycfg.Backend{}, "Service " + name + " has no cluster IP; headless Services are not supported while backends are reached by cluster IP", "", nil
	}
	// Anything but an address would be handed to a resolver.
	if _, err := netip.ParseAddr(svc.ClusterIP); err != nil {
		return envoycfg.Backend{}, "Service " + name + " has a cluster IP that is not an address", "", nil
	}
	b.Endpoints = []envoycfg.Endpoint{{Host: svc.ClusterIP, Port: p}}
	return b, "", "", nil
}

// Service port appProtocols this implementation speaks (Gateway API's
// GEP-1911 and Kubernetes' own names).
const (
	appProtocolH2C = "kubernetes.io/h2c"
	appProtocolWS  = "kubernetes.io/ws"
	appProtocolWSS = "kubernetes.io/wss"
)

// backendProtocol works out from a Service port's appProtocol whether the
// backend is spoken to in HTTP/2 without TLS (h2c) or HTTP/1, or says why it
// cannot be served. Only names that say how to speak to the backend are
// taken; anything else (grpc, http2, https, a mesh's own names) is refused
// rather than guessed at, since a wrong guess fails on every request.
func backendProtocol(appProtocol string, grpc, webSocketOff bool) (http2 bool, problem string) {
	switch {
	case grpc && (appProtocol == "" || appProtocol == appProtocolH2C):
		// gRPC is HTTP/2; without TLS, as backends of GRPCRoutes were
		// always spoken to.
		return true, ""
	case grpc:
		return false, "appProtocol " + quote(appProtocol) + " is not supported for a GRPCRoute's backend; only " + appProtocolH2C + " is"
	case appProtocol == "" || strings.EqualFold(appProtocol, "http"):
		return false, ""
	case appProtocol == appProtocolH2C:
		return true, ""
	case appProtocol == appProtocolWS && webSocketOff:
		return false, "appProtocol " + appProtocolWS + " asks for WebSocket, which this installation does not take"
	case appProtocol == appProtocolWS:
		// Plain HTTP/1 with upgrades, which every HTTP/1 route takes.
		return false, ""
	case appProtocol == appProtocolWSS || strings.EqualFold(appProtocol, "https"):
		return false, "appProtocol " + quote(appProtocol) + " needs TLS to the backend, which takes a BackendTLSPolicy"
	}
	return false, "appProtocol " + quote(appProtocol) + " is not supported"
}

// tlsBackendProtocol is backendProtocol for a port a BackendTLSPolicy
// targets: HTTP/1 over TLS, or HTTP/2 over TLS for gRPC. An appProtocol that
// says plain text contradicts the policy and is refused, not guessed at.
func tlsBackendProtocol(appProtocol string, grpc, webSocketOff bool) (http2 bool, problem string) {
	switch {
	case grpc && appProtocol == "":
		return true, ""
	case grpc:
		return false, "appProtocol " + quote(appProtocol) + " is not supported for a GRPCRoute's backend with a BackendTLSPolicy; leave it unset"
	case appProtocol == appProtocolWSS && webSocketOff:
		return false, "appProtocol " + appProtocolWSS + " asks for WebSocket, which this installation does not take"
	case appProtocol == "" || appProtocol == appProtocolWSS || strings.EqualFold(appProtocol, "https"):
		return false, ""
	}
	return false, "appProtocol " + quote(appProtocol) + " does not go with the port's BackendTLSPolicy"
}

func quote(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return fmt.Sprintf("%q", s)
}

// RefersTo reports whether a route's parent reference names this Gateway.
// A reference to another kind with the same name (a Service, for a mesh) does
// not.
func RefersTo(ref gatewayv1.ParentReference, routeNamespace string, gw *gatewayv1.Gateway) bool {
	return refersTo(ref, routeNamespace, gw)
}

func refersTo(ref gatewayv1.ParentReference, routeNamespace string, gw *gatewayv1.Gateway) bool {
	if ref.Group != nil && string(*ref.Group) != gatewayGroup {
		return false
	}
	if ref.Kind != nil && string(*ref.Kind) != "Gateway" {
		return false
	}
	ns := routeNamespace
	if ref.Namespace != nil {
		ns = string(*ref.Namespace)
	}
	return ns == gw.Namespace && string(ref.Name) == gw.Name
}

// admits reports whether a listener accepts routes from a namespace. This is
// the Gateway owner's control over who may publish through it, so anything
// unclear is a refusal.
func admits(l gatewayv1.Listener, kind, gatewayNamespace, routeNamespace string, nsLabels map[string]map[string]string) bool {
	// A route of a kind the listener's protocol does not carry is refused,
	// whatever allowedRoutes says.
	if !kindFits(l.Protocol, kind) {
		return false
	}
	from := gatewayv1.NamespacesFromSame
	var selector *metav1.LabelSelector
	if ar := l.AllowedRoutes; ar != nil {
		if len(ar.Kinds) > 0 {
			ok := false
			for _, k := range ar.Kinds {
				if string(k.Kind) == kind && (k.Group == nil || string(*k.Group) == gatewayGroup) {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
		if ar.Namespaces != nil {
			if ar.Namespaces.From != nil {
				from = *ar.Namespaces.From
			}
			selector = ar.Namespaces.Selector
		}
	}
	switch from {
	case gatewayv1.NamespacesFromSame:
		return routeNamespace == gatewayNamespace
	case gatewayv1.NamespacesFromAll:
		return true
	case gatewayv1.NamespacesFromSelector:
		// A nil selector would select everything once converted, which is
		// the opposite of what a half-written selector should do.
		if selector == nil {
			return false
		}
		sel, err := metav1.LabelSelectorAsSelector(selector)
		if err != nil {
			return false
		}
		l, known := nsLabels[routeNamespace]
		return known && sel.Matches(labels.Set(l))
	}
	return false
}

// intersectHostnames returns the hostnames a route is served under on a
// listener. "*" stands for any host. ok is false when the route names
// hostnames and none of them falls under the listener's.
func intersectHostnames(listener *gatewayv1.Hostname, route []gatewayv1.Hostname) (hosts []string, ok bool) {
	lh := ""
	if listener != nil {
		lh = string(*listener)
	}
	if len(route) == 0 {
		if lh == "" {
			return []string{"*"}, true
		}
		return []string{lh}, true
	}
	for _, rh := range route {
		if h, match := intersect(lh, string(rh)); match && !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	return hosts, len(hosts) > 0
}

// covers reports whether a wildcard pattern "*.suffix" covers name, which may
// itself be a wildcard. The pattern does not cover its own apex.
func covers(pattern, name string) bool {
	return strings.HasSuffix(name, pattern[1:]) && len(name) > len(pattern)-1
}

func intersect(listener, route string) (string, bool) {
	if listener == "" || listener == route {
		return route, true
	}
	lw, rw := strings.HasPrefix(listener, "*."), strings.HasPrefix(route, "*.")
	switch {
	case lw && covers(listener, route):
		return route, true
	case rw && covers(route, listener):
		return listener, true
	}
	return "", false
}

// unsupportedInRule lists what a rule asks for that is not implemented, or
// that would reach outside the route's namespace. Filters are read apart, by
// parseRuleFilters.
func unsupportedInRule(rule gatewayv1.HTTPRouteRule) []string {
	var reasons []string
	if rule.SessionPersistence != nil {
		reasons = append(reasons, "session persistence is not supported")
	}
	if len(rule.BackendRefs) > envoycfg.MaxBackendsPerRoute {
		reasons = append(reasons, fmt.Sprintf("a rule may have at most %d backends, found %d", envoycfg.MaxBackendsPerRoute, len(rule.BackendRefs)))
		return reasons
	}
	return reasons
}

// timing is a rule's timeouts and retry policy, in model terms.
type timing struct {
	request, backend time.Duration
	retry            *envoycfg.Retry
}

// Objects are not trusted to have been validated by the API server, so the
// duration syntax is checked again.
func parseDuration(d gatewayv1.Duration) (time.Duration, bool) {
	return envoycfg.ParseDuration(string(d))
}

// ruleTiming reads a rule's timeouts and retry policy, or says why they
// cannot be served. A zero timeout asks for none; for the whole request
// Gateway API then wants the longest one allowed, envoycfg.MaxRequestTimeout.
func ruleTiming(rule gatewayv1.HTTPRouteRule) (timing, string) {
	var t timing
	// zero is what "0s" becomes: the longest allowed for the whole
	// request, but no per-try timeout at all for a backend request, which
	// also leaves it within the whole.
	timeout := func(d *gatewayv1.Duration, what string, zero time.Duration) (time.Duration, string) {
		if d == nil {
			return 0, ""
		}
		v, ok := parseDuration(*d)
		switch {
		case !ok:
			return 0, "the " + what + " timeout " + quote(string(*d)) + " is not a duration"
		case v == 0:
			return zero, ""
		case v > envoycfg.MaxRequestTimeout:
			return 0, "the " + what + " timeout is above " + envoycfg.MaxRequestTimeout.String()
		}
		return v, ""
	}
	if to := rule.Timeouts; to != nil {
		var reason string
		if t.request, reason = timeout(to.Request, "request", envoycfg.MaxRequestTimeout); reason != "" {
			return t, reason
		}
		if t.backend, reason = timeout(to.BackendRequest, "backend request", 0); reason != "" {
			return t, reason
		}
		if t.request > 0 && t.backend > t.request {
			return t, "the backend request timeout is longer than the request timeout"
		}
	}
	if re := rule.Retry; re != nil {
		p := &envoycfg.Retry{Attempts: 1}
		if re.Attempts != nil {
			if *re.Attempts < 1 || *re.Attempts > envoycfg.MaxRetryAttempts {
				return t, fmt.Sprintf("retry attempts must be 1 to %d", envoycfg.MaxRetryAttempts)
			}
			p.Attempts = uint32(*re.Attempts)
		}
		for _, c := range re.Codes {
			// 4xx codes are allowed by Gateway API but not required, and
			// retrying them is rarely right; refused rather than ignored.
			if c < 500 || c > 599 {
				return t, "retry status code " + strconv.Itoa(int(c)) + " is not supported; only 500 to 599 are"
			}
			if !slices.Contains(p.Codes, uint32(c)) {
				p.Codes = append(p.Codes, uint32(c))
			}
		}
		if re.Backoff != nil {
			v, ok := parseDuration(*re.Backoff)
			switch {
			case !ok:
				return t, "the retry backoff " + quote(string(*re.Backoff)) + " is not a duration"
			case v > envoycfg.MaxRetryBackoff:
				return t, "the retry backoff is above " + envoycfg.MaxRetryBackoff.String()
			}
			p.Backoff = v
		}
		t.retry = p
	}
	return t, ""
}

// backendRefProblem says why a backend reference is invalid, with the
// Gateway API reason for the route's ResolvedRefs condition; nothing when it
// is usable. kind and namespace are the route's.
func backendRefProblem(in Input, kind, namespace string, b gatewayv1.HTTPBackendRef, grpc bool) ([]string, string) {
	reasons, code := refProblems(in, kind, namespace, b.BackendRef)
	if len(reasons) > 0 {
		return reasons, code
	}
	backend, reason, why, _ := resolveBackend(in, namespace, backendNamespace(namespace, b), string(b.Name), *b.Port, grpc)
	if reason != "" {
		if why != "" {
			code = string(why)
		}
		return []string{reason}, code
	}
	// The generator's own checks, such as addresses a backend must not have.
	probe := envoycfg.Route{Name: "probe", PathPrefix: "/", Backend: backend}
	if problems := envoycfg.ValidateRoute(probe, false); len(problems) > 0 {
		return problems, code
	}
	return nil, ""
}

// refProblems checks what a backend reference of any route kind says before
// its Service is looked up: kind, grant, port and weight.
func refProblems(in Input, kind, namespace string, b gatewayv1.BackendRef) ([]string, string) {
	var reasons []string
	code := string(gatewayv1.RouteReasonBackendNotFound)
	if b.Group != nil && *b.Group != "" {
		reasons = append(reasons, "group "+quote(string(*b.Group))+" is not supported")
		code = string(gatewayv1.RouteReasonInvalidKind)
	}
	if b.Kind != nil && *b.Kind != "Service" {
		reasons = append(reasons, "kind "+quote(string(*b.Kind))+" is not supported")
		code = string(gatewayv1.RouteReasonInvalidKind)
	}
	// A backend in another namespace needs that namespace's consent, a
	// ReferenceGrant there; without it a route could publish someone else's
	// service. Checked before the Service is looked up, so that the answer
	// does not tell whether it exists where the route may not look.
	target := backendNamespace(namespace, gatewayv1.HTTPBackendRef{BackendRef: b})
	switch {
	case !dnsLabel(target):
		reasons = append(reasons, "the backend namespace is not a valid name")
	case !ServiceGranted(in.Grants, kind, namespace, target, string(b.Name)):
		reasons = append(reasons, "the backend is in another namespace, and no ReferenceGrant there permits it")
		code = string(gatewayv1.RouteReasonRefNotPermitted)
	}
	if b.Port == nil {
		reasons = append(reasons, "no port")
	} else if *b.Port < 1 || *b.Port > 65535 {
		reasons = append(reasons, "the port is out of range")
	}
	if b.Weight != nil && (*b.Weight < 0 || *b.Weight > envoycfg.MaxBackendWeight) {
		reasons = append(reasons, "the weight is out of range")
	}
	return reasons, code
}

// backendRefsReason is the worst ResolvedRefs reason among a route's
// backends, or "" when all resolve. A rule with more backends than allowed
// is unsupported anyway; only as many as allowed are looked at, so the cost
// stays bounded.
// The route's kind and protocol matter: a grant is for one kind of route, and
// an appProtocol may suit one and not the other.
func backendRefsReason(in Input, src source) string {
	worst := ""
	r := src.route
	for _, rule := range r.Spec.Rules {
		refs := rule.BackendRefs
		if len(refs) > envoycfg.MaxBackendsPerRoute {
			refs = refs[:envoycfg.MaxBackendsPerRoute]
		}
		for _, ref := range refs {
			if why, code := backendRefProblem(in, src.kind, r.Namespace, ref, src.grpc); len(why) > 0 {
				worst = worseRefReason(worst, code)
			}
		}
	}
	return worst
}

// worseRefReason keeps the more severe of two ResolvedRefs reasons.
func worseRefReason(a, b string) string {
	rank := map[string]int{
		string(gatewayv1.RouteReasonBackendNotFound):     1,
		string(gatewayv1.RouteReasonUnsupportedProtocol): 2,
		string(gatewayv1.RouteReasonInvalidKind):         3,
		string(gatewayv1.RouteReasonRefNotPermitted):     4,
	}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// backendNamespace is the namespace of the Service a backend reference
// names: its own when it says one, else the route's.
func backendNamespace(routeNamespace string, b gatewayv1.HTTPBackendRef) string {
	if b.Namespace != nil {
		return string(*b.Namespace)
	}
	return routeNamespace
}

// ruleBackends resolves a rule's backends. One backend without a weight is
// the plain case; otherwise the rule splits by weight. Weights default to 1
// as in Gateway API, and the same Service listed twice counts once, with
// the weights added. All weights 0 is served as Gateway API asks: 500 for
// the rule's requests, the path staying the rule's. The refs have passed
// backendRefProblem, ReferenceGrants included.
func ruleBackends(in Input, kind, namespace string, refs []gatewayv1.HTTPBackendRef, grpc bool) (envoycfg.Backend, []envoycfg.WeightedBackend, []string, string) {
	var split []envoycfg.WeightedBackend
	var notes []string
	filtered := false
	for bi, ref := range refs {
		target := backendNamespace(namespace, ref)
		if !ServiceGranted(in.Grants, kind, namespace, target, string(ref.Name)) {
			return envoycfg.Backend{}, nil, nil, "backend " + strconv.Itoa(bi) + ": no ReferenceGrant permits it"
		}
		b, reason, _, more := resolveBackend(in, namespace, target, string(ref.Name), *ref.Port, grpc)
		if reason != "" {
			return envoycfg.Backend{}, nil, nil, "backend " + strconv.Itoa(bi) + ": " + reason
		}
		req, resp, why := backendHeaderMods(ref.Filters)
		if why != "" {
			return envoycfg.Backend{}, nil, nil, "backend " + strconv.Itoa(bi) + ": " + why
		}
		filtered = filtered || len(ref.Filters) > 0
		for _, n := range more {
			if !slices.Contains(notes, n) {
				notes = append(notes, n)
			}
		}
		w := uint32(1)
		if ref.Weight != nil {
			w = uint32(*ref.Weight)
		}
		if k := slices.IndexFunc(split, func(x envoycfg.WeightedBackend) bool { return x.Backend.Name == b.Name }); k >= 0 {
			// Each ref is within the bound and the sum is checked as it
			// grows, so it cannot overflow.
			if split[k].Weight += w; split[k].Weight > envoycfg.MaxBackendWeight {
				return envoycfg.Backend{}, nil, nil, "backends naming the same Service add up to a weight above " + strconv.Itoa(envoycfg.MaxBackendWeight)
			}
			continue
		}
		split = append(split, envoycfg.WeightedBackend{Backend: b, Weight: w, RequestHeaders: req, ResponseHeaders: resp})
	}
	notes = append(notes, hashConflictNote(split)...)
	// A backend's own header changes live on its entry of a split, so a
	// filtered backend stays one even when it is the only one.
	if len(split) == 1 && refs[0].Weight == nil && !filtered {
		return split[0].Backend, nil, notes, ""
	}
	return envoycfg.Backend{}, split, notes, ""
}

// matchOf turns one HTTPRoute match into the match fields of a route, or
// says why it cannot be served. Header names are compared in lower case,
// as HTTP names are case-insensitive.
func matchOf(m gatewayv1.HTTPRouteMatch) (envoycfg.Route, string) {
	var r envoycfg.Route
	kind, value := gatewayv1.PathMatchPathPrefix, "/"
	if m.Path != nil {
		if m.Path.Type != nil {
			kind = *m.Path.Type
		}
		if m.Path.Value != nil {
			value = *m.Path.Value
		}
	}
	switch kind {
	case gatewayv1.PathMatchPathPrefix:
		// "/api/" and "/api" name the same prefix. Only one slash is taken
		// off: "//" must stay invalid instead of becoming the catch-all "/".
		if len(value) > 1 && strings.HasSuffix(value, "/") && !strings.HasSuffix(value, "//") {
			value = strings.TrimSuffix(value, "/")
		}
		r.PathPrefix = value
	case gatewayv1.PathMatchExact:
		r.PathExact = value
	case gatewayv1.PathMatchRegularExpression:
		return r, "regular-expression path matches are not supported"
	default:
		return r, "path match type " + quote(string(kind)) + " is not supported"
	}
	if m.Method != nil {
		r.Method = string(*m.Method)
	}
	for _, h := range m.Headers {
		v := envoycfg.ValueMatch{Name: strings.ToLower(string(h.Name)), Value: h.Value}
		switch {
		case h.Type == nil || *h.Type == gatewayv1.HeaderMatchExact:
		case *h.Type == gatewayv1.HeaderMatchRegularExpression:
			return r, "regular-expression header matches are not supported"
		default:
			return r, "header match type " + quote(string(*h.Type)) + " is not supported"
		}
		r.Headers = append(r.Headers, v)
	}
	for _, q := range m.QueryParams {
		v := envoycfg.ValueMatch{Name: string(q.Name), Value: q.Value}
		switch {
		case q.Type == nil || *q.Type == gatewayv1.QueryParamMatchExact:
		case *q.Type == gatewayv1.QueryParamMatchRegularExpression:
			return r, "regular-expression query parameter matches are not supported"
		default:
			return r, "query parameter match type " + quote(string(*q.Type)) + " is not supported"
		}
		r.Query = append(r.Query, v)
	}
	return r, ""
}

// resolveCerts works out the certificates of an HTTPS listener, or says why
// it cannot be served. A reference to another namespace is checked against
// the ReferenceGrants before the Secret is looked up, so that the answer
// does not tell whether a Secret exists where the Gateway may not look.
// Messages never contain certificate material. A problem comes with its
// Gateway API reason, for the Accepted condition or, when unresolved is
// set, for ResolvedRefs.
func resolveCerts(l gatewayv1.Listener, gwNamespace string, in Input, secrets map[string]envoycfg.Secret) (certs []string, problem string, reason gatewayv1.ListenerConditionReason, unresolved bool) {
	invalidRef := func(p string) ([]string, string, gatewayv1.ListenerConditionReason, bool) {
		return nil, p, gatewayv1.ListenerReasonInvalidCertificateRef, true
	}
	unsupported := func(p string) ([]string, string, gatewayv1.ListenerConditionReason, bool) {
		return nil, p, gatewayv1.ListenerReasonUnsupportedValue, false
	}
	t := l.TLS
	switch {
	case t != nil && t.Mode != nil && *t.Mode != gatewayv1.TLSModeTerminate:
		return unsupported("only TLS mode Terminate is supported")
	case t == nil || len(t.CertificateRefs) == 0:
		return invalidRef("an HTTPS listener needs certificateRefs")
	case len(t.Options) > 0:
		// Options are implementation-specific; ignoring them would serve
		// with settings the owner did not ask for.
		return unsupported("TLS options are not supported")
	case len(t.CertificateRefs) > maxCertsPerListener:
		return unsupported(fmt.Sprintf("more than %d certificateRefs", maxCertsPerListener))
	}
	var out []string
	for _, ref := range t.CertificateRefs {
		if ref.Group != nil && *ref.Group != "" || ref.Kind != nil && *ref.Kind != "Secret" {
			return invalidRef("certificateRefs must refer to Secrets")
		}
		ns := gwNamespace
		if ref.Namespace != nil {
			ns = string(*ref.Namespace)
		}
		name := string(ref.Name)
		if !dnsLabel(ns) || !dnsName(name) {
			return invalidRef("a certificateRef does not name a valid Secret")
		}
		where := quote(ns + "/" + name)
		if ns != gwNamespace && !granted(in.Grants, "Gateway", gwNamespace, "Secret", ns, name) {
			return nil, "Secret " + where + " is in another namespace and no ReferenceGrant there permits it", gatewayv1.ListenerReasonRefNotPermitted, true
		}
		s, ok := in.Secrets[policy.ObjectRef{Namespace: ns, Name: name}]
		if !ok {
			return invalidRef("Secret " + where + " does not exist or is not of type kubernetes.io/tls")
		}
		if err := envoycfg.CheckKeyPair(s.Cert, s.Key); err != nil {
			return invalidRef("Secret " + where + ": " + err.Error())
		}
		key := ns + "/" + name
		secrets[key] = envoycfg.Secret{Name: key, CertPEM: s.Cert, KeyPEM: s.Key}
		if !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	return out, "", "", false
}

// listenerKinds gives the route kinds a listener takes of those it names,
// or of all it could take; invalid says it names another.
func listenerKinds(l gatewayv1.Listener, in Input) (kinds []string, invalid bool) {
	var served []string
	switch l.Protocol {
	case gatewayv1.TLSProtocolType:
		served = []string{"TLSRoute"}
	case gatewayv1.TCPProtocolType:
		served = []string{"TCPRoute"}
	default:
		served = []string{"HTTPRoute"}
		if in.GRPC {
			served = append(served, "GRPCRoute")
		}
	}
	if l.AllowedRoutes == nil || len(l.AllowedRoutes.Kinds) == 0 {
		return served, false
	}
	for _, k := range l.AllowedRoutes.Kinds {
		if (k.Group == nil || string(*k.Group) == gatewayGroup) && slices.Contains(served, string(k.Kind)) {
			if !slices.Contains(kinds, string(k.Kind)) {
				kinds = append(kinds, string(k.Kind))
			}
			continue
		}
		invalid = true
	}
	return kinds, invalid
}

// granted reports whether a grant in namespace ns lets objects of fromKind
// in fromNamespace refer to the object toKind/name there.
func granted(grants []Grant, fromKind, fromNamespace, toKind, ns, name string) bool {
	for _, g := range grants {
		if g.Namespace == ns && g.FromKind == fromKind && g.FromNamespace == fromNamespace && g.ToKind == toKind && (g.Name == "" || g.Name == name) {
			return true
		}
	}
	return false
}

// ServiceGranted reports whether a route of kind routeKind in
// routeNamespace may refer to the Service namespace/name: always within its
// own namespace, elsewhere only with a ReferenceGrant there.
func ServiceGranted(grants []Grant, routeKind, routeNamespace, namespace, name string) bool {
	return namespace == routeNamespace || granted(grants, routeKind, routeNamespace, "Service", namespace, name)
}

// grantKinds are the references a ReferenceGrant can permit that are acted
// on: from a kind of gateway.networking.k8s.io to a kind of the core group.
// Any other pair is ignored, so that a grant naming another kind never
// stands in for one of these.
var grantKinds = map[string][]string{
	"Gateway":   {"Secret", "ConfigMap"},
	"HTTPRoute": {"Service"},
	"GRPCRoute": {"Service"},
	"TLSRoute":  {"Service"},
	"TCPRoute":  {"Service"},
}

// GrantsOf extracts from a ReferenceGrant the permissions it gives into its
// namespace (see grantKinds).
func GrantsOf(g *gatewayv1.ReferenceGrant) []Grant {
	var out []Grant
	for _, from := range g.Spec.From {
		toKinds, ok := grantKinds[string(from.Kind)]
		if from.Group != gatewayv1.GroupName || !ok || from.Namespace == "" {
			continue
		}
		for _, to := range g.Spec.To {
			if to.Group != "" || !slices.Contains(toKinds, string(to.Kind)) {
				continue
			}
			sg := Grant{Namespace: g.Namespace, FromKind: string(from.Kind), FromNamespace: string(from.Namespace), ToKind: string(to.Kind)}
			if to.Name != nil {
				sg.Name = string(*to.Name)
				if sg.Name == "" {
					continue
				}
			}
			out = append(out, sg)
		}
	}
	return out
}

// SecretRefs lists the Secrets the conversion will look up for the
// Gateway: those of HTTPS listeners it would otherwise serve, in its own
// namespace or permitted by a grant. The caller reads these and no others,
// so that keys the Gateway may not use are not even fetched.
func SecretRefs(gw *gatewayv1.Gateway, grants []Grant) []policy.ObjectRef {
	var out []policy.ObjectRef
	for _, r := range listenerSecretRefs(gw, true) {
		if r.Namespace == gw.Namespace || granted(grants, "Gateway", gw.Namespace, "Secret", r.Namespace, r.Name) {
			out = append(out, r)
		}
	}
	return out
}

// listenerSecretRefs lists the Secrets named by the Gateway's listeners;
// with usable, only those of listeners whose TLS settings resolveCerts
// would accept.
func listenerSecretRefs(gw *gatewayv1.Gateway, usable bool) []policy.ObjectRef {
	var out []policy.ObjectRef
	for i, l := range gw.Spec.Listeners {
		if i == maxListeners {
			break
		}
		t := l.TLS
		if t == nil {
			continue
		}
		if usable && (l.Protocol != gatewayv1.HTTPSProtocolType || t.Mode != nil && *t.Mode != gatewayv1.TLSModeTerminate ||
			len(t.Options) > 0 || len(t.CertificateRefs) > maxCertsPerListener) {
			continue
		}
		for _, ref := range t.CertificateRefs {
			if usable && (ref.Group != nil && *ref.Group != "" || ref.Kind != nil && *ref.Kind != "Secret") {
				continue
			}
			ns := gw.Namespace
			if ref.Namespace != nil {
				ns = string(*ref.Namespace)
			}
			r := policy.ObjectRef{Namespace: ns, Name: string(ref.Name)}
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// RefersToSecret reports whether a listener of the Gateway names the Secret.
//
// Any reference counts: a Secret that becomes usable, or a grant that makes
// it so, must lead to a rebuild.
func RefersToSecret(gw *gatewayv1.Gateway, namespace, name string) bool {
	return slices.Contains(listenerSecretRefs(gw, false), policy.ObjectRef{Namespace: namespace, Name: name})
}

// trustedProxies reads the trusted-proxies annotation: set says it is
// there, and an empty value trusts no proxy, whatever the installation's
// default. Single addresses are accepted as host-length ranges.
func trustedProxies(annotations map[string]string) (proxies []netip.Prefix, set, ok bool) {
	v, set := annotations[v1alpha1.AnnotationTrustedProxies]
	if !set {
		return nil, false, true
	}
	if strings.TrimSpace(v) == "" {
		return nil, true, true
	}
	items := strings.Split(v, ",")
	if len(items) > envoycfg.MaxTrustedProxies {
		return nil, true, false
	}
	out := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		p, ok := parseRange(strings.TrimSpace(item))
		if !ok {
			return nil, true, false
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(out), true, true
}

// parseRange is the installation's defaults' rule (defaults.ProxyRange):
// an address or a canonical prefix, never /0, loopback, link-local,
// multicast or unspecified.
func parseRange(s string) (netip.Prefix, bool) { return defaults.ProxyRange(s) }

// proxyWarnings are the ranges wide enough that hosts other than proxies
// are likely in them, as for the installation's defaults.
func proxyWarnings(ps []netip.Prefix) []string {
	var s defaults.Settings
	for _, p := range ps {
		s.TrustedProxies = append(s.TrustedProxies, p.String())
	}
	return s.Warnings()
}
