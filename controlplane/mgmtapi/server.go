// Package mgmtapi is the management API of docs/design/management-api.md:
// the interface the web UI and scripts use. Every request is authenticated
// with the caller's Kubernetes token and authorised as that caller.
package mgmtapi

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/geoip"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/loginsec"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"golang.org/x/net/netutil"
	"golang.org/x/time/rate"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Config is what the API serves from.
type Config struct {
	Authn Authenticator
	Authz Authorizer
	// Reader reads policies, Gateways and GatewayClasses with the control
	// plane's own permissions; what a caller sees is decided by Authz.
	Reader client.Reader
	// GroupSlim is the Reader's slimmer of IP groups: the groups it holds
	// without their entries are read from APIReader, the API server.
	GroupSlim *kube.GroupSlimmer
	APIReader client.Reader
	// Inventory is the rule inventory of the rule files the gateways load,
	// as read, or nil when no inventory describes them.
	Inventory []byte
	// Forwarder makes writes as the caller; nil serves reads only.
	Forwarder Forwarder
	// Audit receives one record per write; it never holds a token. It is
	// required with a Forwarder.
	Audit Auditor
	// Snapshots gives what each Gateway serves, for the route views; nil
	// shows routes without their effective settings.
	Snapshots Snapshots
	// Acceptance, if set, says how a gateway's proxies stand with the
	// configuration in effect, from this replica: "no" (nothing against it),
	// "refused", "unconfirmed" or "unknown". The settings shown may not be
	// what they run.
	Acceptance func(gateway string) string
	// File, when set, serves a configuration file instead of the cluster
	// (file mode): read-only, with Authn a StaticToken; Reader, Snapshots
	// and Authz are then those of the file.
	File FileSource
	// Host, with File, is the configuration file of a host, which accounts
	// may edit through the /host paths (docs/design/host.md).
	Host *filemode.Runner
	// UI, when set, serves the web UI on every path outside /api: the
	// sign-in page and what it needs to anyone, the rest to a session only.
	// It needs Accounts.
	UI *UI
	// Accounts, when set, lets the web UI's accounts sign in
	// (docs/design/ui-accounts.md); bearer tokens work as before.
	Accounts accounts.Store
	// AccountForwarder makes accounts' writes, as the control plane: an
	// account has no token. nil leaves accounts unable to write.
	AccountForwarder Forwarder
	// OwnNamespace is the control plane's namespace, whose Services
	// (challenge, event store) accounts may not route to.
	OwnNamespace string
	// ProvisionsProxies: this control plane makes the Gateways' proxies, and
	// the Reader holds their Deployments (its namespace, its label). Off, the
	// gateway views read none: listing Deployments would start a watch of
	// every one in the cluster, which its permissions refuse and which then
	// waits, holding the request, until it is cancelled.
	ProvisionsProxies bool
	// EndpointSlices: the Reader holds them (backends are Pods, not
	// ClusterIPs), and the route guard compares Services by their endpoints
	// as well as their selectors.
	EndpointSlices bool
	// TrustedProxies are the addresses of the proxies in front of the API
	// (an Ingress, a load balancer) whose X-Forwarded-For is believed, only
	// its last entry; empty believes none. Every address in them can name
	// any source it likes: the proxies themselves only, never a range with
	// clients in it.
	// Without them every caller behind such a proxy shares its address, and
	// so the limits and locks counted by source.
	TrustedProxies []netip.Prefix
	// AllowedHosts are, in file mode, the names and addresses besides the
	// loopback ones the API answers requests to (ParseAllowedHosts), for a
	// console reached from other machines or through the gateway.
	AllowedHosts []string
	// AuthPolicies: the cluster serves the AuthPolicy resource, and the API
	// reads and writes it. SignIn: the installation allows sign-in providers
	// (an OIDC key and allow-list), reported by /info.
	AuthPolicies, SignIn bool
	// Kinds says which of controller.OptionalKinds the cluster serves: the
	// Reader holds only those, so only those are listed.
	Kinds map[string]bool
	// Events, if set, answers the event queries; without it they answer 503.
	Events EventQuerier
	// Releases, if set, keeps the bans Gateways' owners lift; without it, or
	// with the installation's switch off, those requests answer 503. It
	// needs Audit.
	Releases ReleaseStore
	// Traffic, if set, answers the traffic statistics; without it they
	// answer 503. TrafficEnabled is the installation's switch, reported by
	// /info; TrafficKeySince, when the hash key in use was made, so that a
	// range across a change says its sketches merge too high.
	Traffic         TrafficQuerier
	TrafficEnabled  bool
	TrafficKeySince func() time.Time
	// TrafficSwitch, if set (a host), keeps the statistics' switch under
	// /settings/traffic, and TrafficOn says whether the gateways were last
	// built with them; it needs Audit.
	TrafficSwitch TrafficSwitchStore
	TrafficOn     func() bool
	// TrafficBlocked, when not empty, is why the switch turned on has no
	// effect on this host: no-key or no-event-log.
	TrafficBlocked string
	// GeoIP, if set (a host), keeps the region database under
	// /settings/geoip; it needs Audit.
	GeoIP GeoIPStore
	// AuditLog, if set, answers the audit log's queries from the account
	// database's copy (AuditLog); without it they answer 503, saying so.
	AuditLog AuditQuerier
	// Appearance, if set, keeps the visitor pages' look, read and changed
	// under /settings/appearance; it needs Audit.
	Appearance AppearanceStore
	// AppearanceLeftOut, if set (a host), names the gateways running
	// without the stored look, said in GET /settings/appearance.
	AppearanceLeftOut func() []string
	// Retention, if set (a host), keeps how long events and the audit
	// copy are kept, changed under PUT /settings/retention; it needs Audit.
	Retention RetentionStore
	// AccessLog, if set (a host), is searched under /host/access-log and
	// its use reported with the retentions.
	AccessLog AccessLogSource
	// AccessLogSettings, if set (a host), keeps what the access log keeps
	// beyond its fixed fields, under /settings/access-log; it needs Audit.
	AccessLogSettings AccessLogSettingsStore
	// AccessLogDecisions, if set, adds the WAF's decisions to the access
	// log's entries; without it a search says they are not available.
	AccessLogDecisions AccessLogDecisions
	// Defaults, if set, keeps the installation's defaults, read, previewed
	// and changed under /settings/defaults; it needs Audit and Snapshots.
	Defaults DefaultsStore
	// Certificates, if set, lists the certificates in use and when they
	// expire (/settings/certificates, and a Gateway's listeners).
	Certificates *alerting.CertificateSource
	// Parameters are the GatewayClasses' parameter ConfigMaps, whose error
	// pages /settings/error-pages lists; nil lists none.
	Parameters *ParameterConfigMaps
	// EventStatus, if set, reads the event store's status for
	// /settings/event-output; without it that says none is configured.
	EventStatus EventStatus
	// Alerting, if set, serves /settings/alerting; it needs Audit.
	Alerting *Alerting
	// Quota, if set, answers the quota views; without it they answer 503.
	Quota *QuotaSource
	// LoginSecurity, if set, holds the sign-in rules in effect and keeps
	// them, read and changed under /settings/login-security; it needs
	// Audit. Without it the built-in rules are in effect.
	LoginSecurity *loginsec.Holder
	// TOTPProblem says why two-step verification is unavailable when the
	// store has no key: what /settings/login-security and the session tell.
	TOTPProblem string
	Log         logr.Logger
}

const (
	maxToken      = 8 << 10
	maxHeaderSize = 16 << 10
	apiPrefix     = "/api/v1"
)

// ErrNoAudit is returned for writes without an audit record to keep.
var ErrNoAudit = errors.New("writes need an audit sink")

// ErrFileMode is returned for a file mode configuration that is not one.
var ErrFileMode = errors.New("file mode is read-only and authenticated by a static token")

// Handler returns the API. Checks run in the contract's order:
// authentication, authorisation, then the request itself.
func Handler(cfg Config) (http.Handler, error) {
	if (cfg.Forwarder != nil || cfg.Releases != nil || cfg.Appearance != nil || cfg.Retention != nil || cfg.Alerting != nil || cfg.LoginSecurity != nil || cfg.TrafficSwitch != nil || cfg.GeoIP != nil) && (cfg.Audit == nil || isNil(cfg.Audit)) {
		return nil, ErrNoAudit
	}
	if cfg.UI != nil && cfg.Accounts == nil {
		return nil, ErrUINeedsAccounts
	}
	waf, access := wafPolicies, accessPolicies
	if cfg.File != nil {
		_, static := cfg.Authn.(*StaticToken)
		if h, ok := cfg.Authn.(*HostAuthn); ok && cfg.Host != nil {
			// A host's API tokens sit beside its static token, never in
			// place of it.
			_, static = h.static.(*StaticToken)
		}
		if !static || cfg.Forwarder != nil {
			return nil, ErrFileMode
		}
		fm := fileMode{source: cfg.File}
		cfg.Reader, cfg.Snapshots, cfg.Authz = fm, fm, fileAuthz{}
		waf, access = fm.kinds()
	} else {
		cfg.Authz = accountAuthz{next: cfg.Authz}
	}
	s := &server{cfg: cfg, pages: newPager(), sources: newKeyedLimiter(5, 10), callers: newKeyedLimiter(20, 50),
		writers: newKeyedLimiter(1, 5), allWrites: rate.NewLimiter(20, 40), refusedLog: newKeyedLimiter(1, 3),
		exports: newKeyedLimiter(exportRate, exportBurst), logins: newKeyedLimiter(1.0/6, 10), allLogins: rate.NewLimiter(20, 40),
		forwarding: make(chan struct{}, maxForwarding)}
	mux := http.NewServeMux()
	route := func(pattern string, methods map[string]http.HandlerFunc) {
		if routeSeen != nil {
			routeSeen(pattern, slices.Collect(maps.Keys(methods)))
		}
		mux.HandleFunc(apiPrefix+pattern, func(w http.ResponseWriter, r *http.Request) {
			h, ok := methods[r.Method]
			if !ok {
				allowed := make([]string, 0, len(methods))
				for m := range methods {
					allowed = append(allowed, m)
				}
				w.Header().Set("Allow", strings.Join(allowed, ", "))
				problem(w, r, http.StatusMethodNotAllowed, "")
				return
			}
			h(w, r)
		})
	}
	route("/info", map[string]http.HandlerFunc{"GET": s.info})
	for _, k := range []struct {
		kind policyKind
		w    writeKind
	}{{waf, wafWrites}, {access, accessWrites}, {authPolicies, authWrites}} {
		if k.kind.resource == authPolicies.resource && (cfg.File != nil || !cfg.AuthPolicies) {
			continue
		}
		collection := map[string]http.HandlerFunc{"GET": s.listPolicies(k.kind)}
		item := map[string]http.HandlerFunc{"GET": s.getPolicy(k.kind)}
		if cfg.Forwarder != nil {
			collection["POST"] = s.write(k.kind, k.w, opCreate)
			item["PUT"] = s.write(k.kind, k.w, opReplace)
			item["DELETE"] = s.write(k.kind, k.w, opDelete)
		}
		route("/namespaces/{namespace}/"+k.kind.resource, collection)
		route("/namespaces/{namespace}/"+k.kind.resource+"/{name}", item)
	}
	if cfg.File == nil && cfg.Kinds["IPGroup"] {
		collection := map[string]http.HandlerFunc{"GET": s.listIPGroups}
		item := map[string]http.HandlerFunc{"GET": s.getIPGroup}
		if cfg.Forwarder != nil {
			collection["POST"] = s.write(ipGroups, ipGroupWrites, opCreate)
			item["PUT"] = s.write(ipGroups, ipGroupWrites, opReplace)
			item["DELETE"] = s.write(ipGroups, ipGroupWrites, opDelete)
		}
		route("/namespaces/{namespace}/ipgroups", collection)
		route("/namespaces/{namespace}/ipgroups/{name}", item)
		route("/ipgroups/global", map[string]http.HandlerFunc{"GET": s.globalIPGroups})
	}
	if cfg.File != nil && cfg.Host != nil {
		s.hostRoutes(route)
	}
	route("/namespaces/{namespace}/gateways/{name}/rules", map[string]http.HandlerFunc{"GET": s.rules})
	route("/gateways", map[string]http.HandlerFunc{"GET": s.listGateways})
	// Within the callers' cap on concurrent queries: a Gateway's view reads
	// its certificates' expiry too (review 2 H-A).
	route("/namespaces/{namespace}/gateways/{name}", map[string]http.HandlerFunc{"GET": s.eventLimited(s.getGateway)})
	routeCollection := map[string]http.HandlerFunc{"GET": s.listRoutes}
	routeItem := map[string]http.HandlerFunc{"GET": s.getRoute}
	if cfg.Forwarder != nil && cfg.File == nil {
		// The wizard creates and edits; removing a route stays with kubectl.
		routeCollection["POST"] = s.write(routes, routeWrites, opCreate)
		routeItem["PUT"] = s.write(routes, routeWrites, opReplace)
	}
	route("/namespaces/{namespace}/httproutes", routeCollection)
	route("/namespaces/{namespace}/httproutes/{name}", routeItem)
	route("/namespaces/{namespace}/gateways/{name}/routes", map[string]http.HandlerFunc{"GET": s.eventLimited(s.gatewayRoutes)})
	for _, k := range otherRouteKinds {
		if cfg.File == nil && cfg.Kinds[k.kind] {
			route("/namespaces/{namespace}/"+k.resource, map[string]http.HandlerFunc{"GET": s.listKindRoutes(k)})
		}
	}
	// Read only: these are written with kubectl.
	for _, k := range s.readOnlyPolicyKinds() {
		route("/namespaces/{namespace}/"+k.resource, map[string]http.HandlerFunc{"GET": s.listPolicies(k)})
		route("/namespaces/{namespace}/"+k.resource+"/{name}", map[string]http.HandlerFunc{"GET": s.getPolicy(k)})
	}
	// A host's control plane has accounts, events and the audit log like a
	// cluster's, over the file's one namespace.
	if cfg.File == nil || cfg.Host != nil {
		route("/namespaces/{namespace}/events", map[string]http.HandlerFunc{"GET": s.eventLimited(s.namespaceEvents)})
		route("/namespaces/{namespace}/events/uninspected-summary", map[string]http.HandlerFunc{"GET": s.eventLimited(s.namespaceSummary)})
		route("/namespaces/{namespace}/events/counts", map[string]http.HandlerFunc{"GET": s.eventLimited(s.namespaceCounts)})
		route("/events/counts", map[string]http.HandlerFunc{"GET": s.eventLimited(s.platformCounts)})
		route("/namespaces/{namespace}/gateways/{name}/events", map[string]http.HandlerFunc{"GET": s.eventLimited(s.gatewayEvents)})
		route("/namespaces/{namespace}/gateways/{name}/events/uninspected-summary", map[string]http.HandlerFunc{"GET": s.eventLimited(s.gatewaySummary)})
		route("/audit", map[string]http.HandlerFunc{"GET": s.eventLimited(s.listAudit)})
		route("/audit/daily", map[string]http.HandlerFunc{"GET": s.eventLimited(s.auditDaily)})
		route("/settings/event-output", map[string]http.HandlerFunc{"GET": s.eventLimited(s.eventOutput)})
		route("/settings/certificates", map[string]http.HandlerFunc{"GET": s.eventLimited(s.certificates)})
		alertingRoutes := map[string]http.HandlerFunc{"GET": s.getAlerting}
		if cfg.Alerting != nil {
			alertingRoutes["PUT"] = s.putAlerting
		}
		route("/settings/alerting", alertingRoutes)
		route("/settings/alerting/test", map[string]http.HandlerFunc{"POST": s.testAlerting})
		route("/settings/alerting/history", map[string]http.HandlerFunc{"GET": s.alertingHistory})
		appearance := map[string]http.HandlerFunc{"GET": s.getAppearance}
		if cfg.Appearance != nil {
			appearance["PUT"] = s.putAppearance
		}
		route("/settings/appearance", appearance)
		retentionRoutes := map[string]http.HandlerFunc{"GET": s.eventLimited(s.retention)}
		if cfg.Retention != nil {
			retentionRoutes["PUT"] = s.putRetention
		}
		route("/settings/retention", retentionRoutes)
		if cfg.File != nil {
			route("/quota", map[string]http.HandlerFunc{"GET": s.eventLimited(s.fileQuota)})
		}
		if cfg.Accounts != nil {
			route("/accounts", map[string]http.HandlerFunc{"GET": s.listAccounts, "POST": s.createAccount})
			route("/accounts/{name}", map[string]http.HandlerFunc{"PUT": s.updateAccount, "DELETE": s.deleteAccount})
			route("/accounts/{name}/password", map[string]http.HandlerFunc{"PUT": s.resetPassword})
			route("/accounts/{name}/totp", map[string]http.HandlerFunc{"DELETE": s.resetTOTP})
			route("/accounts/{name}/unlock", map[string]http.HandlerFunc{"POST": s.unlockAccount})
			route("/accounts/{name}/sessions/end", map[string]http.HandlerFunc{"POST": s.endAccountSessions})
			route("/settings/login-security", map[string]http.HandlerFunc{"GET": s.getLoginSecurity, "PUT": s.putLoginSecurity})
			route("/settings/login-security/restore", map[string]http.HandlerFunc{"POST": s.restoreLoginSecurity})
			s.tokenRoutes(route)
		}
	}
	// Traffic statistics are read in a cluster and on a host alike; a host
	// also keeps their switch and its region database itself.
	if cfg.File == nil || cfg.Host != nil {
		route("/traffic/summary", map[string]http.HandlerFunc{"GET": s.trafficEndpoint(nil, true, false, s.trafficSummary)})
		route("/traffic/series", map[string]http.HandlerFunc{"GET": s.trafficEndpoint([]string{"step", "metrics"}, true, false, s.trafficSeries)})
		route("/traffic/top", map[string]http.HandlerFunc{"GET": s.trafficEndpoint([]string{"dimension", "limit"}, true, false, s.trafficTop)})
		route("/traffic/paths", map[string]http.HandlerFunc{"GET": s.trafficEndpoint([]string{"sort", "limit"}, true, false, s.trafficPaths)})
		route("/traffic/regions", map[string]http.HandlerFunc{"GET": s.trafficEndpoint([]string{"kind", "scope"}, true, false, s.trafficRegions)})
		route("/traffic/rate", map[string]http.HandlerFunc{"GET": s.trafficEndpoint([]string{"last"}, false, false, s.trafficRate)})
		route("/traffic/modules", map[string]http.HandlerFunc{"GET": s.trafficEndpoint(nil, true, false, s.trafficModules)})
		route("/traffic/attackers", map[string]http.HandlerFunc{"GET": s.trafficEndpoint([]string{"limit"}, true, true, s.trafficAttackers)})
		if cfg.TrafficSwitch != nil {
			route("/settings/traffic", map[string]http.HandlerFunc{"GET": s.getTrafficSwitch, "PUT": s.putTrafficSwitch})
		}
		if cfg.GeoIP != nil {
			route("/settings/geoip", map[string]http.HandlerFunc{"GET": s.getGeoIP})
			route("/settings/geoip/download", map[string]http.HandlerFunc{"POST": s.downloadGeoIP})
			route("/settings/geoip/upload", map[string]http.HandlerFunc{"POST": s.uploadGeoIP})
		}
	}
	if cfg.File == nil {
		route("/namespaces", map[string]http.HandlerFunc{"GET": s.listNamespaces})
		route("/namespaces/{namespace}/quota", map[string]http.HandlerFunc{"GET": s.eventLimited(s.namespaceQuota)})
		route("/quota", map[string]http.HandlerFunc{"GET": s.eventLimited(s.platformQuota)})
		route("/namespaces/{namespace}/gateways/{name}/behavior/releases", map[string]http.HandlerFunc{"GET": s.listReleases, "POST": s.release})
		defaultsRoutes := map[string]http.HandlerFunc{"GET": s.getDefaults}
		if cfg.Defaults != nil {
			defaultsRoutes["PUT"] = s.putDefaults
		}
		route("/settings/defaults", defaultsRoutes)
		route("/settings/defaults/preview", map[string]http.HandlerFunc{"POST": s.eventLimited(s.previewDefaults)})
		route("/settings/error-pages", map[string]http.HandlerFunc{"GET": s.errorPages})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { problem(w, r, http.StatusNotFound, "") })
	guarded := func(api http.Handler) http.Handler {
		if cfg.UI != nil {
			return withUI(api, cfg.UI, s.signedIn)
		}
		return api
	}
	if cfg.File != nil {
		return s.common(fileHost(guarded(s.sessionRoutes(s.authenticateAny(fileReadOnly(mux, cfg.Host != nil)))), cfg.AllowedHosts)), nil
	}
	return s.common(guarded(s.sessionRoutes(s.authenticateAny(mux)))), nil
}

// routeSeen, when set, is told every route registered: the tests walk
// them all, so that one added later is checked without being listed.
var routeSeen func(pattern string, methods []string)

type server struct {
	cfg        Config
	pages      *pager
	sources    *keyedLimiter
	callers    *keyedLimiter
	writers    *keyedLimiter
	allWrites  *rate.Limiter
	refusedLog *keyedLimiter
	// exports limits the access log's exports per caller: each is kept in
	// the audit copy whatever its class's rate.
	exports *keyedLimiter
	// logins limits sign-ins and password changes per source, allLogins
	// all of them together: each costs a password hash.
	logins       *keyedLimiter
	allLogins    *rate.Limiter
	eventQueries eventSlots
	trafficInfo  trafficInfo
	// forwarding bounds the writes under way: each holds a request body,
	// and a slow API server would otherwise let them pile up.
	forwarding chan struct{}
}

const maxForwarding = 32

// isNil catches an interface holding a nil pointer, which would pass the
// check above and fail only once a write had been made.
func isNil(v any) bool {
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

type ctxKey int

const (
	userKey ctxKey = iota
	requestIDKey
	sourceKey
)

func userOf(r *http.Request) User { u, _ := r.Context().Value(userKey).(User); return u }

func requestID(r *http.Request) string { id, _ := r.Context().Value(requestIDKey).(string); return id }

// common sets what every response carries and gives the request an id.
func (s *server) common(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b [16]byte
		_, _ = rand.Read(b[:])
		ctx := context.WithValue(r.Context(), requestIDKey, hex.EncodeToString(b[:]))
		client := s.clientAddr(r)
		// The store keeps where a session was opened from with it.
		ctx = accounts.WithClient(context.WithValue(ctx, sourceKey, client), client, r.UserAgent())
		r = r.WithContext(ctx)
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// authenticateFile is authenticate for file mode. Every caller there comes
// from the loopback address, so a limit per source before the check would
// let any local process, or a web page making requests to it, crowd out
// the token's holder. The check is a file read and a digest, with no
// review to protect: failures alone are limited, and the holder's
// requests only by the limit per caller. That limit answers 429 but does
// not stop a local process from guessing: refusing to compare once over
// it would hand that process the holder's access instead. Guessing is
// held off by the token's entropy; file mode logs failures so that a
// guessing run shows.
func (s *server) authenticateFile(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearer(r)
		var u User
		var err error = ErrUnauthenticated
		// An API token is looked up in the database: a source that already
		// failed too often does not get to make it look up more. The
		// static token is compared whatever (see above).
		if ok && accounts.LooksLikeToken(token) && s.sources.exhausted(sourceOf(r)) {
			w.Header().Set("Retry-After", "1")
			problem(w, r, http.StatusTooManyRequests, "")
			return
		}
		if ok {
			u, err = s.cfg.Authn.Authenticate(r.Context(), token)
		}
		if errors.Is(err, errTokensUnreachable) {
			// Not the caller's failure: not counted against its source, and
			// not a 401, which would read as a revoked token (review L-3).
			w.Header().Set("Retry-After", "5")
			problem(w, r, http.StatusServiceUnavailable, "API tokens cannot be checked now: the account database is not reached")
			return
		}
		if err != nil {
			if !s.sources.allow(sourceOf(r)) {
				w.Header().Set("Retry-After", "1")
				problem(w, r, http.StatusTooManyRequests, "")
				return
			}
			w.Header().Set("WWW-Authenticate", "Bearer")
			problem(w, r, http.StatusUnauthorized, "")
			s.auditUnauthenticated(r)
			return
		}
		if !s.callers.allow(u.key()) {
			w.Header().Set("Retry-After", "1")
			problem(w, r, http.StatusTooManyRequests, "")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// authenticate lets through only callers with an accepted bearer token. The
// limit per source holds off random tokens flooding TokenReview, so it counts
// only requests that turned out not to be authenticated: a UI's calls on one
// page would otherwise run it out. Reviews under way are bounded (ErrBusy),
// which is what stops a burst before its failures have been counted.
// Authenticated callers have their own limit.
func (s *server) authenticate(next http.Handler) http.Handler {
	if s.cfg.File != nil {
		return s.authenticateFile(next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source := sourceOf(r)
		if s.sources.exhausted(source) {
			w.Header().Set("Retry-After", "1")
			problem(w, r, http.StatusTooManyRequests, "")
			return
		}
		token, ok := bearer(r)
		if !ok {
			s.sources.allow(source)
			w.Header().Set("WWW-Authenticate", "Bearer")
			problem(w, r, http.StatusUnauthorized, "")
			s.auditUnauthenticated(r)
			return
		}
		u, err := s.cfg.Authn.Authenticate(r.Context(), token)
		if err != nil {
			if errors.Is(err, ErrBusy) {
				w.Header().Set("Retry-After", "1")
				problem(w, r, http.StatusServiceUnavailable, "")
				return
			}
			if !errors.Is(err, ErrUnauthenticated) {
				// The detail stays in the log, keyed by the request id.
				s.cfg.Log.Error(err, "authenticating", "request", requestID(r))
				problem(w, r, http.StatusServiceUnavailable, "")
				return
			}
			s.sources.allow(source)
			w.Header().Set("WWW-Authenticate", "Bearer")
			problem(w, r, http.StatusUnauthorized, "")
			s.auditUnauthenticated(r)
			return
		}
		if !s.callers.allow(u.key()) {
			w.Header().Set("Retry-After", "1")
			problem(w, r, http.StatusTooManyRequests, "")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// bearer takes the token from the one Authorization header. Cookies, Basic
// credentials and anything else are not credentials here.
func bearer(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(token) > maxToken || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}

// peerOf is the address the connection comes from.
func peerOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// sourceOf is who the request comes from, as limits, locks and audit
// records count it: the peer, or behind a trusted proxy the address it
// forwarded for (clientAddr), worked out once per request.
func sourceOf(r *http.Request) string {
	if s, ok := r.Context().Value(sourceKey).(string); ok {
		return s
	}
	return peerOf(r)
}

// clientAddr is the peer, unless the peer is a trusted proxy: then the
// rightmost address in X-Forwarded-For, the client as that proxy saw it.
// Nothing further left is read: whoever is in a trusted range could write
// it. An entry with a port or brackets is read without them; one that still
// does not parse leaves the peer, and is logged at a bounded rate. From a
// peer that is not trusted the header is ignored.
func (s *server) clientAddr(r *http.Request) string {
	peer := peerOf(r)
	if len(s.cfg.TrustedProxies) == 0 || !inPrefixes(peer, s.cfg.TrustedProxies) {
		return peer
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return peer
	}
	hops := strings.Split(values[len(values)-1], ",")
	last := strings.TrimSpace(hops[len(hops)-1])
	a, ok := forwardedAddr(last)
	if !ok {
		if s.refusedLog.allow("xff " + peer) {
			s.cfg.Log.Info("X-Forwarded-For from a trusted proxy does not end in an address; counted as the proxy", "proxy", peer)
		}
		return peer
	}
	return a
}

// forwardedAddr reads one X-Forwarded-For entry: an address, or one with a
// port or in brackets, as some proxies write it.
func forwardedAddr(v string) (string, bool) {
	if a, err := netip.ParseAddr(v); err == nil {
		return a.Unmap().String(), true
	}
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return ap.Addr().Unmap().String(), true
	}
	if t, ok := strings.CutPrefix(v, "["); ok {
		if t, ok = strings.CutSuffix(t, "]"); ok {
			if a, err := netip.ParseAddr(t); err == nil {
				return a.Unmap().String(), true
			}
		}
	}
	return "", false
}

func inPrefixes(addr string, prefixes []netip.Prefix) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// authorize asks the authoriser and, when the answer is not yes, answers
// the request itself: 403 for a refusal, 503 when the question could not
// be asked. Either way nothing is served.
// It returns 0 when the answer is yes, or the status it answered with.
func (s *server) authorize(w http.ResponseWriter, r *http.Request, a Attributes) int {
	ok, err := s.cfg.Authz.Allowed(r.Context(), userOf(r), a)
	switch {
	case errors.Is(err, ErrBusy):
		w.Header().Set("Retry-After", "1")
		problem(w, r, http.StatusServiceUnavailable, "")
		return http.StatusServiceUnavailable
	case err != nil:
		s.cfg.Log.Error(err, "authorising", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return http.StatusServiceUnavailable
	case !ok:
		problem(w, r, http.StatusForbidden, "")
		return http.StatusForbidden
	}
	return 0
}

var (
	dnsLabel   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	objectName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// pathNames returns the namespace and, when the pattern has one, the name
// of the request, or false when either is not a valid Kubernetes name.
func pathNames(r *http.Request) (namespace, name string, ok bool) {
	namespace, name = r.PathValue("namespace"), r.PathValue("name")
	if len(namespace) > 63 || !dnsLabel.MatchString(namespace) {
		return "", "", false
	}
	if name != "" && (len(name) > 253 || !objectName.MatchString(name)) {
		return "", "", false
	}
	return namespace, name, true
}

func (s *server) info(w http.ResponseWriter, r *http.Request) {
	mode := "kubernetes"
	if s.cfg.File != nil {
		mode = "file"
	}
	// File mode has no behavior layer, so route actions, rate rules and
	// releases are never sent there.
	writeJSON(w, http.StatusOK, map[string]any{"mode": mode, "writable": s.cfg.Forwarder != nil, "hostConfig": s.cfg.File != nil && s.cfg.Host != nil, "eventStore": s.cfg.Events != nil && s.cfg.Snapshots != nil,
		"accounts": s.cfg.Accounts != nil, "routeActions": s.cfg.File == nil && policy.RouteBehaviorActions(),
		"behaviorRate":     s.cfg.File == nil && policy.BehaviorRateEnabled(),
		"behaviorRelease":  s.cfg.File == nil && s.cfg.Releases != nil && policy.BehaviorReleaseEnabled(),
		"authPolicies":     s.cfg.File == nil && s.cfg.AuthPolicies,
		"signIn":           s.cfg.File == nil && s.cfg.AuthPolicies && s.cfg.SignIn,
		"routeKinds":       s.routeKindsServed(),
		"readOnlyPolicies": s.readOnlyPolicyResources(),
		"auditLog":         (s.cfg.File == nil || s.cfg.Host != nil) && s.cfg.AuditLog != nil,
		"appearance":       (s.cfg.File == nil || s.cfg.Host != nil) && s.cfg.Appearance != nil,
		"retentionWrite":   s.cfg.Retention != nil,
		"accessLog":        s.cfg.File != nil && s.cfg.Host != nil && s.cfg.AccessLog != nil,
		"apiTokens":        s.hasTokens(),
		// IP groups are served, and writable when writes are.
		"ipGroups": s.cfg.File == nil && s.cfg.Kinds["IPGroup"],
		"defaults": s.cfg.File == nil && s.cfg.Defaults != nil,
		// The sign-in rules can be read and changed; two-step verification
		// can be set up.
		"loginSecurity": s.cfg.Accounts != nil && s.cfg.LoginSecurity != nil,
		"twoStep":       s.cfg.Accounts != nil && s.twoStepState().Available,
		"traffic":       map[string]bool{"enabled": s.trafficOn(), "regions": (s.cfg.File == nil || s.cfg.Host != nil) && s.trafficRegionsLoaded(r.Context()), "switchable": s.cfg.TrafficSwitch != nil}})
}

// trafficOn is the installation's switch: Helm's in a cluster, on a host
// whether the gateways were last built with the statistics.
func (s *server) trafficOn() bool {
	if s.cfg.File == nil {
		return s.cfg.TrafficEnabled
	}
	return s.cfg.Host != nil && s.cfg.TrafficOn != nil && s.cfg.TrafficOn()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// problem writes RFC 9457 problem details. The detail says what is wrong
// with the request, never how the server works inside.
func problem(w http.ResponseWriter, r *http.Request, status int, detail string) {
	body := map[string]any{"type": "about:blank", "title": http.StatusText(status), "status": status, "instance": requestID(r)}
	if detail != "" {
		body["detail"] = detail
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// Serve runs the API on addr with the certificate and key at the paths
// given, taking up a renewed pair by itself, until ctx ends.
func Serve(ctx context.Context, addr, certFile, keyFile string, h http.Handler, log logr.Logger) error {
	if certFile == "" || keyFile == "" {
		return errors.New("the API needs a certificate and a key")
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// The pages answer without a token, so open connections must not be able
	// to take the process's descriptors.
	return serve(ctx, netutil.LimitListener(lis, maxConnections), certFile, keyFile, h, log)
}

// maxConnections bounds the API's connections, like the xDS listener's.
const maxConnections = 1024

// ListenLoopback listens for file mode's API on a loopback address only:
// served over plain HTTP, nothing may leave the host.
func ListenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	// Exactly the addresses the Host check accepts: on 127.0.0.2 every
	// request would be refused as misdirected.
	a, err := netip.ParseAddr(host)
	if err != nil || (a != netip.MustParseAddr("127.0.0.1") && a != netip.IPv6Loopback()) {
		return nil, fmt.Errorf("file mode serves the API on a loopback address only, 127.0.0.1 or [::1], such as 127.0.0.1:8443, not %q", addr)
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	// Bounded like the xDS listener, so that local clients holding many
	// connections cannot take the process's descriptors.
	return netutil.LimitListener(lis, maxFileConnections), nil
}

// maxFileConnections bounds the connections of file mode's API: one
// operator's UI needs a handful.
const maxFileConnections = 64

// ServeListener serves h on lis, over HTTPS when given a certificate and
// a key, plain HTTP when given neither.
func ServeListener(ctx context.Context, lis net.Listener, certFile, keyFile string, h http.Handler, log logr.Logger) error {
	if (certFile == "") != (keyFile == "") {
		lis.Close()
		return errors.New("give both a certificate and a key, or neither")
	}
	return serve(ctx, lis, certFile, keyFile, h, log)
}

func serve(ctx context.Context, lis net.Listener, certFile, keyFile string, h http.Handler, log logr.Logger) error {
	var getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if certFile != "" {
		watcher, err := certwatcher.New(certFile, keyFile)
		if err != nil {
			lis.Close()
			return err
		}
		go func() {
			// Without the watcher a renewed certificate is not taken up.
			if err := watcher.Start(ctx); err != nil {
				log.Error(err, "watching the API certificate")
			}
		}()
		getCert = watcher.GetCertificate
	}
	srv := &http.Server{
		Handler:           bodyLimit(h),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeaderSize,
	}
	if getCert != nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: getCert}
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	listen := func() error { return srv.Serve(lis) }
	if getCert != nil {
		listen = func() error { return srv.ServeTLS(lis, "", "") }
	}
	if err := listen(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// auditUnauthenticated records attempted writes without an accepted token,
// at most a few a second per source.
func (s *server) auditUnauthenticated(r *http.Request) {
	if s.cfg.File != nil {
		// No audit sink in file mode, and every method counts: a failed
		// login is logged, at most a few a second, never with the token.
		if s.refusedLog.allow(sourceOf(r)) {
			s.cfg.Log.Info("authentication failed", "request", requestID(r), "source", sourceOf(r), "method", r.Method, "path", r.URL.Path)
		}
		return
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
	default:
		return
	}
	if s.cfg.Audit == nil {
		return
	}
	auditUnauthCount.Inc()
	if !s.refusedLog.allow(sourceOf(r)) {
		return
	}
	f := map[string]any{"event": "write refused", "request": requestID(r), "source": sourceOf(r), "method": r.Method, "status": http.StatusUnauthorized}
	// Anyone can send these, from as many sources as they have: to standard
	// output, never into the database's copy.
	if o, ok := s.cfg.Audit.(interface{ RecordOutputOnly(map[string]any) }); ok {
		o.RecordOutputOnly(f)
		return
	}
	s.cfg.Audit.Record(f)
}

// bodyLimit bounds every request body to 1 MiB, as http.MaxBytesHandler
// would, except a region database's upload, which its handler bounds to
// what a database may be.
func bodyLimit(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(1 << 20)
		if r.Method == http.MethodPost && r.URL.Path == GeoIPUploadPath {
			limit = geoip.MaxSent
		}
		r2 := *r
		r2.Body = http.MaxBytesReader(w, r.Body, limit)
		h.ServeHTTP(w, &r2)
	})
}
