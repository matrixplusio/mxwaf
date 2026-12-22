// Command mxwaf-controlplane runs the control plane against a Kubernetes
// cluster.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/keyrotation"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/loginsec"
	"github.com/matrixplusio/mxwaf/controlplane/metricsauth"
	"github.com/matrixplusio/mxwaf/controlplane/mgmtapi"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/releases"
	"github.com/matrixplusio/mxwaf/controlplane/render"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
	"github.com/matrixplusio/mxwaf/controlplane/traffickey"
	"github.com/matrixplusio/mxwaf/controlplane/version"
	"github.com/matrixplusio/mxwaf/controlplane/xds"
	"golang.org/x/net/netutil"
)

func main() {
	var metricsAddr, probeAddr, leaseNamespace string
	var openapiPreflight, openapiPreflightDir string
	var replicas int
	var xdsAddr, xdsCert, xdsKey, xdsClientCA string
	flag.IntVar(&replicas, "controlplane-replicas", 1, "how many replicas of this control plane run: with more than one, status says it speaks for the proxies connected to the replica writing it")
	flag.StringVar(&openapiPreflight, "openapi-preflight", "/usr/local/bin/mxwaf-rules", "the mxwaf-rules tool, which checks interface definitions with the module's own code before delivery; routes naming a definition run without the context layer while it cannot be run")
	flag.StringVar(&openapiPreflightDir, "openapi-preflight-dir", "", "a directory of its own, where definitions are written for that tool; what looks left over in it is removed; empty is the system's temporary directory")
	flag.StringVar(&xdsAddr, "xds-address", ":18000", "address the xDS service listens on")
	flag.StringVar(&xdsCert, "xds-cert", "", "certificate of the xDS service (PEM); required")
	flag.StringVar(&xdsKey, "xds-key", "", "key of the xDS service (PEM); required")
	flag.StringVar(&xdsClientCA, "xds-client-ca", "", "CA that proxies' client certificates must chain to (PEM); required. A proxy's certificate common name is gw-<hash of the gateway's namespace/name>, the one gateway it may receive")
	var rules ruleFlags
	flag.Var(&rules, "rules", "a rule file the WAF module loads, as PATH or PATH=SHA256 (its path inside the gateway image, and optionally its digest); repeat for several, in loading order; any given replaces the defaults as a whole (the gateway image's rule set, mxwaf-setup.conf and mxwaf-defaults.conf), so list the rule set too when adding a file")
	var leaderElect bool
	// Metrics are off unless asked for.
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "address of the metrics endpoint, served over HTTPS with the xDS certificate to bearer tokens allowed to GET /metrics; 0 turns it off")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "address of the health probes")
	flag.BoolVar(&leaderElect, "leader-elect", true, "elect a leader so that only one replica writes status")
	flag.StringVar(&leaseNamespace, "leader-election-namespace", "", "namespace of the leader election lease; empty means the pod's own")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	ruleInventory := flag.String("rule-inventory", "", "the rule inventory (mxwaf-rules inventory) of exactly the rule files loaded; with it, rule exclusions are judged by what each rule does, without it by rule id ranges")
	var namespaceQuota int
	flag.IntVar(&namespaceQuota, "namespace-waf-quota-bytes", snapshot.DefaultNamespaceWAFQuota, "what one namespace's routes may hold of a gateway's WAF configuration; past it the namespace's own longest routes give way, uninspected or 503 if set to refuse (docs/design/controlplane.md)")
	var events dataplane.Events
	flag.StringVar(&events.Log, "event-log", dataplane.DefaultEventLog, "where the gateways' WAF module writes decision events: stdout, an absolute path inside the gateway container, or unix: and the path of a datagram socket there (docs/design/events.md); empty writes none, leaving passes as counts only")
	flag.BoolVar(&events.Clean, "event-clean", false, "also write decisions with nothing to say, and what the route or the protocol leaves uninspected; these are otherwise counts only")
	flag.StringVar(&events.Detail, "event-detail", "", "ids (the default) or full; full quotes request content, credentials included, into the events")
	var apiAddr, apiCert, apiKey, uiDir string
	flag.StringVar(&apiAddr, "api-bind-address", "", "address of the management API (docs/design/management-api.md), served over HTTPS on every replica; empty turns it off")
	flag.StringVar(&apiCert, "api-cert", "", "with --api-bind-address: the API's certificate (PEM), taken up again when renewed")
	flag.StringVar(&apiKey, "api-key", "", "with --api-bind-address: the API's key (PEM)")
	flag.StringVar(&uiDir, "ui-dir", "", "with --api-bind-address: a directory holding the built web UI, read once at start and served on the API's port; if it does not qualify the pages answer 503 and the rest runs on; empty serves no UI")
	trustedProxies := flag.String("api-trusted-proxies", "", "with --api-bind-address: comma-separated CIDRs of the proxies in front of the API (an Ingress, a load balancer) whose X-Forwarded-For is believed, its last entry only, so that limits and sign-in locks count each client and not the proxy; the proxies' own addresses only, never a range with clients in it, every address in which can name any source; empty believes none")
	uiState := flag.String("ui-state-configmap", "", "with --ui-dir: a ConfigMap in this pod's namespace, which this control plane may get and patch, recording that the UI's accounts were made, so that an emptied account table does not get a new first administrator; required with --ui-dir")
	accountDSN := flag.String("ui-account-dsn-file", "", "with --ui-dir: file holding the connection string of the UI's account database, as the role owning schema mxwaf_ui (sslmode=verify-full); required with --ui-dir")
	loginSecMap := flag.String("login-security-configmap", "", "with --ui-dir: a ConfigMap in this pod's namespace, made beforehand and empty (the chart makes it), that keeps the sign-in rules (session lifetimes, sessions per account, the lock after failures, the limit per source, the shortest password, two-step verification for every account), written through the management API by global administrator accounts and read again every 10s; the control plane may get, list, watch and update it by that name only. Empty keeps the built-in rules")
	totpKeyFile := flag.String("totp-key-file", "", "with --ui-dir: file holding the key, 32 bytes in base64, that two-step verification secrets are sealed with (the chart mounts it from a Secret); read once at start. Empty, or a file that does not read, leaves two-step verification unavailable: accounts using it cannot sign in, the others sign in with their password")
	adminPassword := flag.String("ui-admin-password-file", "", "with --ui-dir: file holding the first administrator's password, used only while there is no account; it must be changed at the first sign-in")
	eventStoreDSN := flag.String("event-store-dsn-file", "", "with --api-bind-address: file holding the read-only connection string of the event store's database (sslmode=verify-full); empty serves no event queries")
	challengeService := flag.String("challenge-service", "", "the challenge service (docs/design/challenge.md) as host:port, which every gateway that can challenge (keys, and a route with the behaviour layer on) routes /.mxwaf/challenge to; empty for none")
	challengeTLS := flag.Bool("challenge-tls", false, "with --challenge-service: gateways reach it over mutual TLS, with their xDS client certificate, and trust the xDS CA for its host name")
	gatewayDir := flag.String("gateway-bootstrap-dir", "/etc/mxwaf/bootstrap", "with --challenge-tls: where the gateways' bootstrap and its secret files are, inside their containers")
	challengeKeySecret := flag.String("challenge-key-secret", "", "the Secret (namespace/name) holding the challenge keys, which this control plane creates and rotates; empty leaves the keys to whoever made them")
	challengeKeyEvery := flag.Duration("challenge-key-rotation", 24*time.Hour, "with --challenge-key-secret: how long a challenge key is the current one, from 2h to 8760h")
	behaviorRate := flag.Bool("behavior-rate", true, "send the behaviour layer's rate rules to the data plane; a WAF module from before them refuses a configuration that names one, so turn off while such gateways remain")
	behaviorRelease := flag.Bool("behavior-release", true, "let the owners of Gateways lift the behaviour layer's bans through the management API, sent to the data plane as behavior_release; a WAF module from before it refuses a configuration that names one, so turn off while such gateways remain")
	alertingOn := flag.Bool("alerting", false, "send alerts to the channels set under /settings/alerting (the leader alone sends); off, the settings may still be read and written. Needs --alerting-configmap")
	alertingMap := flag.String("alerting-configmap", "", "a ConfigMap in this pod's namespace, made beforehand and empty (the chart makes it), that keeps the alerting settings, written through the management API by global administrator accounts; the control plane may get, list, watch and update it by that name only. Needs --alerting-secret")
	alertingSecret := flag.String("alerting-secret", "", "a Secret in this pod's namespace, made beforehand and empty (the chart makes it), that keeps the alert channels' URLs, signing keys and passwords; the control plane may get, list, watch and update it by that name only")
	alertingHosts := flag.String("alerting-allowed-hosts", "", "comma-separated hosts (host[:port], or *.domain[:port]; port 443 when none) alerts may be sent to, mail servers included (give their port, 465 or 587); empty allows none. Names only, never addresses")
	alertingCIDRs := flag.String("alerting-allowed-cidrs", "", "comma-separated private address ranges an alert destination may resolve to (an alert gateway of your own); public addresses need none. Loopback, link-local, cloud metadata and multicast are never allowed")
	alertingProxy := flag.String("alerting-proxy", "", "http(s)://host:port of an HTTPS proxy webhooks go through; empty connects directly. The environment's proxy variables are not read. Its address must be public or within --alerting-allowed-cidrs")
	alertingCA := flag.String("alerting-ca-file", "", "a PEM file of CA certificates alert destinations are also checked against (an alert gateway with a private CA); the system's roots are kept")
	alertingConsole := flag.String("alerting-console-url", "", "https URL of the console, linked from alert messages; empty links none")
	defaultsMap := flag.String("defaults-configmap", "", "a ConfigMap in this pod's namespace, made beforehand and empty (the chart makes it), that keeps the installation's defaults: the WAF mode, rule level and inspection limit of routes no policy sets them for, and the trusted proxies of Gateways without the trusted-proxies annotation; written through the management API by global administrator accounts; the control plane may get, list, watch and update it by that name only. Empty keeps the built-in defaults and trusts no proxy by default")
	appearanceMap := flag.String("appearance-configmap", "", "a ConfigMap in this pod's namespace, made beforehand and empty (the chart makes it), that keeps the visitor pages' look (block page title and text, colour, site name, footer line), written through the management API by global administrator accounts; the control plane may get, list, watch and update it by that name only. Empty keeps the module's defaults")
	auditRetention := flag.Duration("audit-retention", mgmtapi.DefaultAuditRetention, "with --ui-dir: how long the copy of the audit records in the account database is kept, from 24h to 87600h; standard output keeps its own")
	auditMaxRows := flag.Int64("audit-max-rows", mgmtapi.DefaultAuditLimits.Normal, "with --ui-dir: the most audit records of what callers did with the permission to that the account database's copy holds, whatever their age, at least 10000; past it the oldest of them are deleted every 10 minutes, counted")
	auditMaxRefused := flag.Int64("audit-max-refused-rows", mgmtapi.DefaultAuditLimits.Refused, "with --ui-dir: the same for what authenticated callers were refused, at least 1000; trimmed among themselves alone")
	auditMaxSignIn := flag.Int64("audit-max-signin-rows", mgmtapi.DefaultAuditLimits.SignIn, "with --ui-dir: the same for refused sign-ins and their challenges, at least 1000; trimmed among themselves alone")
	roomHoldsMap := flag.String("waiting-room-holds-configmap", "", "a ConfigMap in this pod's namespace, made beforehand (the chart makes it), that keeps which routes hold a waiting room so that they keep it across restarts; the control plane may get, list, watch and update it by that name only. Empty keeps them in memory alone")
	releaseMap := flag.String("behavior-release-configmap", "", "with --behavior-release: the ConfigMap in this pod's namespace that holds every Gateway's releases, made beforehand (the chart makes it), which this control plane may get, list, watch and update by that name only; required with --behavior-release")
	routeActions := flag.Bool("route-behavior-actions", false, "let namespace and route WAF policies use the behaviour layer's Ban and Challenge, which hold for a source on every route of the gateway; off, only Gateway policies may")
	var keysGateways stringsFlag
	flag.Var(&keysGateways, "gateway-challenge-keys-for", "a Gateway (namespace/name) whose pods mount the challenge keys, so that its WAF module checks passes; repeat for several; none for none")
	keysSecret := flag.String("gateway-challenge-keys-secret", "", "with --gateway-challenge-keys-for: the Secret (namespace/name) those pods mount, in this control plane's namespace")
	gatewayDefaults := flag.String("gateway-defaults", "", "the proxies' parameters (JSON, written by the chart): with it, this control plane makes each Gateway's proxies in its own namespace (docs/design/provisioning.md); without it, it makes none")
	maxGateways := flag.Int("max-gateways", provision.DefaultMaxGateways, "how many Gateways are served (their configuration built, and with --gateway-defaults their proxies made), the oldest first; the others are told OverQuota. Without --gateway-defaults 0 is no limit")
	var classParams stringsFlag
	flag.Var(&classParams, "gateway-class-parameters", "with --gateway-defaults: a ConfigMap in this pod's namespace that a GatewayClass's parametersRef may name, which this control plane may get, list and watch by that name only; repeat for several; none lets no class take parameters")
	maxPerNamespace := flag.Int("max-gateways-per-namespace", provision.DefaultMaxGatewaysPerNamespace, "how many Gateways of one namespace are served, the oldest first, so that one namespace cannot take every place; those past it take none. Without --gateway-defaults 0 is no limit")
	quotas := addQuotaFlags(flag.CommandLine, maxGateways, maxPerNamespace)
	keysFile := flag.String("gateway-challenge-keys-file", "/etc/mxwaf/challenge/keys", "with --gateway-challenge-keys-for: the key file's path inside the gateway's containers")
	backendEndpoints := flag.String("backend-endpoints", "endpointSlice", "endpointSlice: a route's backend is its Service's ready Pods, from EndpointSlices; clusterIP: the Service's cluster IP, as before (headless Services refused); nothing switches between them by itself")
	webSocket := flag.Bool("websocket", true, "take WebSocket upgrades on every route whose backends speak HTTP/1; the handshake is inspected, what follows it is not (counted by the WAF as tunnel). false refuses the upgrade, and routes to Service ports with appProtocol kubernetes.io/ws")
	backendTLS := flag.Bool("backend-tls-policy", true, "serve BackendTLSPolicies: TLS to the Service ports they target, verified with the CA certificates of the ConfigMaps they name, which takes reading ConfigMaps cluster-wide (their ca.crt alone is kept). false refuses every BackendTLSPolicy and leaves the ports it targets unserved rather than reached in plain text")
	drConfigMaps := flag.Int("direct-response-configmaps", controller.DefaultDirectResponseConfigMaps, "the most ConfigMaps of the whole cluster whose direct response keys the control plane holds; rules naming one past it answer 500")
	drBytes := flag.Int("direct-response-bytes", controller.DefaultDirectResponseBytes, "the most bytes of direct response keys the control plane holds across the cluster; rules naming a ConfigMap past it answer 500")
	jwksAllowedHosts := flag.String("jwks-allowed-hosts", "", "comma-separated hosts (host[:port], or *.domain[:port] for names below it; port 443 when none) AuthPolicies may fetch JWT keys from over HTTPS outside the cluster; empty allows none. Names only, never addresses")
	unmanagedSlices := flag.Bool("unmanaged-endpointslices", false, "with --backend-endpoints=endpointSlice: also take EndpointSlices the endpointslice controller did not make; anyone who may write EndpointSlices in a namespace can then point its routes at any address (docs/design/controlplane.md)")
	oidcAllowedHosts := flag.String("oidc-allowed-hosts", "", "comma-separated hosts (host[:port], or *.domain[:port]; port 443 when none) AuthPolicies' OIDC sign-in providers may be on; empty allows no sign-in. Names only, never addresses. Needs --oidc-key-secret")
	oidcKeySecret := flag.String("oidc-key-secret", "", "with --oidc-allowed-hosts: the Secret (namespace/name), made beforehand and empty (the chart makes it), that holds the master key sign-in cookie keys are derived from; this control plane fills it once and may get and update it by that name only")
	trafficStats := flag.Bool("traffic-stats", false, "have every gateway's WAF module keep traffic statistics and send them with its events (docs/design/traffic-stats.md); a module from before them refuses a configuration that names them. Needs --traffic-key-secret and the events sidecar")
	trafficKeySecret := flag.String("traffic-key-secret", "", "with --traffic-stats: the Secret (namespace/name), made beforehand and empty (the chart makes it), that holds the statistics' hash key; this control plane fills it once and may get and update it by that name only")
	trafficRoutes := flag.Int("traffic-routes-max", dataplane.DefaultTrafficRoutesMax, "with --traffic-stats: routes a gateway worker tracks a minute; more are folded into the gateway's other routes")
	trafficPart := flag.Int("traffic-part-bytes", dataplane.DefaultTrafficPartBytes, "with --traffic-stats: bytes of one datagram of a summary at most, from 1024 to 65507")
	showVersion := flag.Bool("version", false, "print the version and exit")
	// Run from outside the UI, as kubectl exec into this container: the way
	// back in when the only administrator is locked out.
	if len(os.Args) > 1 && os.Args[1] == "accounts" {
		os.Exit(accountsCommand(os.Args[2:], os.Stdin, os.Stderr))
	}
	// Read only, before an upgrade: what the quotas would leave out.
	if len(os.Args) > 1 && os.Args[1] == "check-quota" {
		os.Exit(checkQuotaCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	// For the chart's own check: the values it renders must be ones this
	// control plane starts with.
	if len(os.Args) == 3 && os.Args[1] == "check-gateway-defaults" {
		if _, err := provision.Load(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	if apiAddr == "" && uiDir != "" {
		fmt.Fprintln(os.Stderr, "--ui-dir needs --api-bind-address: the UI is served on the API's port")
		os.Exit(2)
	}
	// The UI is signed into with accounts, which live in the database: no
	// database, no UI, rather than a UI nobody can, or anybody may, enter.
	proxies, err := parsePrefixes(*trustedProxies)
	if err != nil {
		fmt.Fprintln(os.Stderr, "--api-trusted-proxies:", err)
		os.Exit(2)
	}
	if uiDir != "" && (*accountDSN == "" || *uiState == "") {
		fmt.Fprintln(os.Stderr, "--ui-dir needs --ui-account-dsn-file, the UI's accounts being kept in PostgreSQL, and --ui-state-configmap")
		os.Exit(2)
	}
	challenge, err := parseChallenge(*challengeService)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *challengeTLS {
		// Its certificate is matched by DNS name: an address would match
		// nothing and leave the routes answering 503 without a word.
		if challenge == nil || !filepath.IsAbs(*gatewayDir) || net.ParseIP(challenge.Host) != nil {
			fmt.Fprintln(os.Stderr, "--challenge-tls needs --challenge-service with a host name, not an address, and --gateway-bootstrap-dir an absolute path")
			os.Exit(2)
		}
		challenge.TLS = render.ChallengeTLS(challenge.Host, *gatewayDir)
	}
	// Before any policy is read.
	policy.AllowRouteBehaviorActions(*routeActions)
	policy.EnableBehaviorRate(*behaviorRate)
	policy.EnableBehaviorRelease(*behaviorRelease)
	if *behaviorRelease && !validConfigMapName(*releaseMap) {
		fmt.Fprintln(os.Stderr, "--behavior-release needs --behavior-release-configmap, the name of the ConfigMap holding the releases; or set --behavior-release=false")
		os.Exit(2)
	}
	keys, err := parseChallengeKeys(keysGateways, *keysSecret, *keysFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if keys != nil {
		keys.Log = ctrl.Log.WithName("challenge-keys")
	}
	var oidcKeyRef client.ObjectKey
	if *oidcAllowedHosts != "" {
		ns, name, ok := strings.Cut(*oidcKeySecret, "/")
		if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
			fmt.Fprintln(os.Stderr, "--oidc-allowed-hosts needs --oidc-key-secret as namespace/name")
			os.Exit(2)
		}
		oidcKeyRef = client.ObjectKey{Namespace: ns, Name: name}
	}
	var trafficKeyRef client.ObjectKey
	if *trafficStats {
		ns, name, ok := strings.Cut(*trafficKeySecret, "/")
		if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
			fmt.Fprintln(os.Stderr, "--traffic-stats needs --traffic-key-secret as namespace/name")
			os.Exit(2)
		}
		if events.Log == "" {
			fmt.Fprintln(os.Stderr, "--traffic-stats needs --event-log: summaries go out with the events")
			os.Exit(2)
		}
		if !strings.HasPrefix(events.Log, "unix:") {
			fmt.Fprintln(os.Stderr, "warning: --traffic-stats without the events sidecar (--event-log unix:...): the gateways' summaries reach no event store and are counted as unavailable")
		}
		trafficKeyRef = client.ObjectKey{Namespace: ns, Name: name}
		// Checked now; the key is filled in once the cluster is reached.
		if err := (&dataplane.Traffic{RoutesMax: *trafficRoutes, PartBytes: *trafficPart, Key: make([]byte, dataplane.TrafficKeyBytes)}).Validate(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	if err := events.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := quotas.validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !snapshot.ValidNamespaceWAFQuota(namespaceQuota) {
		fmt.Fprintf(os.Stderr, "--namespace-waf-quota-bytes must be between %d and %d\n", envoycfg.MaxWAFText, snapshot.MaxGatewayWAFText)
		os.Exit(2)
	}
	xds.SetEventsEnabled(events.Log != "")
	if events.Log == "" {
		fmt.Fprintln(os.Stderr, "warning: no decision events are written: what passes without being judged leaves counts only, with no route to look back at (--event-log; docs/design/events.md)")
	}
	if events.Detail == "full" {
		fmt.Fprintln(os.Stderr, "warning: -event-detail=full writes request content, credentials included, into the event log")
	}
	// An empty address would be read as the library's default port.
	if metricsAddr == "" {
		fmt.Fprintln(os.Stderr, "--metrics-bind-address is an address, or 0 to turn metrics off")
		os.Exit(2)
	}
	// The metrics server reads its certificate and key from one directory.
	if metricsAddr != "0" && filepath.Dir(xdsCert) != filepath.Dir(xdsKey) {
		fmt.Fprintln(os.Stderr, "--metrics-bind-address needs --xds-cert and --xds-key in one directory: the metrics are served with that certificate")
		os.Exit(2)
	}
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("setup")
	switch limit, why := memoryLimit(os.Getenv("GOMEMLIMIT"), "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"); {
	case limit > 0:
		debug.SetMemoryLimit(limit)
		log.Info("Go's memory limit set from the container's", "bytes", limit)
	default:
		log.Info("Go's memory limit is not set from the container's", "reason", why)
	}
	log.Info("mxwaf control plane", "version", version.Version)
	accessEntries := *quotas.accessEntries
	if accessEntries == 0 {
		accessEntries = snapshot.AccessTotalFor(containerMemory("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"))
	}
	log.Info("access rules of all gateways together", "entries", accessEntries)
	// Identifies this control plane to another one (controller.Guard), and
	// holds the releases' ConfigMaps.
	podNamespace := os.Getenv("POD_NAMESPACE")
	if podNamespace == "" {
		log.Error(nil, "POD_NAMESPACE is not set; set it from the pod's own namespace (fieldRef metadata.namespace)")
		os.Exit(1)
	}
	var prov *provision.Provisioner
	if *gatewayDefaults != "" {
		if prov, err = provisioner(*gatewayDefaults, *maxGateways, *maxPerNamespace, podNamespace, keys); err != nil {
			log.Error(err, "the proxy defaults")
			os.Exit(2)
		}
		for _, w := range prov.Defaults.Warnings() {
			log.Info("warning: " + w)
		}
	}
	// Resources a cluster may not have: those missing (in v1) are not
	// served. Looked up before the cache is made, which refuses settings for
	// a kind the API server does not have. They are looked at again every
	// minute, and a change ends the process, to start again with them
	// (controller.KindWatch).
	restConfig := ctrl.GetConfigOrDie()
	dc, err := discovery.NewDiscoveryClientForConfig(restConfig)
	if err != nil {
		log.Error(err, "the discovery client")
		os.Exit(1)
	}
	kinds, err := controller.GatewayKinds(dc)
	if err != nil {
		log.Error(err, "looking up the Gateway API resources")
		os.Exit(1)
	}
	if problem := controller.KindProblem(kinds); problem != "" {
		log.Error(nil, problem)
		os.Exit(1)
	}
	has := controller.Served(kinds)
	// Only TLS certificates are cached of all Secrets, and of ConfigMaps
	// only the releases' one: the chart lets the control plane read that one
	// by name and no other.
	slimmer := kube.NewGroupSlimmer()
	cached := map[client.Object]cache.ByObject{
		&corev1.Secret{}: {Field: controller.TLSSecretSelector()},
	}
	// What tenants write, without managedFields or the last applied
	// configuration: each holds the object again, and nothing here reads
	// them (reviews 4 H-2, 5 H-3). Of each namespace, the entries of 64 IP
	// groups at most (review 6). Services are left whole: the provisioner
	// updates its own from the cache, which would drop an annotation.
	for _, t := range controller.TenantObjects() {
		if t.Optional == "" || has[t.Optional] {
			cached[t.Object] = cache.ByObject{Transform: kube.TransformCached}
		}
	}
	if has["IPGroup"] {
		cached[&v1alpha1.IPGroup{}] = cache.ByObject{Transform: slimmer.Transform}
	}
	if prov != nil {
		// What the provisioner made, and nothing else: its permissions are
		// for this namespace alone.
		mine := cache.ByObject{Namespaces: map[string]cache.Config{podNamespace: {LabelSelector: labels.SelectorFromSet(prov.ManagedSelector())}}}
		for _, o := range controller.ProxyObjects() {
			cached[o] = mine
		}
	}
	if *behaviorRelease {
		cached[&corev1.ConfigMap{}] = cache.ByObject{Namespaces: map[string]cache.Config{podNamespace: {FieldSelector: fields.OneTermEqualSelector("metadata.name", *releaseMap)}}}
	}
	if *backendEndpoints != "endpointSlice" && *backendEndpoints != "clusterIP" {
		log.Error(nil, "--backend-endpoints is endpointSlice or clusterIP")
		os.Exit(2)
	}
	if *backendEndpoints == "endpointSlice" {
		// Only what the conversion reads, and of the endpointslice
		// controller's slices alone unless others are allowed: the rest is
		// never even held.
		bo := cache.ByObject{Transform: controller.EndpointSliceTransform}
		if !*unmanagedSlices {
			bo.Label = labels.SelectorFromSet(controller.EndpointSliceSelector())
		}
		cached[&discoveryv1.EndpointSlice{}] = bo
	}

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.AddToScheme, v1alpha1.AddToScheme, provision.AddToScheme} {
		if err := add(scheme); err != nil {
			log.Error(err, "registering types")
			os.Exit(1)
		}
	}

	// Set up once, before anything can ask whether this replica leads.
	stopping := ctrl.SetupSignalHandler()
	var trafficKey traffickey.Key
	if *trafficStats {
		// Before anything is built: every gateway's configuration carries the
		// key, and one built without it would be sent and then replaced.
		direct, err := client.New(ctrl.GetConfigOrDie(), client.Options{Scheme: scheme})
		if err != nil {
			log.Error(err, "creating a client")
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		trafficKey, err = traffickey.Ensure(ctx, direct, trafficKeyRef, time.Now())
		cancel()
		if err != nil {
			log.Error(err, "the traffic statistics' hash key")
			os.Exit(1)
		}
		events.Traffic = &dataplane.Traffic{RoutesMax: *trafficRoutes, PartBytes: *trafficPart, Key: trafficKey.Bytes}
		log.Info("traffic statistics on", "keyCreated", trafficKey.Since)
	}
	var oidcKey traffickey.Key
	if oidcKeyRef.Name != "" {
		// Before anything is built, as for the traffic key: a sign-in built
		// without it would be refused and then accepted.
		direct, err := client.New(ctrl.GetConfigOrDie(), client.Options{Scheme: scheme})
		if err != nil {
			log.Error(err, "creating a client")
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		oidcKey, err = traffickey.EnsureSpec(ctx, direct, oidcKeyRef, traffickey.OIDC, time.Now())
		cancel()
		if err != nil {
			log.Error(err, "the OIDC master key")
			os.Exit(1)
		}
	}
	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme: scheme,
		// Metrics are served over TLS with the xDS server certificate, and
		// only to a bearer token the API server accepts and allows to GET
		// /metrics (TokenReview, SubjectAccessReview).
		Metrics: metricsserver.Options{
			BindAddress:    metricsAddr,
			SecureServing:  true,
			FilterProvider: metricsauth.FilterProvider,
			// As the xDS service; HTTP/1.1 only, so one connection carries
			// one request at a time.
			TLSOpts: []func(*tls.Config){func(c *tls.Config) {
				c.MinVersion = tls.VersionTLS13
				c.NextProtos = []string{"http/1.1"}
			}},
			CertDir:  filepath.Dir(xdsCert),
			CertName: filepath.Base(xdsCert),
			KeyName:  filepath.Base(xdsKey),
		},
		HealthProbeBindAddress:  probeAddr,
		LeaderElection:          leaderElect,
		LeaderElectionID:        "mxwaf-controlplane",
		LeaderElectionNamespace: leaseNamespace,
		// Safe only because nothing writes as leader once stopping begins:
		// IsLeader below turns false with the signal, before the lease is
		// handed over; the rotator and the guard run on the leader alone and
		// stop with the manager; and the process ends as soon as Start
		// returns (the end of main). Waiting for the lease to run out instead
		// leaves an upgraded release with no replica making Gateways'
		// proxies for that long.
		LeaderElectionReleaseOnCancel: true,
		Cache:                         cache.Options{ByObject: cached},
	})
	if err != nil {
		log.Error(err, "creating the manager")
		os.Exit(1)
	}
	if len(rules) == 0 {
		rules = dataplane.DefaultRules
	}
	if err := dataplane.LoadInventory(*ruleInventory, rules); err != nil {
		log.Error(err, "loading the rule inventory")
		os.Exit(1)
	}
	if !policy.UsingInventory() {
		log.Info("no rule inventory describes the rule files loaded; rule exclusions are judged by rule id ranges (give --rule-inventory)")
	}
	xdsServer := xds.New()
	// One store: the management API shows what the reconciler serves.
	store := snapshot.NewStore()
	tlsConfig, err := xds.TLSConfig(xdsCert, xdsKey, xdsClientCA)
	if err != nil {
		log.Error(err, "the xDS service needs --xds-cert, --xds-key and --xds-client-ca")
		os.Exit(1)
	}
	if err := mgr.Add(&xdsRunnable{server: xdsServer, tls: tlsConfig, addr: xdsAddr}); err != nil {
		log.Error(err, "adding the xDS service")
		os.Exit(1)
	}
	if prov != nil {
		// Without cert-manager no proxy gets a certificate: said now, not as
		// Gateways that never come up.
		if _, err := mgr.GetRESTMapper().RESTMapping(provision.CertificateGVK.GroupKind(), provision.CertificateGVK.Version); err != nil {
			log.Error(err, "--gateway-defaults needs cert-manager's Certificate resource, for the proxies' client certificates")
			os.Exit(1)
		}
		prov.Client, prov.Reader, prov.Log = mgr.GetClient(), mgr.GetAPIReader(), ctrl.Log.WithName("provision")
	}
	schemaReport := func(try int, problem string, err error) {
		if err != nil {
			log.Info("the AccessPolicy CRD's schema cannot be read yet; trying again", "try", try, "of", controller.SchemaTries, "in", controller.SchemaWait.String(), "error", err.Error())
			return
		}
		log.Info("the AccessPolicy CRD's schema predates IP groups; the API server may still be publishing CRDs just applied, trying again", "try", try, "of", controller.SchemaTries, "in", controller.SchemaWait.String(), "problem", problem)
	}
	if problem, err := controller.WaitAccessPolicySchema(stopping, dc, schemaReport); err != nil {
		log.Error(err, "reading the AccessPolicy CRD's schema")
		os.Exit(1)
	} else if problem != "" {
		log.Error(nil, problem)
		os.Exit(1)
	}
	for _, kind := range controller.OptionalKinds {
		if !has[kind] {
			log.Info("the cluster does not serve "+kind+" in the version this control plane reads; it is not served", "kind", kind)
		}
	}
	if err := mgr.Add(&controller.KindWatch{Discovery: dc, Started: kinds, Every: time.Minute, Log: ctrl.Log.WithName("kinds")}); err != nil {
		log.Error(err, "adding the resource watch")
		os.Exit(1)
	}
	grpcRoutes := has["GRPCRoute"]
	if has["IPGroup"] {
		// A deleted group no longer counts among its namespace's whole ones.
		inf, err := mgr.GetCache().GetInformer(context.Background(), &v1alpha1.IPGroup{})
		if err == nil {
			_, err = inf.AddEventHandler(toolscache.ResourceEventHandlerFuncs{DeleteFunc: slimmer.Forget})
		}
		if err != nil {
			log.Error(err, "watching IP group deletions")
			os.Exit(1)
		}
	}
	jwksAllowed, err := kube.ParseHostAllowlist(*jwksAllowedHosts)
	if err != nil {
		log.Error(err, "--jwks-allowed-hosts")
		os.Exit(2)
	}
	oidcAllowed, err := kube.ParseHostAllowlist(*oidcAllowedHosts)
	if err != nil {
		log.Error(err, "--oidc-allowed-hosts")
		os.Exit(2)
	}
	var oidcCache cache.Cache
	if len(oidcKey.Bytes) > 0 && has["AuthPolicy"] {
		// Its own cache, of that Secret type alone: the manager's holds TLS
		// certificates only, and a field selector cannot ask for two types.
		if oidcCache, err = oidcSecretCache(mgr, scheme); err != nil {
			log.Error(err, "the cache of sign-in Secrets")
			os.Exit(1)
		}
	}
	var classParameters *controller.ClassParameters
	if len(classParams) > 0 {
		if prov == nil {
			log.Error(nil, "--gateway-class-parameters needs --gateway-defaults")
			os.Exit(2)
		}
		// The control plane's own ConfigMaps are not parameters: naming one
		// would let a class's parametersRef point at it.
		reserved := map[string]string{*releaseMap: "--behavior-release-configmap", *uiState: "--ui-state-configmap", *roomHoldsMap: "--waiting-room-holds-configmap", *appearanceMap: "--appearance-configmap", *alertingMap: "--alerting-configmap", *defaultsMap: "--defaults-configmap", *loginSecMap: "--login-security-configmap"}
		for _, d := range prov.Defaults.OpenAPIConfigMaps {
			reserved[d] = "an interface definition"
		}
		if err := checkParameterNames(classParams, reserved); err != nil {
			log.Error(err, "--gateway-class-parameters")
			os.Exit(2)
		}
		cp, err := parameterCaches(mgr, scheme, podNamespace, classParams)
		if err != nil {
			log.Error(err, "the GatewayClass parameter ConfigMaps")
			os.Exit(2)
		}
		classParameters = cp
	}
	var look *controller.Appearance
	if *appearanceMap != "" {
		if !validConfigMapName(*appearanceMap) {
			log.Error(nil, "--appearance-configmap is not a ConfigMap name")
			os.Exit(2)
		}
		// A cache of its own, for this one ConfigMap, as for the waiting
		// room holds: its Role names it alone.
		c, err := cache.New(mgr.GetConfig(), parameterCacheOptions(scheme, mgr.GetRESTMapper(), podNamespace, *appearanceMap))
		if err != nil {
			log.Error(err, "the appearance ConfigMap")
			os.Exit(2)
		}
		if err := mgr.Add(ownCache{c}); err != nil {
			log.Error(err, "the appearance ConfigMap")
			os.Exit(2)
		}
		look = &controller.Appearance{Namespace: podNamespace, Name: *appearanceMap, Reader: c, Source: c}
	}
	var platform *controller.Defaults
	if *defaultsMap != "" {
		if !validConfigMapName(*defaultsMap) {
			log.Error(nil, "--defaults-configmap is not a ConfigMap name")
			os.Exit(2)
		}
		c, err := cache.New(mgr.GetConfig(), parameterCacheOptions(scheme, mgr.GetRESTMapper(), podNamespace, *defaultsMap))
		if err != nil {
			log.Error(err, "the defaults ConfigMap")
			os.Exit(2)
		}
		if err := mgr.Add(ownCache{c}); err != nil {
			log.Error(err, "the defaults ConfigMap")
			os.Exit(2)
		}
		platform = &controller.Defaults{Namespace: podNamespace, Name: *defaultsMap, Reader: c, Source: c}
	}
	// The certificates in use, read for the alerts and the management API
	// alike, whether or not alerts are sent: the key of a Secret is never
	// read.
	certFiles := map[string]string{}
	for k, v := range map[string]string{"xDS": xdsCert, "management API": apiCert} {
		if v != "" {
			certFiles[k] = v
		}
	}
	certs := &alerting.CertificateSource{Reader: mgr.GetClient(), ControllerName: controller.ControllerName, Files: certFiles, PlatformNamespace: podNamespace}
	alertingAPI, err := setupAlerting(mgr, scheme, podNamespace, alertingFlags{on: *alertingOn, configMap: *alertingMap, secret: *alertingSecret,
		hosts: *alertingHosts, cidrs: *alertingCIDRs, proxy: *alertingProxy, console: *alertingConsole, ca: *alertingCA,
		certs: certs})
	if err != nil {
		log.Error(err, "alerting")
		os.Exit(2)
	}
	// After the resources the cluster serves are known: the API serves
	// AuthPolicies only when the cluster does.
	if apiAddr != "" {
		var rel mgmtapi.ReleaseStore
		if *behaviorRelease {
			// Written as the control plane, after the caller's own
			// authorisation; read from the API server, so that a write
			// starts from what is stored.
			rel = &releases.Store{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Namespace: podNamespace, Name: *releaseMap}
		}
		limits := mgmtapi.AuditLimits{Normal: *auditMaxRows, Refused: *auditMaxRefused, SignIn: *auditMaxSignIn}
		if *auditRetention < 24*time.Hour || *auditRetention > 87600*time.Hour || limits.Normal < mgmtapi.MinAuditLimits.Normal ||
			limits.Refused < mgmtapi.MinAuditLimits.Refused || limits.SignIn < mgmtapi.MinAuditLimits.SignIn {
			log.Error(nil, "--audit-retention is from 24h to 87600h, --audit-max-rows at least 10000, --audit-max-refused-rows and --audit-max-signin-rows at least 1000")
			os.Exit(2)
		}
		settings := apiSettings{auditRetention: *auditRetention, auditLimits: limits, alerting: alertingAPI, groupSlim: slimmer, certs: certs,
			quota: &mgmtapi.QuotaSource{Settings: quotas.settings(), Served: has, AccessTotal: func() (int, int, int) {
				held, closed := (&controller.Reconciler{Store: store}).AccessHeld()
				return held, accessEntries, closed
			}}}
		if look != nil {
			// Read from the API server, so that a write starts from what is
			// stored; written as the control plane, its Role naming this
			// ConfigMap alone.
			settings.appearance = &mgmtapi.KubeAppearance{Reader: mgr.GetAPIReader(), Writer: mgr.GetClient(), Namespace: podNamespace, Name: *appearanceMap}
		}
		if *loginSecMap != "" {
			if !validConfigMapName(*loginSecMap) {
				log.Error(nil, "--login-security-configmap is not a ConfigMap name")
				os.Exit(2)
			}
			// Read from the API server every few seconds: one small object,
			// and its Role names it alone.
			settings.loginSecurity = &loginsec.Holder{Store: &loginsec.Store{Reader: mgr.GetAPIReader(), Writer: mgr.GetClient(), Namespace: podNamespace, Name: *loginSecMap},
				Log: ctrl.Log.WithName("login-security")}
		}
		settings.totpKey, settings.totpProblem = loadTOTPKey(*totpKeyFile, "--totp-key-file")
		if ls, key := settings.loginSecurity, settings.totpKey; ls != nil {
			ls.TOTPAvailable = func() bool { return key != nil }
		}
		if platform != nil {
			settings.platform = platform
			settings.defaults = &mgmtapi.KubeDefaults{Reader: mgr.GetAPIReader(), Writer: mgr.GetClient(), Namespace: podNamespace, Name: *defaultsMap}
		}
		if classParameters != nil {
			settings.parameters = &mgmtapi.ParameterConfigMaps{Namespace: classParameters.Namespace, Readers: classParameters.Readers}
		}
		if err := addAPI(mgr, apiAddr, apiCert, apiKey, uiDir, *eventStoreDSN, *accountDSN, *adminPassword, *uiState, proxies, store, xdsServer, rel, *trafficStats, *backendEndpoints == "endpointSlice", has["AuthPolicy"], len(oidcKey.Bytes) > 0, prov != nil, trafficKey.Since, has, settings); err != nil {
			log.Error(err, "setting up the management API")
			os.Exit(1)
		}
	}
	if *drConfigMaps < 0 || *drBytes < 0 {
		log.Error(errors.New("must not be negative"), "--direct-response-configmaps, --direct-response-bytes")
		os.Exit(2)
	}
	drBudget := &controller.DirectResponseBudget{MaxConfigMaps: *drConfigMaps, MaxBytes: *drBytes}
	var caCache cache.Cache
	// Also what client certificate validation, AuthPolicies and direct
	// responses read their ConfigMaps through, BackendTLSPolicy or not.
	if *backendTLS {
		if caCache, err = caConfigMapCache(mgr, scheme, drBudget); err != nil {
			log.Error(err, "the cache of CA ConfigMaps")
			os.Exit(1)
		}
	}
	checker := preflight.New(openapiPreflight, openapiPreflightDir)
	if err := checker.Ready(); err != nil {
		// Not fatal: most Gateways use no definitions. Those that do have
		// these routes run without the context layer, which their status says.
		log.Error(err, "the openapi preflight tool cannot be run; routes naming an interface definition will run without the context layer")
	}
	var roomHolds *controller.RoomHolds
	if *roomHoldsMap != "" {
		if !validConfigMapName(*roomHoldsMap) {
			log.Error(nil, "--waiting-room-holds-configmap is not a ConfigMap name")
			os.Exit(2)
		}
		// A cache of its own, for this one ConfigMap: the manager's holds the
		// releases' by name, and its Role names this one alone.
		c, err := cache.New(mgr.GetConfig(), parameterCacheOptions(scheme, mgr.GetRESTMapper(), podNamespace, *roomHoldsMap))
		if err != nil {
			log.Error(err, "the waiting room holds' ConfigMap")
			os.Exit(2)
		}
		if err := mgr.Add(ownCache{c}); err != nil {
			log.Error(err, "the waiting room holds' ConfigMap")
			os.Exit(2)
		}
		roomHolds = &controller.RoomHolds{Namespace: podNamespace, Name: *roomHoldsMap, Reader: c, Source: c}
	}
	// ExternalName Services' names, resolved here so that the proxies are
	// handed checked addresses (controller.Resolver).
	resolver := controller.NewResolver(ctrl.Log.WithName("resolver"))
	if err := mgr.Add(resolver); err != nil {
		log.Error(err, "adding the resolver")
		os.Exit(1)
	}
	r := &controller.Reconciler{
		Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Store: store, Rules: rules, Events: events, NamespaceWAFQuota: namespaceQuota, Quotas: quotas.quotas(), MaxGateways: *maxGateways, MaxGatewaysPerNamespace: *maxPerNamespace, AccessTotal: accessEntries, Challenge: challenge, ChallengeKeys: keys, GRPCRoutes: grpcRoutes,
		Publish: xdsServer.Publish, Rejected: xdsServer.Rejected, Rejections: xdsServer.Rejections(), ChangedRejections: xdsServer.ChangedRejections, Standing: xdsServer.Standing, Replicas: replicas, Preflight: checker,
		Remove:                  xdsServer.Remove,
		ClusterIPBackends:       *backendEndpoints == "clusterIP",
		UnmanagedEndpointSlices: *unmanagedSlices,
		WebSocketOff:            !*webSocket,
		TLSRoutes:               has["TLSRoute"],
		TCPRoutes:               has["TCPRoute"],
		BackendTLSPolicies:      has["BackendTLSPolicy"],
		BackendPolicies:         has["BackendPolicy"],
		GatewayPolicies:         has["GatewayPolicy"],
		AuthPolicies:            has["AuthPolicy"],
		IPGroups:                has["IPGroup"],
		GroupNamespace:          podNamespace,
		GroupSlim:               slimmer,
		JWKSAllowedHosts:        jwksAllowed,
		OIDCAllowedHosts:        oidcAllowed,
		OIDCKey:                 oidcKey.Bytes,
		OIDCSecrets:             oidcCache,
		OIDCCache:               oidcCache,
		AuthAccepted:            xdsServer.AcceptedVersions,
		AuthSettle:              authSettle(prov),
		BackendTLS:              *backendTLS,
		Provisioner:             prov,
		Parameters:              classParameters,
		Releases:                releaseSource(*behaviorRelease, podNamespace, *releaseMap),
		RoomHolds:               roomHolds,
		Appearance:              look,
		Defaults:                platform,
		Elected:                 mgr.Elected(),
		Resolver:                resolver,
		IsLeader: func() bool {
			// Elected stays closed after the lease is handed over on the way
			// out; the signal is what says this replica no longer leads.
			if stopping.Err() != nil {
				return false
			}
			select {
			case <-mgr.Elected():
				return true
			default:
				return false
			}
		},
	}
	guard := &controller.Guard{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Namespace: podNamespace, Now: time.Now, Log: slog.Default(), Features: controller.Features(!*webSocket, controller.Optional{GRPCRoute: grpcRoutes, TLSRoute: has["TLSRoute"], TCPRoute: has["TCPRoute"], BackendTLSPolicy: has["BackendTLSPolicy"] && *backendTLS, FrontendClientCertificate: caCache != nil}),
		Parameters: r.GuardParameters}
	r.ClassStatus = guard.StampClass
	// Gateways of a class another control plane claims too are left alone.
	r.ClassConflict = guard.Other
	if err := mgr.Add(guard); err != nil {
		log.Error(err, "adding the control plane guard")
		os.Exit(1)
	}
	if caCache != nil {
		r.CAConfigMaps, r.CACache, r.DirectResponses = caCache, caCache, drBudget
	}
	if err := r.SetupWithManager(mgr); err != nil {
		log.Error(err, "setting up the controller")
		os.Exit(1)
	}
	if *challengeKeySecret != "" {
		ns, name, ok := strings.Cut(*challengeKeySecret, "/")
		// Shorter than two hours, a key would barely outlive the passes it
		// signs and the steps would crowd each other.
		if !ok || ns == "" || name == "" || *challengeKeyEvery < 2*time.Hour || *challengeKeyEvery > 8760*time.Hour {
			log.Error(nil, "--challenge-key-secret is namespace/name, and --challenge-key-rotation from 2h to 8760h")
			os.Exit(2)
		}
		rot := &keyrotation.Rotator{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Secret: client.ObjectKey{Namespace: ns, Name: name},
			// Propagation covers the kubelet's sync of a mounted Secret and
			// the readers' reload. The old key outlives the longest pass the
			// module accepts (an hour) by five minutes, which cover its 30
			// seconds of clock skew, a leader's clock running ahead and the
			// switch reaching every issuing replica.
			Every: *challengeKeyEvery, Propagation: 5 * time.Minute, PassLifetime: time.Hour + 5*time.Minute, Check: time.Minute,
			Log: ctrl.Log.WithName("challenge-keys")}
		if err := mgr.Add(rot); err != nil {
			log.Error(err, "adding the challenge key rotation")
			os.Exit(1)
		}
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		log.Error(err, "adding the health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		log.Error(err, "adding the readiness check")
		os.Exit(1)
	}
	if err := mgr.Start(stopping); err != nil {
		log.Error(err, "running the manager")
		os.Exit(1)
	}
}

// ruleFlags collects --rules PATH[=SHA256]. The values are checked when the
// configuration text is rendered; here only the shape is.
type ruleFlags []dataplane.RuleFile

func (f *ruleFlags) String() string { return fmt.Sprint(*f) }

func (f *ruleFlags) Set(v string) error {
	path, digest, withDigest := strings.Cut(v, "=")
	if withDigest && digest == "" {
		return fmt.Errorf("%q: the digest after = is empty; leave out = to load without one", v)
	}
	if _, err := dataplane.GlobalText([]dataplane.RuleFile{{Path: path, SHA256: digest}}); err != nil {
		return err
	}
	*f = append(*f, dataplane.RuleFile{Path: path, SHA256: digest})
	return nil
}

// xdsRunnable serves xDS on every replica, leader or not: each replica serves
// the proxies connected to it.
type xdsRunnable struct {
	server *xds.Server
	tls    *tls.Config
	addr   string
}

func (x *xdsRunnable) NeedLeaderElection() bool { return false }

func (x *xdsRunnable) Start(ctx context.Context) error {
	lis, err := net.Listen("tcp", x.addr)
	if err != nil {
		return err
	}
	lis = netutil.LimitListener(lis, xds.MaxConnections)
	g := x.server.GRPCServer(ctx, x.tls)
	go func() {
		<-ctx.Done()
		xds.Stop(g)
	}()
	return g.Serve(lis)
}

// addAPI serves the management API. The inventory is served only when it
// is the one exclusions are judged by, which means it describes the rule
// files loaded.
// apiSettings are what the API's settings pages read and change.
type apiSettings struct {
	appearance mgmtapi.AppearanceStore
	defaults   mgmtapi.DefaultsStore
	// platform takes the API's audit sink, for the record of a ConfigMap
	// made again empty.
	platform       *controller.Defaults
	alerting       *mgmtapi.Alerting
	groupSlim      *kube.GroupSlimmer
	quota          *mgmtapi.QuotaSource
	certs          *alerting.CertificateSource
	parameters     *mgmtapi.ParameterConfigMaps
	auditRetention time.Duration
	auditLimits    mgmtapi.AuditLimits
	// loginSecurity holds the sign-in rules; totpKey seals two-step
	// secrets, totpProblem saying why there is none.
	loginSecurity *loginsec.Holder
	totpKey       *accounts.TOTPKey
	totpProblem   string
}

func addAPI(mgr ctrl.Manager, addr, cert, key, uiDir, eventStoreDSN, accountDSN, adminPassword, uiState string, trusted []netip.Prefix, store *snapshot.Store, proxies *xds.Server, rel mgmtapi.ReleaseStore,
	trafficOn, endpointSlices, authPolicies, signIn, provisions bool, keySince time.Time, kinds map[string]bool, settings apiSettings) error {
	if cert == "" || key == "" {
		return fmt.Errorf("--api-bind-address needs --api-cert and --api-key")
	}
	var events mgmtapi.EventQuerier
	var stats mgmtapi.TrafficQuerier
	var eventStatus mgmtapi.EventStatus
	if eventStoreDSN != "" {
		dsn, err := os.ReadFile(eventStoreDSN)
		if err != nil {
			return fmt.Errorf("reading the event store's connection string: %w", err)
		}
		cfg, err := eventstore.CheckDSN(strings.TrimSpace(string(dsn)))
		if err != nil {
			return err
		}
		reader, err := eventstore.OpenReader(context.Background(), cfg)
		if err != nil {
			return err
		}
		events, stats, eventStatus = reader, reader, reader
		if a := settings.alerting; a != nil && a.Notifier != nil {
			// Attacks and lost events are read from the event store: without
			// it these two categories cannot be looked at, which the settings
			// page says.
			a.Notifier.Sources = append(a.Notifier.Sources, &alerting.AttackSource{Counter: reader},
				&alerting.EventLossSource{Problems: func(ctx context.Context) ([]alerting.LossProblem, error) {
					ps, err := mgmtapi.EventOutputProblems(ctx, reader)
					out := make([]alerting.LossProblem, len(ps))
					for i, p := range ps {
						out[i] = alerting.LossProblem{Code: p.Code, Gateway: p.Gateway}
					}
					return out, err
				}})
			a.EventStore = true
		}
	}
	// The reviews' client acts as the control plane: it must never be the
	// one writes are forwarded with. Rate-limited and timed on its own, so
	// that a flood of requests cannot take the API server budget that
	// reconciliation and leader election need.
	reviewConfig := rest.CopyConfig(mgr.GetConfig())
	reviewConfig.QPS, reviewConfig.Burst, reviewConfig.Timeout = 20, 40, 5*time.Second
	reviewClient, err := kubernetes.NewForConfig(reviewConfig)
	if err != nil {
		return err
	}
	// The inventory exclusions are judged by, as it was checked against
	// the rule files; none when no inventory describes them.
	var inv []byte
	if current := policy.CurrentInventory(); current != nil {
		inv = current.JSON()
	}
	var ui *mgmtapi.UI
	var accountStore accounts.Store
	var ownForwarder mgmtapi.Forwarder
	// Its own sink, not the log: a log level must not switch it off.
	lines := mgmtapi.NewJSONLines(os.Stdout)
	var audit mgmtapi.Auditor = lines
	var auditLog *mgmtapi.AuditLog
	if uiDir != "" {
		// With the account database, a copy of every record goes there too,
		// for the UI to read back; standard output stays the record.
		auditLog = mgmtapi.NewAuditLog(lines, settings.auditRetention, settings.auditLimits, ctrl.Log.WithName("audit"))
		audit = auditLog
		if err := mgr.Add(apiRunnable(auditLog.Run)); err != nil {
			return err
		}
		ui = loadUI(uiDir)
		cfg, password, err := accountConfig(accountDSN, adminPassword)
		if err != nil {
			return err
		}
		// The database may come up after this process, which must not stop
		// reconciling and serving xDS meanwhile: nobody signs in until it is
		// reached.
		mark, err := newInitMarker(mgr.GetConfig(), os.Getenv("POD_NAMESPACE"), uiState)
		if err != nil {
			return err
		}
		deferred := &accounts.Deferred{}
		accountStore = deferred
		if err := mgr.Add(apiRunnable(func(ctx context.Context) error {
			openAccounts(ctx, cfg, password, mark, deferred, auditLog, func(pg *accounts.PG) {
				if settings.loginSecurity != nil {
					pg.UseLimits(settings.loginSecurity)
				}
				pg.UseTOTPKey(settings.totpKey)
			})
			return nil
		})); err != nil {
			return err
		}
		// Accounts have no token: their writes, once authorised by the
		// account, are made as the control plane, which the chart lets
		// write the two policies only.
		own, err := mgmtapi.NewOwnForwarder(mgr.GetConfig())
		if err != nil {
			return err
		}
		ownForwarder = own
	}
	// Writes go to the API server with the caller's own token, through a
	// configuration that carries none of the control plane's credentials.
	forwarder, err := mgmtapi.NewKubeForwarder(mgr.GetConfig())
	if err != nil {
		return err
	}
	if settings.platform != nil {
		// Set before the manager starts, so before it is read.
		settings.platform.Record = audit.Record
	}
	cfg := mgmtapi.Config{
		Authn:            &mgmtapi.KubeAuthenticator{Client: reviewClient},
		Authz:            &mgmtapi.KubeAuthorizer{Client: reviewClient},
		Reader:           mgr.GetClient(),
		GroupSlim:        settings.groupSlim,
		APIReader:        mgr.GetAPIReader(),
		Inventory:        inv,
		Snapshots:        mgmtapi.KubeSnapshots{Store: store},
		Events:           events,
		Acceptance:       proxies.Acceptance,
		Forwarder:        forwarder,
		Audit:            audit,
		UI:               ui,
		Accounts:         accountStore,
		AccountForwarder: ownForwarder,
		OwnNamespace:     os.Getenv("POD_NAMESPACE"),
		// The Reader caches proxy objects only when the provisioner runs.
		ProvisionsProxies: provisions,
		EndpointSlices:    endpointSlices,
		AuthPolicies:      authPolicies,
		Kinds:             kinds,
		SignIn:            signIn,
		TrustedProxies:    trusted,
		Releases:          rel,
		Traffic:           stats,
		TrafficEnabled:    trafficOn,
		TrafficKeySince:   func() time.Time { return keySince },
		Appearance:        settings.appearance,
		Defaults:          settings.defaults,
		Certificates:      settings.certs,
		Parameters:        settings.parameters,
		EventStatus:       eventStatus,
		Alerting:          settings.alerting,
		Quota:             settings.quota,
		TOTPProblem:       settings.totpProblem,
		Log:               ctrl.Log.WithName("api"),
	}
	if settings.loginSecurity != nil {
		cfg.LoginSecurity = settings.loginSecurity
	}
	if auditLog != nil {
		cfg.AuditLog = auditLog
	}
	h, err := mgmtapi.Handler(cfg)
	if err != nil {
		return err
	}
	log := ctrl.Log.WithName("api")
	return mgr.Add(apiRunnable(func(ctx context.Context) error {
		if ls := settings.loginSecurity; ls != nil {
			// Read in the background: until what is stored is known,
			// signing in and setting passwords answer 503 and the rest
			// is served (reviews H-A, H-1).
			go ls.Run(ctx)
		}
		return mgmtapi.Serve(ctx, addr, cert, key, h, log)
	}))
}

// releaseSource is where the reconciler finds releases, or nil when the
// installation sends none.
func releaseSource(on bool, namespace, name string) *controller.Releases {
	if !on {
		return nil
	}
	return &controller.Releases{Namespace: namespace, Name: name}
}

// validConfigMapName accepts a DNS subdomain, as a ConfigMap's name is.
func validConfigMapName(s string) bool {
	return len(s) > 0 && len(s) <= 253 && len(validation.IsDNS1123Subdomain(s)) == 0
}

// parsePrefixes reads a comma-separated list of CIDRs; an address alone is
// not taken as one, so that a missing /32 is not a silent mistake.
func parsePrefixes(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR such as 10.0.0.0/8", f)
		}
		// Every address in a trusted range can name any source: all of them
		// would let anyone, and an IPv4 range written in IPv6 would match
		// nothing that arrives.
		if p.Bits() == 0 || p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q: give the proxies' own addresses, not every address, and IPv4 ranges as IPv4", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// accountConfig reads what the account database needs. Its failures are
// configuration errors and stop the start: the UI must not run with
// accounts nobody can check.
func accountConfig(dsnFile, passwordFile string) (*pgxpool.Config, string, error) {
	dsn, err := os.ReadFile(dsnFile)
	if err != nil {
		return nil, "", fmt.Errorf("reading the account database's connection string: %w", err)
	}
	cfg, err := eventstore.CheckDSN(strings.TrimSpace(string(dsn)))
	if err != nil {
		return nil, "", fmt.Errorf("the account database: %w", err)
	}
	if passwordFile == "" {
		return cfg, "", nil
	}
	password, err := os.ReadFile(passwordFile)
	if err != nil {
		return nil, "", fmt.Errorf("reading the first administrator's password: %w", err)
	}
	p := strings.TrimRight(string(password), "\r\n")
	weak, err := accounts.CheckFirstPassword(p)
	if err != nil {
		return nil, "", fmt.Errorf("the first administrator's password: %w", err)
	}
	if weak {
		fmt.Fprintln(os.Stderr, "warning: the first administrator's password does not pass the password rules; it is used, and must be changed at the first sign-in, where the rules apply")
	}
	return cfg, p, nil
}

// openAccounts connects to the account database, creates the first
// administrator while there is no account, and hands the store over;
// until then it tries again, with a growing pause.
func openAccounts(ctx context.Context, cfg *pgxpool.Config, password string, mark *initMarker, to *accounts.Deferred, audit *mgmtapi.AuditLog, setup func(*accounts.PG)) {
	log := ctrl.Log.WithName("api")
	wait := 2 * time.Second
	for {
		pg, err := tryAccounts(ctx, cfg.Copy(), password, mark)
		if err == nil {
			setup(pg)
			to.Set(pg)
			if audit != nil {
				audit.SetDB(pg)
			}
			log.Info("the account database is reached; the UI can be signed into")
			return
		}
		log.Error(err, "the account database is not usable yet; nobody can sign into the UI", "retry", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, time.Minute)
	}
}

// uiLoaded says whether the UI asked for is being served.
var uiLoaded = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "mxwaf_controlplane_ui_loaded",
	Help: "1 when the web UI asked for with --ui-dir was read, 0 when its pages answer 503; absent without --ui-dir",
})

// loadUI never fails: the UI is optional, and a bad image or directory must
// not stop reconciliation and xDS. Its pages answer 503 and the metric shows it.
func loadUI(dir string) *mgmtapi.UI {
	if dir == "" {
		return nil
	}
	crmetrics.Registry.MustRegister(uiLoaded)
	ui, err := mgmtapi.LoadUI(dir, mgmtapi.UIOptions{})
	if err != nil {
		ctrl.Log.WithName("api").Error(err, "the web UI is not served; its pages answer 503")
		uiLoaded.Set(0)
		return mgmtapi.UnavailableUI()
	}
	uiLoaded.Set(1)
	return ui
}

// apiRunnable runs on every replica, not only the leader: reads are served
// from each replica's cache.
type apiRunnable func(context.Context) error

func (f apiRunnable) Start(ctx context.Context) error { return f(ctx) }

func (apiRunnable) NeedLeaderElection() bool { return false }

// stringsFlag collects a repeated flag.
type stringsFlag []string

func (f *stringsFlag) String() string { return strings.Join(*f, ",") }

func (f *stringsFlag) Set(v string) error {
	*f = append(*f, v)
	return nil
}

// parseChallengeKeys reads --gateway-challenge-keys-*.
func parseChallengeKeys(gws []string, secret, file string) (*controller.ChallengeKeys, error) {
	if len(gws) == 0 {
		if secret != "" {
			return nil, errors.New("--gateway-challenge-keys-secret needs --gateway-challenge-keys-for")
		}
		return nil, nil
	}
	ref := func(flagName, v string) (types.NamespacedName, error) {
		ns, name, ok := strings.Cut(v, "/")
		if !ok || len(validation.IsDNS1123Label(ns)) > 0 || len(validation.IsDNS1123Subdomain(name)) > 0 {
			return types.NamespacedName{}, fmt.Errorf("%s is namespace/name, got %q", flagName, v)
		}
		return types.NamespacedName{Namespace: ns, Name: name}, nil
	}
	var list []types.NamespacedName
	for _, gw := range gws {
		g, err := ref("--gateway-challenge-keys-for", gw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(list, g) {
			list = append(list, g)
		}
	}
	sec, err := ref("--gateway-challenge-keys-secret", secret)
	if err != nil {
		return nil, err
	}
	// It goes on a line of the module's configuration.
	if !filepath.IsAbs(file) || filepath.Clean(file) != file || filepath.Dir(file) == "/" || strings.ContainsFunc(file, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return nil, fmt.Errorf("--gateway-challenge-keys-file is a clean absolute path without blanks, in a directory of its own, got %q", file)
	}
	// Five minutes, as the key rotation allows for the kubelet's sync.
	return &controller.ChallengeKeys{Gateways: list, Secret: sec, File: file, Settle: 5 * time.Minute}, nil
}

// provisioner reads the proxy defaults. The key Secret is mounted, so it
// must be in this namespace, where the proxies are made.
func provisioner(file string, max, perNamespace int, namespace string, keys *controller.ChallengeKeys) (*provision.Provisioner, error) {
	if max < 1 || max > 10000 {
		return nil, fmt.Errorf("--max-gateways must be from 1 to 10000, got %d", max)
	}
	if perNamespace < 1 || perNamespace > max {
		return nil, fmt.Errorf("--max-gateways-per-namespace must be from 1 to --max-gateways, got %d", perNamespace)
	}
	d, err := provision.Load(file)
	if err != nil {
		return nil, err
	}
	p := &provision.Provisioner{Config: provision.Config{Defaults: d, Namespace: namespace}, MaxGateways: max, MaxPerNamespace: perNamespace}
	if keys != nil {
		if keys.Secret.Namespace != namespace {
			return nil, fmt.Errorf("--gateway-challenge-keys-secret must be in this control plane's namespace %s, where the proxies are", namespace)
		}
		p.KeysSecret, p.KeysFile = keys.Secret.Name, keys.File
	}
	return p, nil
}

// parameterCaches gives each listed parameter ConfigMap a cache of its own:
// the Role lets list and watch only under resourceNames, which the API
// server matches against a metadata.name field selector, and a selector names
// one object. So no request is ever made for ConfigMaps in general.
func parameterCaches(mgr ctrl.Manager, scheme *runtime.Scheme, namespace string, names []string) (*controller.ClassParameters, error) {
	cp := &controller.ClassParameters{Namespace: namespace, Readers: map[string]client.Reader{}, Caches: map[string]cache.Cache{}}
	for _, name := range names {
		if cp.Caches[name] != nil {
			continue
		}
		c, err := cache.New(mgr.GetConfig(), parameterCacheOptions(scheme, mgr.GetRESTMapper(), namespace, name))
		if err != nil {
			return nil, err
		}
		// Started with the manager's own caches, on every replica.
		if err := mgr.Add(ownCache{c}); err != nil {
			return nil, err
		}
		cp.Readers[name], cp.Caches[name] = c, c
	}
	return cp, nil
}

// parameterCacheOptions is one ConfigMap's cache: that name in that
// namespace, and nothing else.
func parameterCacheOptions(scheme *runtime.Scheme, mapper meta.RESTMapper, namespace, name string) cache.Options {
	return cache.Options{
		Scheme: scheme, Mapper: mapper,
		ByObject: map[client.Object]cache.ByObject{&corev1.ConfigMap{}: {
			Namespaces: map[string]cache.Config{namespace: {FieldSelector: fields.OneTermEqualSelector("metadata.name", name)}},
		}},
		// Nothing else is ever asked of it.
		DefaultNamespaces: map[string]cache.Config{namespace: {}},
	}
}

// authSettle is how long a replaced listener of the proxies this control
// plane makes keeps serving: their drain time, and a little more. Without
// a provisioner the proxies are someone else's and the default applies.
func authSettle(prov *provision.Provisioner) time.Duration {
	if prov == nil {
		return 0
	}
	return time.Duration(prov.Defaults.GracefulShutdown.DrainSeconds)*time.Second + 2*time.Second
}

// caConfigMapCache holds every ConfigMap of the cluster, each with the keys
// the control plane reads alone (controller.CAConfigMapTransform, and the
// direct responses within their budget): BackendTLSPolicies name them in any
// namespace. A cache of its own, so that the manager's, which holds the
// releases' ConfigMap by name, stays as narrow as its Role.
func caConfigMapCache(mgr ctrl.Manager, scheme *runtime.Scheme, budget *controller.DirectResponseBudget) (cache.Cache, error) {
	c, err := cache.New(mgr.GetConfig(), cache.Options{
		Scheme: scheme, Mapper: mgr.GetRESTMapper(),
		ByObject: map[client.Object]cache.ByObject{&corev1.ConfigMap{}: {Transform: budget.Transform}},
	})
	if err != nil {
		return nil, err
	}
	// Started with the manager's own caches, on every replica.
	if err := mgr.Add(ownCache{c}); err != nil {
		return nil, err
	}
	return c, nil
}

// checkParameterNames refuses what is not a ConfigMap name, and the control
// plane's own ConfigMaps (reserved, with what they are).
func checkParameterNames(names []string, reserved map[string]string) error {
	for _, name := range names {
		if !validConfigMapName(name) {
			return fmt.Errorf("%q is not a ConfigMap name", name)
		}
		if what, ok := reserved[name]; ok && name != "" {
			return fmt.Errorf("%q is %s, not a parameter ConfigMap", name, what)
		}
	}
	return nil
}

// oidcSecretCache holds the Secrets of the sign-in client secret type and
// nothing else.
func oidcSecretCache(mgr ctrl.Manager, scheme *runtime.Scheme) (cache.Cache, error) {
	c, err := cache.New(mgr.GetConfig(), cache.Options{
		Scheme: scheme, Mapper: mgr.GetRESTMapper(),
		ByObject: map[client.Object]cache.ByObject{&corev1.Secret{}: {Field: controller.OIDCSecretSelector()}},
	})
	if err != nil {
		return nil, err
	}
	if err := mgr.Add(ownCache{c}); err != nil {
		return nil, err
	}
	return c, nil
}

// ownCache has the manager start a cache with its own, before the
// controllers that watch it.
type ownCache struct{ cache.Cache }

func (o ownCache) GetCache() cache.Cache { return o.Cache }

// parseChallenge reads --challenge-service.
func parseChallenge(v string) (*snapshot.ChallengeService, error) {
	if v == "" {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(v)
	n, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || perr != nil || host == "" || n == 0 {
		return nil, fmt.Errorf("--challenge-service is host:port, got %q", v)
	}
	return &snapshot.ChallengeService{Host: host, Port: uint32(n)}, nil
}

type alertingFlags struct {
	on                                                  bool
	configMap, secret, hosts, cidrs, proxy, console, ca string
	certs                                               *alerting.CertificateSource
}

// setupAlerting makes the notifier and what the API serves alerting from
// (docs/design/alerting.md). The notifier reads its ConfigMap and Secret
// through a cache of its own, as its Roles name those two alone, and runs on
// the leader only; the API reads and writes them directly.
func setupAlerting(mgr ctrl.Manager, scheme *runtime.Scheme, namespace string, f alertingFlags) (*mgmtapi.Alerting, error) {
	if f.configMap == "" {
		if f.on {
			return nil, fmt.Errorf("--alerting needs --alerting-configmap and --alerting-secret")
		}
		return nil, nil
	}
	if !validConfigMapName(f.configMap) || !validConfigMapName(f.secret) {
		return nil, fmt.Errorf("--alerting-configmap and --alerting-secret are object names")
	}
	hosts, err := kube.ParseHostAllowlist(f.hosts)
	if err != nil {
		return nil, fmt.Errorf("--alerting-allowed-hosts: %w", err)
	}
	cidrs, err := alerting.ParseAllowed(f.cidrs)
	if err != nil {
		return nil, fmt.Errorf("--alerting-allowed-cidrs: %w", err)
	}
	proxy, err := alerting.ParseProxy(f.proxy)
	if err != nil {
		return nil, err
	}
	if f.console != "" {
		u, err := url.Parse(f.console)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(f.console) > 512 {
			return nil, fmt.Errorf("--alerting-console-url is an https URL")
		}
	}
	guard := &alerting.Guard{Hosts: hosts, Allowed: cidrs, Proxy: proxy}
	if f.ca != "" {
		if guard.Roots, err = alerting.LoadRoots(f.ca); err != nil {
			return nil, fmt.Errorf("--alerting-ca-file: %w", err)
		}
	}
	c, err := cache.New(mgr.GetConfig(), cache.Options{
		Scheme: scheme, Mapper: mgr.GetRESTMapper(),
		ByObject: map[client.Object]cache.ByObject{
			&corev1.ConfigMap{}: {Namespaces: map[string]cache.Config{namespace: {FieldSelector: fields.OneTermEqualSelector("metadata.name", f.configMap)}}},
			&corev1.Secret{}:    {Namespaces: map[string]cache.Config{namespace: {FieldSelector: fields.OneTermEqualSelector("metadata.name", f.secret)}}},
		},
		DefaultNamespaces: map[string]cache.Config{namespace: {}},
	})
	if err != nil {
		return nil, err
	}
	if err := mgr.Add(ownCache{c}); err != nil {
		return nil, err
	}
	n := &alerting.Notifier{
		Config: &alerting.Store{Reader: c, Namespace: namespace, ConfigMap: f.configMap, Secret: f.secret},
		Guard:  guard, Console: f.console, Log: ctrl.Log.WithName("alerting"),
		Sources: []alerting.Source{
			&alerting.GatewaySource{Reader: mgr.GetClient(), ControllerName: controller.ControllerName, Gatherer: crmetrics.Registry, PlatformNamespace: namespace},
			f.certs,
		},
	}
	if f.on {
		// A manager.Runnable that does not say otherwise runs on the leader
		// alone.
		if err := mgr.Add(n); err != nil {
			return nil, err
		}
	}
	elected := mgr.Elected()
	return &mgmtapi.Alerting{
		Store:    &alerting.Store{Reader: mgr.GetAPIReader(), Writer: mgr.GetClient(), Namespace: namespace, ConfigMap: f.configMap, Secret: f.secret},
		Cached:   &alerting.Store{Reader: c, Namespace: namespace, ConfigMap: f.configMap, Secret: f.secret},
		Guard:    guard,
		Notifier: n,
		Enabled:  f.on,
		Sending: func() bool {
			select {
			case <-elected:
				return f.on
			default:
				return false
			}
		},
	}, nil
}

// memoryLimit is the Go heap's soft limit, 85% of the container's memory
// limit as its cgroup says (v2, then v1), unless GOMEMLIMIT says otherwise
// (reviews 4 H-2, 5 L-2): without it the heap may grow to twice what is
// live before it is collected, and the container is killed first. Without
// a limit it gives 0 and why.
func memoryLimit(env string, cgroupFiles ...string) (int64, string) {
	if env != "" {
		return 0, "GOMEMLIMIT is set"
	}
	n, why := containerLimit(cgroupFiles...)
	if n <= 0 {
		return 0, why
	}
	return n / 100 * 85, ""
}

// containerMemory is the container's memory limit, or 0 without one.
func containerMemory(cgroupFiles ...string) int64 {
	n, _ := containerLimit(cgroupFiles...)
	return n
}

// containerLimit reads the container's memory limit as its cgroup says (v2,
// then v1), or says why there is none.
func containerLimit(cgroupFiles ...string) (int64, string) {
	for _, f := range cgroupFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		// cgroup v1 writes a number near the largest for no limit.
		if err != nil || n <= 0 || n > 1<<60 {
			return 0, "the container has no memory limit"
		}
		return n, ""
	}
	return 0, "the container's memory limit cannot be read (neither cgroup v2 nor v1)"
}
