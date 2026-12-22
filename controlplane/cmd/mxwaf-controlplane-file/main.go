// Command mxwaf-controlplane-file runs the control plane from a
// configuration file, for deployments without Kubernetes. It serves the
// gateways in the file to their proxies over xDS and follows changes to the
// file without restarting them.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/net/netutil"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/geoip"
	"github.com/matrixplusio/mxwaf/controlplane/loginsec"
	"github.com/matrixplusio/mxwaf/controlplane/mgmtapi"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
	"github.com/matrixplusio/mxwaf/controlplane/version"
	"github.com/matrixplusio/mxwaf/controlplane/xds"
)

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

// The -openapi-preflight and -openapi-preflight-dir flags.
var openapiPreflight, openapiPreflightDir string

func main() {
	if len(os.Args) > 1 && os.Args[1] == "accounts" {
		os.Exit(accountsCommand(os.Args[2:], os.Stdin, os.Stdout))
	}
	if len(os.Args) > 1 && os.Args[1] == "login-security" {
		os.Exit(loginSecurityCommand(os.Args[2:], os.Stdout))
	}
	if len(os.Args) > 1 && os.Args[1] == "geoip" {
		os.Exit(geoipCommand(os.Args[2:], os.Stdout))
	}
	var rules ruleFlags
	config := flag.String("config", "", "configuration file (JSON); required")
	flag.Var(&rules, "rules", "a rule file or directory the WAF module loads, as PATH or PATH=SHA256 (its path on the proxy, and optionally its digest); repeat for several; any given replaces the defaults as a whole (the gateway image's rule set, mxwaf-setup.conf and mxwaf-defaults.conf), so list the rule set too when adding a file")
	interval := flag.Duration("interval", 2*time.Second, "how often the file is checked for changes")
	allowDegraded := flag.Bool("allow-degraded", false, "apply a file even when some routes would not get the policy written for them")
	flag.StringVar(&openapiPreflightDir, "openapi-preflight-dir", "", "a directory of its own, where definitions are written for that tool; what looks left over in it is removed; empty is the system's temporary directory")
	flag.StringVar(&openapiPreflight, "openapi-preflight", "", "the mxwaf-rules tool, to check interface definitions with the module's own code; without it only the plainest mistakes are caught, and a definition the module refuses holds back the whole gateway")
	xdsAddr := flag.String("xds-address", ":18000", "address the xDS service listens on")
	xdsCert := flag.String("xds-cert", "", "certificate of the xDS service (PEM); required")
	xdsKey := flag.String("xds-key", "", "key of the xDS service (PEM); required")
	xdsClientCA := flag.String("xds-client-ca", "", "CA that proxies' client certificates must chain to (PEM), issuing no other client certificates; required. A proxy's certificate common name is the gateway it may receive")
	ruleInventory := flag.String("rule-inventory", "", "the rule inventory (mxwaf-rules inventory) of exactly the rule files loaded; with it, rule exclusions are judged by what each rule does, without it by rule id ranges")
	var events dataplane.Events
	flag.StringVar(&events.Log, "event-log", dataplane.DefaultEventLog, "where the gateways' WAF module writes decision events: stdout, an absolute path inside the gateway container, or unix: and the path of a datagram socket there (docs/design/events.md); empty writes none, leaving passes as counts only")
	flag.BoolVar(&events.Clean, "event-clean", false, "also write decisions with nothing to say, and what the route or the protocol leaves uninspected; these are otherwise counts only")
	flag.StringVar(&events.Detail, "event-detail", "", "ids (the default) or full; full quotes request content, credentials included, into the events")
	var api apiFlags
	flag.StringVar(&api.addr, "api-bind-address", "", "address of the read-only management API (docs/design/management-api.md), a loopback address such as 127.0.0.1:8443 only; empty (the default) turns it off")
	flag.StringVar(&api.tokenFile, "api-token-file", "", "with -api-bind-address: the file holding the API's token, mode 0600, at least 32 bytes; read again when it changes")
	flag.StringVar(&api.cert, "api-cert", "", "with -api-bind-address: a certificate (PEM) to serve HTTPS with; without one, plain HTTP on the loopback address")
	flag.StringVar(&api.key, "api-key", "", "with -api-cert: its key (PEM)")
	flag.StringVar(&api.allowedHosts, "api-allowed-hosts", "", "with -api-bind-address: comma-separated host names or addresses, no port, that the API answers besides localhost, 127.0.0.1 and [::1], for a console reached through the gateway (a route to the API's loopback address); names this installation owns only, no wildcards; empty answers the loopback names only")
	flag.StringVar(&api.trustedProxies, "api-trusted-proxies", "", "with -api-bind-address: comma-separated CIDRs of the proxies in front of the API (the gateway on this host: 127.0.0.1/32) whose X-Forwarded-For is believed, its last entry only, so that limits and sign-in locks count each client and not the proxy; every process on a trusted address can name any source; empty believes none")
	flag.StringVar(&api.uiDir, "ui-dir", "", "with -api-bind-address: a directory holding the built web UI, read once at start and served on the API's port, owned by this user or root and writable by nobody else; if it does not qualify the pages answer 503 and the rest runs on; empty serves no UI")
	var host hostFlags
	host.register()
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	if err := events.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	xds.SetEventsEnabled(events.Log != "")
	if events.Log == "" {
		fmt.Fprintln(os.Stderr, "warning: no decision events are written: what passes without being judged leaves counts only, with no route to look back at (-event-log; docs/design/events.md)")
	}
	if events.Detail == "full" {
		fmt.Fprintln(os.Stderr, "warning: -event-detail=full writes request content, credentials included, into the event log")
	}
	effective := []dataplane.RuleFile(rules)
	if len(effective) == 0 {
		effective = dataplane.DefaultRules
	}
	if err := dataplane.LoadInventory(*ruleInventory, effective); err != nil {
		fmt.Fprintln(os.Stderr, "loading the rule inventory:", err)
		os.Exit(1)
	}
	if !policy.UsingInventory() {
		fmt.Fprintln(os.Stderr, "warning: no rule inventory describes the rule files loaded; rule exclusions are judged by rule id ranges, which let a few rules be excluded that should not be (give --rule-inventory)")
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	// Libraries of controller-runtime used here (the certificate watcher)
	// log through its logger, which prints a warning with a stack once and
	// drops their lines until one is set.
	ctrllog.SetLogger(logr.FromSlogHandler(log.Handler()))
	host.configPath = *config
	if err := host.check(api); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := run(log, *config, rules, events, *interval, *allowDegraded, *xdsAddr, *xdsCert, *xdsKey, *xdsClientCA, api, host); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

type apiFlags struct{ addr, tokenFile, cert, key, uiDir, allowedHosts, trustedProxies string }

func run(log *slog.Logger, config string, rules []dataplane.RuleFile, events dataplane.Events, interval time.Duration, allowDegraded bool, addr, cert, key, clientCA string, api apiFlags, host hostFlags) error {
	if config == "" {
		return fmt.Errorf("-config is required")
	}
	if len(rules) == 0 {
		rules = dataplane.DefaultRules
	}

	if api.addr == "" && api.uiDir != "" {
		return fmt.Errorf("-ui-dir needs -api-bind-address: the UI is served on the API's port")
	}
	tlsConfig, err := xds.TLSConfig(cert, key, clientCA)
	if err != nil {
		return fmt.Errorf("the xDS service needs -xds-cert, -xds-key and -xds-client-ca: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	server := xds.New()
	var checker *preflight.Checker
	if openapiPreflight == "" {
		log.Warn("no -openapi-preflight: interface definitions get only the minimal check")
	} else {
		checker = preflight.New(openapiPreflight, openapiPreflightDir)
		if err := checker.Ready(); err != nil {
			// Routes naming a definition will run without the context layer:
			// said now as well.
			log.Error("the openapi preflight tool cannot be run", "error", err)
		}
	}
	runner := &filemode.Runner{
		Preflight: checker,
		Path:      config, Rules: rules, Events: events, Interval: interval, AllowDegraded: allowDegraded, Log: log,
		Check: server.Check, Publish: server.Publish, Remove: server.Remove,
		HistoryDir: host.historyDir, UploadDir: host.uploadDir,
	}
	if host.look = host.lookStore(); host.look != nil {
		runner.Appearance = lookReader(log, host.look)
	}
	if host.traffic = host.trafficSwitchStore(); host.traffic != nil {
		runner.Traffic, host.trafficBlocked = host.trafficSetup(log, host.traffic, events.Log != "")
	}
	if host.accessLog, err = host.openAccessLog(log); err != nil {
		return err
	}
	var grpcOpts []xds.Option
	logDone := make(chan struct{})
	if host.accessLog != nil {
		runner.AccessLogService = true
		if store := host.accessLogSettingsStore(); store != nil {
			read := accessLogSettingsReader(log, store, host.accessLog)
			// Read before the first entry arrives: the defaults may keep
			// more than what was chosen.
			read()
			runner.AccessLogHeaders = read
		}
		grpcOpts = append(grpcOpts, xds.WithAccessLog(host.accessLog))
		go func() {
			host.accessLog.Run(ctx)
			close(logDone)
		}()
	} else {
		close(logDone)
	}
	// The first read decides whether to start at all: a control plane that
	// starts on a broken file would serve proxies nothing.
	if err := runner.Sync(ctx); err != nil {
		return fmt.Errorf("the configuration file is not usable: %w", err)
	}

	if api.addr != "" {
		host.xdsCert = cert
		if err := startAPI(ctx, log, runner, server, api, host); err != nil {
			return fmt.Errorf("the management API: %w", err)
		}
	}

	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	g := server.GRPCServer(ctx, tlsConfig, grpcOpts...)
	go func() {
		<-ctx.Done()
		xds.Stop(g)
	}()
	go runner.Run(ctx)
	log.Info("serving xDS", "address", lis.Addr().String(), "config", config, "accessLog", host.accessLog != nil)
	err = g.Serve(netutil.LimitListener(lis, xds.MaxConnections))
	// At a stop, what the access log has queued is written before leaving.
	if ctx.Err() != nil {
		select {
		case <-logDone:
		case <-time.After(5 * time.Second):
		}
	}
	return err
}

// startAPI serves the read-only API over what the runner has in effect.
// Failing to serve stops the control plane: an API that was asked for and
// silently is not there would be mistaken for one that is.
func startAPI(ctx context.Context, log *slog.Logger, runner *filemode.Runner, server *xds.Server, api apiFlags, host hostFlags) error {
	if api.tokenFile == "" {
		return fmt.Errorf("-api-bind-address needs -api-token-file")
	}
	if (api.cert == "") != (api.key == "") {
		return fmt.Errorf("-api-cert and -api-key go together")
	}
	allowed, err := mgmtapi.ParseAllowedHosts(api.allowedHosts)
	if err != nil {
		return fmt.Errorf("-api-allowed-hosts: %w", err)
	}
	proxies, err := parsePrefixes(api.trustedProxies)
	if err != nil {
		return fmt.Errorf("-api-trusted-proxies: %w", err)
	}
	l := logr.FromSlogHandler(log.Handler()).WithName("api")
	token, err := mgmtapi.NewStaticToken(api.tokenFile, l)
	if err != nil {
		return err
	}
	var inv []byte
	if current := policy.CurrentInventory(); current != nil {
		inv = current.JSON()
	}
	source := func() mgmtapi.FileState {
		current, problem := runner.Effect()
		st := mgmtapi.FileState{Problem: problem}
		for _, a := range current {
			// The API never needs the certificates' keys: they stay here,
			// so that no view can ever write them out.
			g := a.Gateway
			g.Model.Secrets = nil
			st.Gateways = append(st.Gateways, mgmtapi.FileGateway{Gateway: g, Snapshot: a.Snapshot})
		}
		return st
	}
	// Optional: a directory that does not qualify must not stop the delivery
	// to the proxies. Its pages answer 503.
	var ui *mgmtapi.UI
	if api.uiDir != "" {
		if ui, err = mgmtapi.LoadUI(api.uiDir, mgmtapi.UIOptions{CheckOwner: true}); err != nil {
			log.Error("the web UI is not served; its pages answer 503", "error", err)
			ui = mgmtapi.UnavailableUI()
		}
	}
	cfg := mgmtapi.Config{Authn: token, File: source, Inventory: inv, Log: l, Acceptance: server.Acceptance, UI: ui, AllowedHosts: allowed, TrustedProxies: proxies}
	if host.historyDir != "" {
		cfg.Host = runner
	}
	// Its own sink, not the log: a log level must not switch it off.
	lines := mgmtapi.NewJSONLines(os.Stdout)
	if cfg.Host != nil {
		cfg.Audit = lines
	}
	switch {
	case host.accountDSN != "":
		// Accounts in PostgreSQL, with a copy of every audit record there
		// for the UI to read back; standard output stays the record.
		dbCfg, err := readDSN(host.accountDSN, "the account database")
		if err != nil {
			return err
		}
		password, err := firstPassword(host.adminPassword)
		if err != nil {
			return err
		}
		auditLog := mgmtapi.NewAuditLog(lines, host.auditRetention, mgmtapi.DefaultAuditLimits, l.WithName("audit"))
		if host.retentionFile != "" {
			auditLog.SetRetentionSource(auditRetentionSource(log, host.retentionFile))
		}
		go func() { _ = auditLog.Run(ctx) }()
		deferred := &accounts.Deferred{}
		cfg.Accounts, cfg.Audit, cfg.AuditLog = deferred, auditLog, auditLog
		if cfg.Host != nil {
			// API tokens, made in the console, beside the static token file.
			cfg.Authn = mgmtapi.NewHostAuthn(token, deferred, l.WithName("api-tokens"))
		}
		key, keyProblem := loadTOTPKey(host.totpKeyFile, "-totp-key-file")
		cfg.TOTPProblem = keyProblem
		var holder *loginsec.Holder
		if host.loginSecurityFile != "" {
			holder = &loginsec.Holder{Store: loginSecurityStore(host.loginSecurityFile), Log: l.WithName("login-security"),
				TOTPAvailable: func() bool { return key != nil }}
			// Read in the background: until what is stored is known,
			// signing in and setting passwords answer 503 and the rest,
			// xDS first, is served (reviews H-A, H-1).
			go holder.Run(ctx)
			cfg.LoginSecurity = holder
		}
		go openAccounts(ctx, l, dbCfg, password, stateMarker{host.stateFile}, deferred, auditLog, func(pg *accounts.PG) {
			if holder != nil {
				pg.UseLimits(holder)
			}
			pg.UseTOTPKey(key)
		})
	case ui != nil:
		// The UI's one account, operator, signs in with the API's token;
		// its sessions are in memory.
		cfg.Accounts = accounts.NewSingle("operator", func(ctx context.Context, password string) bool {
			_, err := token.Authenticate(ctx, password)
			return err == nil
		})
	}
	if cfg.Host != nil {
		cfg.Certificates = certificateSource(api.cert, host.xdsCert, runner)
		if host.look != nil {
			cfg.Appearance = host.look
			cfg.AppearanceLeftOut = runner.LookLeftOut
		}
		if r := host.retentionStore(); r != nil {
			cfg.Retention = r
		}
		if host.accessLog != nil {
			cfg.AccessLog = host.accessLog
			if store := host.accessLogSettingsStore(); store != nil {
				cfg.AccessLogSettings = store
			}
		}
		if host.traffic != nil {
			cfg.TrafficSwitch, cfg.TrafficOn, cfg.TrafficBlocked = host.traffic, runner.TrafficInEffect, host.trafficBlocked
		}
		if host.geoipDir != "" {
			cfg.GeoIP = &geoip.Store{Dir: host.geoipDir}
		}
		if cfg.Alerting, err = host.setupAlerting(ctx, l, runner, cfg.Certificates); err != nil {
			return err
		}
	}
	if host.eventStoreDSN != "" {
		dbCfg, err := readDSN(host.eventStoreDSN, "the event store")
		if err != nil {
			return err
		}
		reader, err := eventstore.OpenReader(ctx, dbCfg)
		if err != nil {
			return err
		}
		cfg.Events, cfg.EventStatus, cfg.Traffic = reader, reader, reader
		if cfg.AccessLog != nil {
			cfg.AccessLogDecisions = reader
		}
		if a := cfg.Alerting; a != nil {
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
	h, err := mgmtapi.Handler(cfg)
	if err != nil {
		return err
	}
	lis, err := mgmtapi.ListenLoopback(api.addr)
	if err != nil {
		return err
	}
	go func() {
		if err := mgmtapi.ServeListener(ctx, lis, api.cert, api.key, h, l); err != nil {
			log.Error("the management API stopped", "error", err)
			os.Exit(1)
		}
	}()
	log.Info("serving the management API", "address", api.addr, "tls", api.cert != "")
	return nil
}

// parsePrefixes reads -api-trusted-proxies, as the Kubernetes control plane
// reads its own.
func parsePrefixes(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR such as 127.0.0.1/32", f)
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
