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
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/net/netutil"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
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
	var rules ruleFlags
	config := flag.String("config", "", "configuration file (JSON); required")
	flag.Var(&rules, "rules", "a rule file or directory the WAF module loads, as PATH or PATH=SHA256 (its path on the proxy, and optionally its digest); repeat for several; any given replaces the defaults as a whole (the gateway image's rule set and mxwaf-defaults.conf), so list the rule set too when adding a file")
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
	flag.StringVar(&api.uiDir, "ui-dir", "", "with -api-bind-address: a directory holding the built web UI, read once at start and served on the API's port, owned by this user or root and writable by nobody else; if it does not qualify the pages answer 503 and the rest runs on; empty serves no UI")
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
	if err := run(log, *config, rules, events, *interval, *allowDegraded, *xdsAddr, *xdsCert, *xdsKey, *xdsClientCA, api); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

type apiFlags struct{ addr, tokenFile, cert, key, uiDir string }

func run(log *slog.Logger, config string, rules []dataplane.RuleFile, events dataplane.Events, interval time.Duration, allowDegraded bool, addr, cert, key, clientCA string, api apiFlags) error {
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
	}
	// The first read decides whether to start at all: a control plane that
	// starts on a broken file would serve proxies nothing.
	if err := runner.Sync(ctx); err != nil {
		return fmt.Errorf("the configuration file is not usable: %w", err)
	}

	if api.addr != "" {
		if err := startAPI(ctx, log, runner, server, api); err != nil {
			return fmt.Errorf("the management API: %w", err)
		}
	}

	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	g := server.GRPCServer(ctx, tlsConfig)
	go func() {
		<-ctx.Done()
		xds.Stop(g)
	}()
	go runner.Run(ctx)
	log.Info("serving xDS", "address", lis.Addr().String(), "config", config)
	return g.Serve(netutil.LimitListener(lis, xds.MaxConnections))
}

// startAPI serves the read-only API over what the runner has in effect.
// Failing to serve stops the control plane: an API that was asked for and
// silently is not there would be mistaken for one that is.
func startAPI(ctx context.Context, log *slog.Logger, runner *filemode.Runner, server *xds.Server, api apiFlags) error {
	if api.tokenFile == "" {
		return fmt.Errorf("-api-bind-address needs -api-token-file")
	}
	if (api.cert == "") != (api.key == "") {
		return fmt.Errorf("-api-cert and -api-key go together")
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
	// The UI's one account, operator, signs in with the API's token; its
	// sessions are in memory. Without a UI there is nothing to sign into.
	var signIn accounts.Store
	if ui != nil {
		signIn = accounts.NewSingle("operator", func(ctx context.Context, password string) bool {
			_, err := token.Authenticate(ctx, password)
			return err == nil
		})
	}
	h, err := mgmtapi.Handler(mgmtapi.Config{Authn: token, File: source, Inventory: inv, Log: l,
		Acceptance: server.Acceptance, UI: ui, Accounts: signIn})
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
