// Command mxwaf-render turns a configuration file into an Envoy bootstrap
// configuration on standard output. It reads one file and writes nothing
// else; it does not contact anything.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
	"github.com/matrixplusio/mxwaf/controlplane/render"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
	"github.com/matrixplusio/mxwaf/controlplane/version"
)

type ruleFlags []dataplane.RuleFile

func (f *ruleFlags) String() string { return fmt.Sprint(*f) }

func (f *ruleFlags) Set(v string) error {
	path, digest, withDigest := strings.Cut(v, "=")
	if withDigest && digest == "" {
		return fmt.Errorf("%q: the digest after = is empty; leave out = to load without one", v)
	}
	*f = append(*f, dataplane.RuleFile{Path: path, SHA256: digest})
	return nil
}

func main() {
	var rules ruleFlags
	config := flag.String("config", "", "configuration file (JSON)")
	flag.StringVar(&openapiPreflight, "openapi-preflight", "", "the mxwaf-rules tool, to check interface definitions with the module's own code; without it only the plainest mistakes are caught")
	digest := flag.String("digest", "", "print the digest of a local rule file or directory, by the WAF module's rule, and exit")
	var ads render.ADS
	var adsPort uint
	flag.StringVar(&ads.Gateway, "ads-gateway", "", "write the bootstrap of a proxy that takes its configuration from the control plane, for this gateway (namespace.name), and exit")
	flag.StringVar(&ads.NodeID, "ads-node", "", "with -ads-gateway: this proxy's id")
	flag.StringVar(&ads.Host, "ads-host", "", "with -ads-gateway: the control plane's xDS host, also the name its certificate carries")
	flag.Func("ads-address", "with -ads-gateway: the IP the control plane's xDS service is reached at, instead of resolving -ads-host, which then names the server for TLS alone (on a host: 127.0.0.1)", func(v string) error {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return err
		}
		ads.Address = addr
		return nil
	})
	flag.UintVar(&adsPort, "ads-port", 18000, "with -ads-gateway: the control plane's xDS port")
	flag.StringVar(&ads.CertFile, "ads-cert", "", "with -ads-gateway: the proxy's client certificate, as a path inside its container")
	flag.StringVar(&ads.KeyFile, "ads-key", "", "with -ads-gateway: the proxy's client key, as a path inside its container")
	flag.StringVar(&ads.CAFile, "ads-ca", "", "with -ads-gateway: the CA of the control plane's certificate, as a path inside the proxy's container")
	memoryGuard := flag.Bool("memory-guard", false, "with an ADS bootstrap, near the container's memory limit the proxy answers new requests 503 rather than be killed for memory; needs -memory-limit")
	flag.Uint64Var(&ads.MemoryLimit, "memory-limit", 0, "with -memory-guard: the proxy container's memory limit in bytes")
	flag.Int64Var(&ads.MaxConnections, "max-connections", render.DefaultMaxConnections, "the most client connections one proxy holds at once; new ones beyond it are refused")
	allowDegraded := flag.Bool("allow-degraded", false, "write the configuration even when some routes are not as configured (degraded, pinned or unavailable); without it that is an error")
	gateway := flag.String("gateway", "", "gateway to render; may be left out when the file has only one")
	flag.Var(&rules, "rules", "a rule file or directory as PATH or PATH=SHA256, PATH being where the gateway finds it; repeat for several; any given replaces the defaults as a whole (the gateway image's rule set, mxwaf-setup.conf and mxwaf-defaults.conf), so list the rule set too when adding a file")
	ruleInventory := flag.String("rule-inventory", "", "the rule inventory (mxwaf-rules inventory) of exactly the rule files loaded; with it, rule exclusions are judged by what each rule does, without it by rule id ranges")
	var stats render.Stats
	var statsPort uint
	flag.UintVar(&statsPort, "stats-port", 0, "expose the proxy's statistics in Prometheus format on this port, at "+render.StatsPath+" only; 0 leaves them off. Needs -admin-socket")
	flag.StringVar(&stats.AdminSocket, "admin-socket", "", "the unix socket of the proxy's admin interface, in a directory of the proxy's container that no other container shares: with -stats-port, behind the stats listener; with -ads-gateway alone, for the readiness probe mxwaf-probe, with no listener in front of it")
	out := flag.String("o", "", "with -ads-gateway, required: the bootstrap file to write, as the proxy will find it; the two secret files it refers to are written beside it")
	var events dataplane.Events
	flag.StringVar(&events.Log, "event-log", dataplane.DefaultEventLog, "where the gateways' WAF module writes decision events: stdout, an absolute path inside the gateway container, or unix: and the path of a datagram socket there (docs/design/events.md); empty writes none, leaving passes as counts only")
	flag.BoolVar(&events.Clean, "event-clean", false, "also write decisions with nothing to say, and what the route or the protocol leaves uninspected; these are otherwise counts only")
	flag.StringVar(&events.Detail, "event-detail", "", "ids (the default) or full; full quotes request content, credentials included, into the events")
	challengeService := flag.String("challenge-service", "", "the challenge service as host:port, routed to at /.mxwaf/challenge on every virtual host of a gateway that can challenge (keys, and a route with the behaviour layer on); empty for none")
	challengeTLS := flag.Bool("challenge-tls", false, "with -challenge-service: reach it over mutual TLS, presenting the client certificate and trusting the CA (for its host name alone) of the secret files in -challenge-tls-dir, which an ADS bootstrap writes; a static bootstrap needs them put there")
	challengeDir := flag.String("challenge-tls-dir", "/etc/mxwaf/bootstrap", "with -challenge-tls: where the proxy's bootstrap secret files are, inside its container (an ADS bootstrap writes them beside itself, in -o's directory)")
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
	if events.Detail == "full" {
		fmt.Fprintln(os.Stderr, "warning: -event-detail=full writes request content, credentials included, into the event log")
	}
	var statsOpt *render.Stats
	switch {
	case statsPort > 0:
		stats.Port = uint32(min(statsPort, 1<<32-1))
		statsOpt = &stats
	case stats.AdminSocket != "" && ads.Gateway == "":
		fmt.Fprintln(os.Stderr, "mxwaf-render: -admin-socket is used only with -stats-port or -ads-gateway")
		os.Exit(2)
	}
	ads.Stats = statsOpt
	ads.AdminSocket = stats.AdminSocket
	var challenge *snapshot.ChallengeService
	if *challengeService != "" {
		host, port, err := net.SplitHostPort(*challengeService)
		n, perr := strconv.ParseUint(port, 10, 16)
		if err != nil || perr != nil || host == "" || n == 0 {
			fmt.Fprintln(os.Stderr, "mxwaf-render: -challenge-service is host:port")
			os.Exit(2)
		}
		challenge = &snapshot.ChallengeService{Host: host, Port: uint32(n)}
		if *challengeTLS {
			if net.ParseIP(host) != nil || !filepath.IsAbs(*challengeDir) {
				fmt.Fprintln(os.Stderr, "mxwaf-render: -challenge-tls needs -challenge-service with a host name, not an address, and -challenge-tls-dir an absolute path")
				os.Exit(2)
			}
			challenge.TLS = render.ChallengeTLS(host, *challengeDir)
		}
	}
	if *memoryGuard != (ads.MemoryLimit > 0) {
		fmt.Fprintln(os.Stderr, "mxwaf-render: -memory-guard and -memory-limit go together")
		os.Exit(2)
	}
	if ads.Gateway != "" {
		if err := writeADS(ads, adsPort, *out); err != nil {
			fmt.Fprintln(os.Stderr, "mxwaf-render:", err)
			os.Exit(1)
		}
		return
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
	if *digest != "" {
		d, err := dataplane.RulesDigest(*digest)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mxwaf-render:", err)
			os.Exit(1)
		}
		fmt.Println(d)
		return
	}
	if err := run(*config, *gateway, rules, events, challenge, *allowDegraded, ads.MaxConnections, statsOpt); err != nil {
		fmt.Fprintln(os.Stderr, "mxwaf-render:", err)
		os.Exit(1)
	}
}

// openapiPreflight is the -openapi-preflight flag.
var openapiPreflight string

func run(config, gateway string, rules []dataplane.RuleFile, events dataplane.Events, challenge *snapshot.ChallengeService, allowDegraded bool, maxConnections int64, stats *render.Stats) error {
	if config == "" {
		return fmt.Errorf("-config is required")
	}
	if len(rules) == 0 {
		rules = dataplane.DefaultRules
	}

	f, err := os.Open(config)
	if err != nil {
		return err
	}
	defer f.Close()
	// One byte past the limit, so that an oversized file is refused by the
	// parser rather than silently cut.
	data, err := io.ReadAll(io.LimitReader(f, fileconfig.MaxSize+1))
	if err != nil {
		return err
	}
	gws, err := fileconfig.Parse(data)
	if err != nil {
		return err
	}
	var chosen *fileconfig.Gateway
	for i := range gws {
		if gws[i].Model.Name == gateway || gateway == "" && len(gws) == 1 {
			chosen = &gws[i]
		}
	}
	if chosen == nil {
		return fmt.Errorf("no gateway %q in the file (it has %d; use -gateway)", gateway, len(gws))
	}
	// The bootstrap refers to the certificate files, which the proxy reads
	// itself. They are read here only to check them now rather than at the
	// proxy's start.
	check := *chosen
	if err := fileconfig.LoadSecrets(&check); err != nil {
		return err
	}
	var checker *preflight.Checker
	if openapiPreflight != "" {
		checker = preflight.New(openapiPreflight, "")
	} else if len(chosen.Definitions) > 0 {
		fmt.Fprintln(os.Stderr, "mxwaf-render: no -openapi-preflight: interface definitions get only the minimal check")
	}
	for _, path := range fileconfig.ReadDefinitions(context.Background(), chosen, nil, checker) {
		fmt.Fprintf(os.Stderr, "mxwaf-render: interface definition %s is not readable here; its content is not pinned\n", path)
	}
	chosen.Model.StaticSecrets = true
	in := snapshot.FromFile(*chosen, rules)
	in.Events = events
	// One operator wrote the whole file: there are no tenants to keep apart.
	in.NamespaceWAFQuota = snapshot.MaxGatewayWAFText
	in.Challenge = challenge
	snap, err := snapshot.Build(in)
	if err != nil {
		return err
	}
	// A pipeline looks at the exit status, not at what is written to stderr:
	// a route that is not as configured must fail the run unless allowed.
	notApplied := 0
	for _, name := range slices.Sorted(maps.Keys(snap.Routes)) {
		for _, note := range snap.Routes[name].Notes {
			fmt.Fprintf(os.Stderr, "mxwaf-render: route %s: %s\n", name, note)
		}
		if r := snap.Routes[name]; r.State != snapshot.Applied {
			notApplied++
			fmt.Fprintf(os.Stderr, "mxwaf-render: route %s is %s: %s\n", name, r.State, strings.Join(r.Reasons, "; "))
		}
	}
	// Without its routes the challenge path falls through to the site's
	// own routes: as much a route not as configured as any other.
	if snap.ChallengeProblem != "" {
		notApplied++
		fmt.Fprintf(os.Stderr, "mxwaf-render: challenge routes: %s\n", snap.ChallengeProblem)
	}
	if notApplied > 0 && !allowDegraded {
		return fmt.Errorf("%d routes are not as configured (see above); -allow-degraded writes the configuration anyway", notApplied)
	}
	out, err := render.Bootstrap(snap, maxConnections, stats)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(out, '\n'))
	return err
}

// writeADS writes a proxy's bootstrap to path and its two secret files
// beside it, where the bootstrap expects them. The files are readable by
// others: a proxy may run as a different user from the one that wrote them,
// and they hold no secrets, only the paths of the files that do.
func writeADS(ads render.ADS, port uint, path string) error {
	if path == "" {
		return fmt.Errorf("-o is required with -ads-gateway: the bootstrap comes with two files beside it")
	}
	ads.Port = uint32(min(port, 1<<32-1))
	ads.Dir = filepath.Dir(path)
	files, err := render.ADSBootstrap(ads)
	if err != nil {
		return err
	}
	// The bootstrap last: a failure part way leaves no bootstrap to start
	// with, rather than one whose secret files are missing.
	for _, f := range []struct {
		name string
		data []byte
	}{
		{filepath.Join(ads.Dir, render.CertSDSFile), files.CertSDS},
		{filepath.Join(ads.Dir, render.CASDSFile), files.CASDS},
		{filepath.Join(ads.Dir, render.TrustSDSFile), files.TrustSDS},
		{path, files.Bootstrap},
	} {
		if err := os.WriteFile(f.name, append(f.data, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}
