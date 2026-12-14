package render

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

var statsSample = Stats{Port: 19001, AdminSocket: "/run/mxwaf/admin/admin.sock"}

func TestADSStats(t *testing.T) {
	a := adsSample()
	st := statsSample
	a.Stats = &st
	files, err := ADSBootstrap(a)
	if err != nil {
		t.Fatal(err)
	}
	b := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(files.Bootstrap, b); err != nil {
		t.Fatal(err)
	}
	checkStats(t, b)
}

// checkStats holds the admin interface to a private socket and the stats
// listener to the one request.
func checkStats(t *testing.T, b *bootstrapv3.Bootstrap) {
	t.Helper()
	pipe := b.GetAdmin().GetAddress().GetPipe()
	if pipe.GetPath() != statsSample.AdminSocket || pipe.GetMode() != 0o600 || b.GetAdmin().GetAddress().GetSocketAddress() != nil {
		t.Fatalf("admin %v", b.GetAdmin())
	}
	var vh *routev3.VirtualHost
	for _, l := range b.StaticResources.Listeners {
		if l.Name != statsListenerName {
			continue
		}
		if l.Address.GetSocketAddress().GetPortValue() != statsSample.Port {
			t.Errorf("port %v", l.Address)
		}
		if len(l.FilterChains) != 1 || len(l.FilterChains[0].Filters) != 2 {
			t.Fatal("filter chains")
		}
		// Its own connection limit, outside the gateway's.
		if !l.IgnoreGlobalConnLimit || l.FilterChains[0].Filters[0].Name != "envoy.filters.network.connection_limit" {
			t.Errorf("connection limits: %v %v", l.IgnoreGlobalConnLimit, l.FilterChains[0].Filters[0].Name)
		}
		hcm := &hcmv3.HttpConnectionManager{}
		if err := l.FilterChains[0].Filters[1].GetTypedConfig().UnmarshalTo(hcm); err != nil {
			t.Fatal(err)
		}
		if hcm.CodecType != hcmv3.HttpConnectionManager_HTTP1 {
			t.Errorf("codec %v", hcm.CodecType)
		}
		// Router only: no WAF on scrapes.
		if len(hcm.HttpFilters) != 1 || hcm.HttpFilters[0].Name != "envoy.filters.http.router" {
			t.Errorf("filters %v", hcm.HttpFilters)
		}
		vh = hcm.GetRouteConfig().GetVirtualHosts()[0]
	}
	if vh == nil {
		t.Fatal("no stats listener")
	}
	methods := map[string]bool{}
	for _, r := range vh.Routes {
		if r.GetRoute() == nil {
			if r.GetDirectResponse().GetStatus() != 404 || r.Match.GetPrefix() != "/" {
				t.Errorf("fallback %v", r)
			}
			continue
		}
		if r.GetRoute().GetCluster() != adminClusterName || r.Match.GetPath() != StatsPath {
			t.Errorf("route %v", r)
		}
		exact := map[string]string{}
		for _, h := range r.Match.Headers {
			exact[h.Name] = h.GetStringMatch().GetExact()
		}
		if exact[":path"] != StatsPath {
			t.Errorf("the query string is not refused: %v", r.Match.Headers)
		}
		methods[exact[":method"]] = true
	}
	if len(methods) != 2 || !methods["GET"] || !methods["HEAD"] {
		t.Errorf("methods %v", methods)
	}
	if last := vh.Routes[len(vh.Routes)-1]; last.GetDirectResponse() == nil {
		t.Error("the fallback is not last")
	}
	var found bool
	for _, c := range b.StaticResources.Clusters {
		if c.Name == adminClusterName {
			found = true
			if th := c.GetCircuitBreakers().GetThresholds(); len(th) != 1 || th[0].GetMaxRequests().GetValue() != 1 {
				t.Errorf("admin concurrency %v", th)
			}
			ep := c.LoadAssignment.Endpoints[0].LbEndpoints[0].GetEndpoint().GetAddress()
			if ep.GetPipe().GetPath() != statsSample.AdminSocket {
				t.Errorf("admin cluster %v", ep)
			}
		}
	}
	if !found {
		t.Error("no admin cluster")
	}
}

func TestFileStats(t *testing.T) {
	snap := fileSnapshot(t, 8080)
	st := statsSample
	out, err := Bootstrap(snap, DefaultMaxConnections, &st)
	if err != nil {
		t.Fatal(err)
	}
	b := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(out, b); err != nil {
		t.Fatal(err)
	}
	checkStats(t, b)
	if len(snap.Resources.Listeners) != 1 {
		t.Error("the snapshot was modified")
	}
	// A Gateway listener on the stats port is refused here rather than at
	// Envoy's start.
	if _, err := Bootstrap(fileSnapshot(t, 19001), DefaultMaxConnections, &st); err == nil {
		t.Error("a port clash was accepted")
	}
}

func TestStatsValidation(t *testing.T) {
	for _, st := range []Stats{
		{Port: 0, AdminSocket: "/run/a.sock"},
		{Port: 70000, AdminSocket: "/run/a.sock"},
		{Port: 19001},
		{Port: 19001, AdminSocket: "run/a.sock"},
		{Port: 19001, AdminSocket: "/run/../a.sock"},
		{Port: 19001, AdminSocket: "/run/a b.sock"},
		{Port: 19001, AdminSocket: "/" + strings.Repeat("a", maxSocketPath)},
	} {
		a := adsSample()
		a.Stats = &st
		if _, err := ADSBootstrap(a); !errors.Is(err, ErrADS) {
			t.Errorf("%+v: %v", st, err)
		}
	}
}

func fileSnapshot(t *testing.T, port int) *snapshot.Snapshot {
	t.Helper()
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":` + strconv.Itoa(port) + `,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Build(snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf"}}))
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// The readiness probe asks the admin interface over its socket: with
// AdminSocket alone there is the admin interface and no listener at all.
func TestADSAdminSocketOnly(t *testing.T) {
	a := adsSample()
	a.AdminSocket = statsSample.AdminSocket
	files, err := ADSBootstrap(a)
	if err != nil {
		t.Fatal(err)
	}
	b := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(files.Bootstrap, b); err != nil {
		t.Fatal(err)
	}
	pipe := b.GetAdmin().GetAddress().GetPipe()
	if pipe.GetPath() != statsSample.AdminSocket || pipe.GetMode() != 0o600 || len(b.StaticResources.Listeners) != 0 {
		t.Errorf("admin %v, listeners %d", b.GetAdmin(), len(b.StaticResources.Listeners))
	}
	// With stats too: one admin interface, one listener, the stats one.
	st := statsSample
	a.Stats = &st
	files, err = ADSBootstrap(a)
	if err != nil {
		t.Fatal(err)
	}
	b = &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(files.Bootstrap, b); err != nil {
		t.Fatal(err)
	}
	checkStats(t, b)
	if len(b.StaticResources.Listeners) != 1 {
		t.Errorf("%d listeners", len(b.StaticResources.Listeners))
	}
	for name, sock := range map[string]string{"another socket": "/run/other/admin.sock", "relative": "admin.sock", "blank": "/run/a b.sock"} {
		a := adsSample()
		st := statsSample
		a.Stats, a.AdminSocket = &st, sock
		if _, err := ADSBootstrap(a); !errors.Is(err, ErrADS) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The statistics left out are detail counted elsewhere too; everything the
// documents, alerts and dashboards name stays. Names as Envoy makes them,
// before tag extraction.
func TestStatsTrimmed(t *testing.T) {
	var res []*regexp.Regexp
	for _, re := range trimmedStats {
		res = append(res, regexp.MustCompile(re))
	}
	dropped := func(name string) bool {
		return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(name) })
	}
	for _, name := range []string{
		"dynamicmodulescustom.mxwaf_decisions",
		"dynamicmodulescustom.mxwaf_uninspected",
		"dynamicmodulescustom.mxwaf_events_dropped",
		"dynamicmodulescustom.mxwaf_behavior",
		"dynamicmodulescustom.mxwaf_behavior_challenge",
		"http.edge_https.downstream_rq_2xx",
		"http.edge_https.downstream_rq_time",
		"http.edge_https.rbac.denied",
		"cluster.mxwaf-system_edge__shop_web_80.upstream_rq_200",
		"cluster.mxwaf-system_edge__shop_web_80.upstream_rq_time",
		"cluster.mxwaf-system_edge__shop_web_80.health_check.healthy",
		"cluster.mxwaf-system_edge__shop_web_80.lb_healthy_panic",
		"cluster.mxwaf-system_edge__shop_web_80.outlier_detection.ejections_active",
		"listener.0.0.0.0_8443.ssl.fail_verify_no_cert",
		"listener.0.0.0.0_8443.ssl.handshake",
		"listener.0.0.0.0_8443.downstream_cx_total",
		"listener.[__]_8443.downstream_cx_active",
		"tcp.l4.edge.shop_db_tcp.downstream_cx_total",
		"mxwaf_proxy_protocol.rbac.denied",
		"connection_limit.mxwaf_stats.limited_connections",
		"server.live",
		"overload.envoy.overload_actions.stop_accepting_requests.active",
	} {
		if dropped(name) {
			t.Errorf("%s is left out", name)
		}
	}
	for _, name := range []string{
		"vhost.edge_https_shop.vcluster.other.upstream_rq_total",
		"listener.0.0.0.0_8443.http.edge_https.downstream_rq_2xx",
		"listener.[__]_8080.http.edge_http.downstream_rq_completed",
		"listener.0.0.0.0_8443.worker_1.downstream_cx_active",
		"listener.admin.http.admin.downstream_rq_2xx",
	} {
		if !dropped(name) {
			t.Errorf("%s is kept", name)
		}
	}
	// Both kinds of bootstrap carry it.
	ads, err := ADSBootstrap(adsSample())
	if err != nil {
		t.Fatal(err)
	}
	file, err := Bootstrap(fileSnapshot(t, 8080), DefaultMaxConnections, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range [][]byte{ads.Bootstrap, file} {
		b := &bootstrapv3.Bootstrap{}
		if err := protojson.Unmarshal(out, b); err != nil {
			t.Fatal(err)
		}
		if got := len(b.GetStatsConfig().GetStatsMatcher().GetExclusionList().GetPatterns()); got != len(trimmedStats) {
			t.Errorf("%d expressions left out", got)
		}
	}
}
