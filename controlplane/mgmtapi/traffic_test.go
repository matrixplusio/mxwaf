package mgmtapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

type fakeTraffic struct {
	state    eventstore.TrafficState
	counters []eventstore.TimedCounters
	rows     []eventstore.TrafficRow
	presence []traffic.Presence
	rates    []traffic.RateRow
	scopes   []traffic.Scope
	ranges   [][2]time.Time
	hourly   []bool
}

func (f *fakeTraffic) TrafficState(context.Context) (eventstore.TrafficState, error) {
	return f.state, nil
}

func (f *fakeTraffic) TrafficCounters(_ context.Context, sc traffic.Scope, hourly bool, from, to time.Time) ([]eventstore.TimedCounters, error) {
	if !from.Before(to) {
		return nil, nil
	}
	f.scopes, f.ranges, f.hourly = append(f.scopes, sc), append(f.ranges, [2]time.Time{from, to}), append(f.hourly, hourly)
	var out []eventstore.TimedCounters
	for _, c := range f.counters {
		if !c.Time.Before(from) && c.Time.Before(to) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeTraffic) TrafficRows(_ context.Context, sc traffic.Scope, hourly bool, from, to time.Time, _ eventstore.Want, fn func(eventstore.TrafficRow) error) error {
	if !from.Before(to) {
		return nil
	}
	f.scopes = append(f.scopes, sc)
	for _, r := range f.rows {
		if !r.Time.Before(from) && r.Time.Before(to) && sc.Matches(r.Gateway, r.Namespace, r.Route, r.Time) {
			if err := fn(r); err != nil {
				return err
			}
		}
	}
	return nil
}

func (f *fakeTraffic) TrafficPresence(context.Context, []string, bool, time.Time, time.Time) ([]traffic.Presence, error) {
	return f.presence, nil
}

func (f *fakeTraffic) TrafficRates(context.Context, []string, bool, time.Time) ([]traffic.RateRow, error) {
	return f.rates, nil
}

func (f *fakeTraffic) Attackers(_ context.Context, sc traffic.Scope, _, _ time.Time, _ int) ([]eventstore.Attacker, error) {
	f.scopes = append(f.scopes, sc)
	return []eventstore.Attacker{{Address: "198.51.100.7", Events: 3, LastSeen: time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC),
		Region: map[string]string{"country": "US", "subdivision": "<script>"}}}, nil
}

var (
	carolAccount = User{Name: "carol-account", account: &accounts.Account{Name: "carol", Role: accounts.Viewer, Namespaces: []string{"shop"}}}
	rootAccount  = User{Name: "root-account", account: &accounts.Account{Name: "root", Role: accounts.Admin, AllNamespaces: true}}
)

func trafficServer(t *testing.T, authz fakeAuthz, tr TrafficQuerier) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{v1alpha1.AddToScheme, gatewayv1.Install, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge", CreationTimestamp: edgeMade}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "gw"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other"}},
	}
	snaps := fakeSnapshots{
		controller.SnapshotKey("infra", "edge"): {Gateway: "infra.edge", Attachments: []policy.Attachment{{Route: ref("shop", "web")}}},
		controller.SnapshotKey("team", "gw"):    {Gateway: "team.gw", Attachments: []policy.Attachment{{Route: ref("other", "x")}}},
	}
	return mustHandler(t, Config{Authn: fakeAuthn{"alice-token": alice, "bob-token": bob, "carol-token": carolAccount, "root-token": rootAccount},
		Authz: authz, Reader: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Snapshots: snaps,
		Traffic: tr, TrafficEnabled: true, Log: logr.Discard()})
}

// When infra/edge was made: its view starts there.
var edgeMade = metav1.NewTime(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC))

const (
	aliceGone     = "alice get gateways/events team old"
	aliceShop     = "alice list httproutes shop "
	aliceCluster  = "alice list wafpolicies  "
	aliceRoutesCl = "alice list httproutes  "
	aliceGateway  = "alice get gateways/events infra edge"
)

func TestTrafficViewsAreAuthorised(t *testing.T) {
	ft := &fakeTraffic{}
	for name, c := range map[string]struct {
		authz       fakeAuthz
		token, path string
		want        int
	}{
		"tenant":                {fakeAuthz{aliceShop: true}, "alice-token", "summary?namespaces=shop", 200},
		"no token":              {fakeAuthz{aliceShop: true}, "", "summary?namespaces=shop", 401},
		"other namespace":       {fakeAuthz{aliceShop: true}, "alice-token", "summary?namespaces=other", 403},
		"one of two":            {fakeAuthz{aliceShop: true}, "alice-token", "summary?namespaces=shop,other", 403},
		"tenant on platform":    {fakeAuthz{aliceShop: true}, "alice-token", "summary?platform=true", 403},
		"global administrator":  {fakeAuthz{aliceCluster: true}, "alice-token", "summary?platform=true", 200},
		"gateway reader":        {fakeAuthz{aliceGateway: true}, "alice-token", "summary?gateway=infra/edge", 200},
		"another gateway":       {fakeAuthz{aliceGateway: true}, "alice-token", "summary?gateway=team/gw", 403},
		"account in namespace":  {nil, "carol-token", "summary?namespaces=shop", 200},
		"account out of it":     {nil, "carol-token", "summary?namespaces=other", 403},
		"account on platform":   {nil, "carol-token", "summary?platform=true", 403},
		"account on a gateway":  {nil, "carol-token", "summary?gateway=infra/edge", 403},
		"all-namespace account": {nil, "root-token", "summary?platform=true", 200},
		"attackers needs both":  {fakeAuthz{aliceCluster: true}, "alice-token", "attackers?platform=true", 403},
		"attackers with both":   {fakeAuthz{aliceCluster: true, aliceRoutesCl: true}, "alice-token", "attackers?platform=true", 200},
		"attackers by account":  {nil, "root-token", "attackers?platform=true", 200},
		"attackers tenant":      {fakeAuthz{aliceShop: true}, "alice-token", "attackers?namespaces=shop", 200},
	} {
		h := trafficServer(t, c.authz, ft)
		if w := call(h, "GET", "/api/v1/traffic/"+c.path, c.token); w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
		}
	}
	h := trafficServer(t, fakeAuthz{aliceShop: true}, ft)
	w := call(h, "GET", "/api/v1/traffic/summary?namespaces=shop,other,ghost", "alice-token")
	var p struct{ Problems []string }
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	if w.Code != 403 || len(p.Problems) != 2 || p.Problems[0] != "may not read namespace other" || p.Problems[1] != "may not read namespace ghost" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// A tenant sees its namespace's rows only from the gateways serving it now.
func TestTrafficTenantScope(t *testing.T) {
	ft := &fakeTraffic{}
	h := trafficServer(t, fakeAuthz{aliceShop: true}, ft)
	if w := call(h, "GET", "/api/v1/traffic/summary?namespaces=shop&routes=shop/web", "alice-token"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	sc := ft.scopes[0]
	if sc.All || len(sc.Gateways) != 0 || len(sc.Pairs) != 1 || sc.Pairs[0].Gateway != "infra.edge" || sc.Pairs[0].Namespace != "shop" || len(sc.Routes) != 1 {
		t.Errorf("%+v", sc)
	}
	ft.scopes = nil
	h = trafficServer(t, fakeAuthz{aliceGateway: true}, ft)
	if w := call(h, "GET", "/api/v1/traffic/summary?gateway=infra/edge", "alice-token"); w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	if sc := ft.scopes[0]; len(sc.Gateways) != 1 || sc.Gateways[0] != "infra.edge" || sc.All || !sc.GatewaySince.Equal(edgeMade.Time) {
		t.Errorf("%+v", sc)
	}
}

// A Gateway that is gone is not read by its names: whoever holds them now,
// in a namespace made again, may hold the permission but not its rows, nor
// the addresses of its attackers.
func TestTrafficGatewayViewOfAGatewayGone(t *testing.T) {
	ft := &fakeTraffic{}
	h := trafficServer(t, fakeAuthz{aliceGone: true}, ft)
	for _, path := range []string{"summary?gateway=team/old", "attackers?gateway=team/old"} {
		if w := call(h, "GET", "/api/v1/traffic/"+path, "alice-token"); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if len(ft.scopes) != 0 {
		t.Errorf("the store was asked: %+v", ft.scopes)
	}
}

func TestTrafficParameters(t *testing.T) {
	h := trafficServer(t, fakeAuthz{aliceShop: true}, &fakeTraffic{})
	now := time.Now().UTC().Truncate(time.Minute)
	ts := func(t time.Time) string { return url.QueryEscape(t.Format(time.RFC3339)) }
	for name, q := range map[string]string{
		"no view":            "summary",
		"two views":          "summary?namespaces=shop&platform=true",
		"platform false":     "summary?platform=false",
		"bad namespace":      "summary?namespaces=Shop",
		"same twice":         "summary?namespaces=shop,shop",
		"too many":           "summary?namespaces=" + strings.Repeat("a,", 20) + "b",
		"route outside":      "summary?namespaces=shop&routes=other/x",
		"route form":         "summary?namespaces=shop&routes=web",
		"unknown":            "summary?namespaces=shop&gateways=x",
		"repeated":           "summary?namespaces=shop&tz=0&tz=60",
		"seconds":            "summary?namespaces=shop&from=" + ts(now.Add(-time.Hour+time.Second)),
		"reversed":           "summary?namespaces=shop&from=" + ts(now) + "&to=" + ts(now.Add(-time.Hour)),
		"too long":           "summary?namespaces=shop&from=" + ts(now.Add(-32*24*time.Hour)) + "&to=" + ts(now),
		"past retention":     "summary?namespaces=shop&from=" + ts(now.Add(-40*24*time.Hour)) + "&to=" + ts(now.Add(-39*24*time.Hour)),
		"tz":                 "summary?namespaces=shop&tz=900",
		"tz text":            "summary?namespaces=shop&tz=+8",
		"step":               "series?namespaces=shop&step=week&metrics=requests",
		"no metrics":         "series?namespaces=shop&step=hour",
		"metric":             "series?namespaces=shop&step=hour&metrics=cookies",
		"metric twice":       "series?namespaces=shop&step=hour&metrics=requests,requests",
		"nine metrics":       "series?namespaces=shop&step=hour&metrics=requests,pageViews,blocked,recorded,unjudged,waf.3xx,waf.4xx,waf.5xx,bans",
		"visitors by minute": "series?namespaces=shop&step=minute&metrics=visitors",
		"dimension":          "top?namespaces=shop&dimension=cookie",
		"top limit":          "top?namespaces=shop&dimension=os&limit=65",
		"sort":               "paths?namespaces=shop&sort=name",
		"paths limit":        "paths?namespaces=shop&limit=0",
		"kind":               "regions?namespaces=shop&kind=allowed",
		"scope":              "regions?namespaces=shop&scope=country:cn",
		"rate range":         "rate?namespaces=shop&from=" + ts(now.Add(-time.Hour)),
		"rate last":          "rate?namespaces=shop&last=62",
		"rate last small":    "rate?namespaces=shop&last=30",
		"attackers limit":    "attackers?namespaces=shop&limit=101",
	} {
		if w := call(h, "GET", "/api/v1/traffic/"+q, "alice-token"); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// Minutes past their retention fall back to hours and say so; within a
// longer retention, more than 1500 of them are refused.
func TestSeriesMinutesBound(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Minute)
	q := "/api/v1/traffic/series?namespaces=shop&step=minute&metrics=requests&from=" + url.QueryEscape(now.Add(-26*time.Hour).Format(time.RFC3339)) +
		"&to=" + url.QueryEscape(now.Format(time.RFC3339))
	ft := &fakeTraffic{}
	h := trafficServer(t, fakeAuthz{aliceShop: true}, ft)
	if w := call(h, "GET", q, "alice-token"); w.Code != 200 || !strings.Contains(w.Body.String(), `"step":"hour"`) || !strings.Contains(w.Body.String(), incompleteMinutes) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	ft.state = eventstore.TrafficState{Known: true, MinuteRetention: 72 * time.Hour, HourRetention: 31 * 24 * time.Hour}
	if w := call(h, "GET", q, "alice-token"); w.Code != http.StatusBadRequest {
		t.Errorf("%d", w.Code)
	}
}

func TestTrafficWithoutAStore(t *testing.T) {
	h := trafficServer(t, fakeAuthz{aliceShop: true}, nil)
	if w := call(h, "GET", "/api/v1/traffic/summary?namespaces=shop", "alice-token"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("%d", w.Code)
	}
	// Authorisation first: a stranger learns nothing of the setup.
	if w := call(h, "GET", "/api/v1/traffic/summary?namespaces=shop", "bob-token"); w.Code != http.StatusForbidden {
		t.Errorf("%d", w.Code)
	}
	var info map[string]any
	_ = json.Unmarshal(call(h, "GET", "/api/v1/info", "alice-token").Body.Bytes(), &info)
	if tr, _ := info["traffic"].(map[string]any); tr["enabled"] != true || tr["regions"] != false {
		t.Errorf("%v", info)
	}
}

func counters(set map[int]int64) traffic.Counters {
	var c traffic.Counters
	for i, v := range set {
		c[i] = v
	}
	return c
}

func TestTrafficSummaryAnswer(t *testing.T) {
	t.Run("now", func(t *testing.T) { checkTrafficSummary(t, time.Now().UTC().Truncate(time.Minute)) })
	// Its window starting at xx:58, the third minute is the next hour's:
	// the case the test once failed on, a few minutes an hour.
	t.Run("across the hour", func(t *testing.T) {
		checkTrafficSummary(t, time.Now().UTC().Truncate(time.Hour).Add(-time.Hour+28*time.Minute))
	})
}

func checkTrafficSummary(t *testing.T, now time.Time) {
	from, to := now.Add(-30*time.Minute), now.Add(-10*time.Minute)
	ft := &fakeTraffic{
		state: eventstore.TrafficState{Known: true, MinuteRetention: 24 * time.Hour, HourRetention: 31 * 24 * time.Hour},
		counters: []eventstore.TimedCounters{
			{Time: from, C: counters(map[int]int64{traffic.CRequests: 100, traffic.CBlocked: 4, traffic.CUp2xx: 90, traffic.CLatency: 99, traffic.CLatency + 6: 1, traffic.CPartsMissing: 1})},
			{Time: from.Add(time.Minute), C: counters(map[int]int64{traffic.CRequests: 50})},
		},
	}
	// Each minute's bit goes in its own hour's map, as the store keeps them.
	mark := func(at time.Time, folded bool) {
		hour := at.Truncate(time.Hour)
		i := slices.IndexFunc(ft.presence, func(p traffic.Presence) bool { return p.Hour.Equal(hour) })
		if i < 0 {
			ft.presence = append(ft.presence, traffic.Presence{Hour: hour, Gateway: "infra.edge", Instance: "a"})
			i = len(ft.presence) - 1
		}
		ft.presence[i].Bits |= traffic.MinuteBit(at)
		if folded {
			ft.presence[i].Folded |= traffic.MinuteBit(at)
		}
	}
	mark(from, false)
	mark(from.Add(2*time.Minute), true)
	h := trafficServer(t, fakeAuthz{aliceShop: true}, ft)
	q := "/api/v1/traffic/summary?namespaces=shop&tz=480&from=" + url.QueryEscape(from.Format(time.RFC3339)) + "&to=" + url.QueryEscape(to.Format(time.RFC3339))
	w := call(h, "GET", q, "alice-token")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var body struct {
		From       string
		Tz         int
		Requests   int64
		Visitors   struct{ Estimate bool }
		WafLatency struct {
			P50Micros, P99Micros int64
			Overflow             bool
		}
		Coverage struct {
			Expected, Received, PartsMissing int64
			SettledTo                        string
		}
		Incomplete []string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Requests != 150 || !body.Visitors.Estimate || body.WafLatency.P50Micros != 10 || body.WafLatency.P99Micros != 10 || body.Tz != 480 {
		t.Errorf("%s", w.Body)
	}
	// Written in the zone asked for.
	if !strings.HasSuffix(body.From, "+08:00") || !strings.HasSuffix(body.Coverage.SettledTo, "+08:00") {
		t.Errorf("%s", w.Body)
	}
	if body.Coverage.Expected != 3 || body.Coverage.Received != 2 || body.Coverage.PartsMissing != 1 || body.Incomplete == nil {
		t.Errorf("%+v", body.Coverage)
	}
	// A namespace view cannot see the routes folded into the other routes.
	if !slices.Contains(body.Incomplete, incompleteFolded) {
		t.Errorf("%v", body.Incomplete)
	}
	// Within the minute retention: the minute rows, not the hours.
	if ft.hourly[0] || !ft.ranges[0][0].Equal(from) {
		t.Errorf("%v %v", ft.hourly, ft.ranges)
	}
}

func TestPlanCounts(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 30, 0, 0, time.UTC)
	ret := 24 * time.Hour
	if p := planCounts(now.Add(-time.Hour), now, now, ret); !p.hourFrom.IsZero() || !p.minFrom.Equal(now.Add(-time.Hour)) || p.approx {
		t.Errorf("minutes only: %+v", p)
	}
	// Two days back: hours up to the first whole hour of the minute rows.
	from := now.Add(-48*time.Hour - 10*time.Minute)
	p := planCounts(from, now, now, ret)
	if !p.hourFrom.Equal(floorHour(from)) || !p.hourTo.Equal(time.Date(2026, 11, 2, 13, 0, 0, 0, time.UTC)) || !p.minFrom.Equal(p.hourTo) || !p.minTo.Equal(now) || !p.approx {
		t.Errorf("%+v", p)
	}
	// Wholly before, on hours: exact.
	p = planCounts(now.Add(-50*time.Hour).Truncate(time.Hour), now.Add(-49*time.Hour).Truncate(time.Hour), now, ret)
	if !p.minFrom.IsZero() || p.approx {
		t.Errorf("%+v", p)
	}
}

func TestSeriesBuckets(t *testing.T) {
	from := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	if b := seriesBuckets("minute", from, from.Add(10*time.Minute), time.UTC); len(b.Starts) != 10 {
		t.Error(len(b.Starts))
	}
	if b := seriesBuckets("hour", from.Add(30*time.Minute), from.Add(150*time.Minute), time.UTC); len(b.Starts) != 3 || !b.End.Equal(from.Add(3*time.Hour)) {
		t.Error(b)
	}
	// +08:00: days start at 16:00 UTC.
	zone := time.FixedZone("", 480*60)
	b := seriesBuckets("day", from, from.Add(48*time.Hour), zone)
	if len(b.Starts) != 3 || !b.Starts[1].Equal(from.Add(16*time.Hour)) || !b.Starts[2].Equal(from.Add(40*time.Hour)) {
		t.Errorf("%v", b.Starts)
	}
}

func TestTrafficSeriesAnswer(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	from := now.Add(-3 * time.Hour)
	ft := &fakeTraffic{
		state:    eventstore.TrafficState{Known: true, MinuteRetention: 24 * time.Hour, HourRetention: 31 * 24 * time.Hour},
		counters: []eventstore.TimedCounters{{Time: from, C: counters(map[int]int64{traffic.CRequests: 7, traffic.CActionBan: 2})}, {Time: from.Add(2 * time.Hour), C: counters(map[int]int64{traffic.CRequests: 3})}},
		rows: []eventstore.TrafficRow{{Time: from, Gateway: "infra.edge", Namespace: "shop", Route: "web",
			Hour: traffic.Hour{Visitors: traffic.HLL(make([]byte, traffic.HLLRegisters))}}},
	}
	h := trafficServer(t, fakeAuthz{aliceShop: true}, ft)
	w := call(h, "GET", "/api/v1/traffic/series?namespaces=shop&step=hour&metrics=requests,bans,visitors,wafP99&from="+url.QueryEscape(from.Format(time.RFC3339))+"&to="+url.QueryEscape(now.Format(time.RFC3339)), "alice-token")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var body struct {
		Times    []string
		Series   map[string][]int64
		Estimate map[string]bool
		Coverage struct{ Expected []int64 }
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if len(body.Times) != 3 || body.Series["requests"][0] != 7 || body.Series["requests"][2] != 3 || body.Series["bans"][0] != 2 ||
		len(body.Series["visitors"]) != 3 || !body.Estimate["visitors"] || !body.Estimate["wafP99"] || body.Estimate["requests"] || len(body.Coverage.Expected) != 3 {
		t.Errorf("%s", w.Body)
	}
	// A half-hour zone would cut the UTC hour rows: refused, not misplaced.
	for _, step := range []string{"hour", "day"} {
		w = call(h, "GET", "/api/v1/traffic/series?namespaces=shop&tz=330&step="+step+"&metrics=requests&from="+url.QueryEscape(from.Format(time.RFC3339))+"&to="+url.QueryEscape(now.Format(time.RFC3339)), "alice-token")
		if w.Code != 400 {
			t.Errorf("%s: %d", step, w.Code)
		}
	}
	w = call(h, "GET", "/api/v1/traffic/series?namespaces=shop&tz=330&step=minute&metrics=requests&from="+url.QueryEscape(from.Format(time.RFC3339))+"&to="+url.QueryEscape(now.Format(time.RFC3339)), "alice-token")
	if w.Code != 200 {
		t.Errorf("minutes: %d", w.Code)
	}
}

func TestTrafficTopPathsRegionsModules(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	row := eventstore.TrafficRow{Time: now.Add(-time.Hour), Gateway: "infra.edge", Namespace: "shop", Route: "web",
		C: counters(map[int]int64{traffic.CRequests: 100, traffic.CAllowMiss: 2, traffic.CListEntries: 3, traffic.CChallengeAsked: 4}),
		Hour: traffic.Hour{
			Tops:    traffic.Tops{Browser: traffic.Top{"Chrome": {Count: 60}, "Safari": {Count: 30}}, Page: traffic.Top{"/a": {Count: 50, Blocked: 1, Last: now.Add(-50 * time.Minute).Unix()}, "/b": {Count: 20, Blocked: 9}}},
			Extras:  traffic.Extras{Codes: traffic.Counts{"200/upstream": 90, "403/waf": 10}, Signals: traffic.Counts{"behavior-rate": 5}, Rate: map[string][2]int64{"api-burst": {7, 1}}},
			Regions: traffic.Regions{All: traffic.Region{Codes: traffic.Counts{"CN-BJ": 5}, Unknown: 3, Unresolved: 2}},
		}}
	// Another namespace's row on the same gateway: not the tenant's.
	foreign := row
	foreign.Namespace, foreign.Route = "other", "x"
	ft := &fakeTraffic{state: eventstore.TrafficState{Known: true, MinuteRetention: 24 * time.Hour, HourRetention: 31 * 24 * time.Hour}, rows: []eventstore.TrafficRow{row, foreign}}
	h := trafficServer(t, fakeAuthz{aliceShop: true}, ft)
	get := func(q string) map[string]any {
		w := call(h, "GET", "/api/v1/traffic/"+q, "alice-token")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body)
		}
		var m map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	top := get("top?namespaces=shop&dimension=browser&limit=1")
	items := top["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["key"] != "Chrome" || top["total"] != 100.0 || top["other"] != 40.0 {
		t.Errorf("%v", top)
	}
	status := get("top?namespaces=shop&dimension=status")
	if it := status["items"].([]any)[1].(map[string]any); it["key"] != "403" || it["group"] != "waf" {
		t.Errorf("%v", status)
	}
	paths := get("paths?namespaces=shop&sort=blocked")
	if p := paths["items"].([]any); len(p) != 2 || p[0].(map[string]any)["path"] != "/b" || p[0].(map[string]any)["route"] != "web" {
		t.Errorf("%v", paths)
	}
	regions := get("regions?namespaces=shop")
	if regions["available"] != false || len(regions["items"].([]any)) != 0 || regions["unknown"] != 3.0 || regions["unresolved"] != 2.0 || regions["internal"] != 0.0 {
		t.Errorf("%v", regions)
	}
	ft.state.Regions = true
	regions = get("regions?namespaces=shop&scope=country:CN")
	if it := regions["items"].([]any); len(it) != 1 || it[0].(map[string]any)["code"] != "CN-BJ" {
		t.Errorf("%v", regions)
	}
	mods := get("modules?namespaces=shop&from=" + url.QueryEscape(now.Add(-2*time.Hour).Format(time.RFC3339)) + "&to=" + url.QueryEscape(now.Format(time.RFC3339)))
	lists := mods["lists"].(map[string]any)
	rate := mods["rate"].(map[string]any)["items"].([]any)
	if len(lists["items"].([]any)) != 0 || lists["allowMiss"] != 2.0 || lists["other"] != 3.0 || len(rate) != 1 || rate[0].(map[string]any)["limited"] != 7.0 ||
		mods["challenge"].(map[string]any)["asked"] != 4.0 {
		t.Errorf("%v", mods)
	}
}

func TestTrafficRateAndAttackers(t *testing.T) {
	end := time.Now().UTC().Truncate(traffic.RateStep)
	ft := &fakeTraffic{rates: []traffic.RateRow{
		{Slot: end.Add(-5 * time.Second), Gateway: "infra.edge", Requests: 1, Instances: 2},
		{Slot: end.Add(-5 * time.Second), Gateway: "infra.edge", Namespace: "shop", Route: "web", Requests: 40, Blocked: 2},
		{Slot: end.Add(-5 * time.Second), Gateway: "infra.edge", Namespace: "other", Route: "x", Requests: 1000},
	}}
	h := trafficServer(t, fakeAuthz{aliceShop: true}, ft)
	w := call(h, "GET", "/api/v1/traffic/rate?namespaces=shop&last=60", "alice-token")
	var body struct {
		Times             []string
		Requests          []int64
		Instances         []int64
		ExpectedInstances int64
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != 200 || len(body.Times) != 12 || body.Requests[11] != 40 || body.Instances[11] != 2 || body.ExpectedInstances != 2 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	w = call(h, "GET", "/api/v1/traffic/attackers?namespaces=shop", "alice-token")
	// A region the store cannot vouch for is not passed on as one.
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"address":"198.51.100.7"`) || !strings.Contains(w.Body.String(), `"region":{"country":"US"}`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// What the store wrote of eviction, and a key made inside the range, are said.
func TestTrafficSaysWhatItLacks(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	ft := &fakeTraffic{state: eventstore.TrafficState{Known: true, MinuteRetention: 24 * time.Hour, HourRetention: 31 * 24 * time.Hour, EvictedBefore: now}}
	h := mustHandlerWith(t, ft, func() time.Time { return now.Add(-30 * time.Minute) })
	w := call(h, "GET", "/api/v1/traffic/summary?namespaces=shop", "alice-token")
	if !strings.Contains(w.Body.String(), incompleteEvicted) || !strings.Contains(w.Body.String(), incompleteHashKey) {
		t.Errorf("%s", w.Body)
	}
}

func mustHandlerWith(t *testing.T, ft *fakeTraffic, since func() time.Time) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = gatewayv1.Install(scheme)
	return mustHandler(t, Config{Authn: fakeAuthn{"alice-token": alice}, Authz: fakeAuthz{aliceShop: true},
		Reader:    fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}}).Build(),
		Snapshots: fakeSnapshots{}, Traffic: ft, TrafficKeySince: since, Log: logr.Discard()})
}
