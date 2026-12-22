package eventstore

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

const decision = `{"version":1,"type":"decision","time":"2026-11-01T12:00:00.000Z","request_id":"r1","config_version":"c1","client":"192.0.2.1","method":"POST","host":"shop.example","path":"/a","namespace":"shop","route":"web","phase":"request","outcome":"allowed","verdict_status":null,"cause":"","signals":[{"id":"body-truncated","layer":"parser","category":"x","severity":2,"confidence":null,"location":"BODY","message":"m","data":"secret=1","evidence":"secret=1"},{"id":"rule-1","layer":"rules"}],"signals_left_out":0}`

func TestParseDecision(t *testing.T) {
	r, err := Parse([]byte(decision), "infra.edge", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Gateway != "infra.edge" || r.Namespace != "shop" || r.Route != "web" || r.Outcome != "allowed" {
		t.Errorf("%+v", r)
	}
	if len(r.PassReasons) != 1 || r.PassReasons[0] != "body-truncated" {
		t.Errorf("pass reasons %v", r.PassReasons)
	}
	if strings.Contains(string(r.Signals), "secret") || r.Detail != nil {
		t.Errorf("what the request held was kept: %s %s", r.Signals, r.Detail)
	}
	kept, err := Parse([]byte(decision), "infra.edge", t0, true)
	if err != nil || !strings.Contains(string(kept.Detail), "secret=1") || strings.Contains(string(kept.Signals), "secret") {
		t.Errorf("kept detail: %s %s %v", kept.Detail, kept.Signals, err)
	}
}

// Only an allowed decision counts as let through: a blocked one was judged.
func TestPassReasonsNeedAnAllowedDecision(t *testing.T) {
	r, err := Parse([]byte(strings.Replace(decision, `"outcome":"allowed"`, `"outcome":"blocked"`, 1)), "g", t0, false)
	if err != nil || len(r.PassReasons) != 0 {
		t.Errorf("%v %v", r.PassReasons, err)
	}
	u, err := Parse([]byte(`{"version":1,"type":"uninspected","time":"2026-11-01T12:00:00Z","reason":"route-off","status":null}`), "g", t0, false)
	if err != nil || len(u.PassReasons) != 1 || u.PassReasons[0] != "route-off" {
		t.Errorf("%+v %v", u, err)
	}
}

// A pass-class signal past the cap is still a pass reason: it is ordered to the
// front before the rest are dropped, so the fail-open stays visible however
// many ordinary signals a request gathered.
func TestPassReasonSurvivesTheSignalCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"version":1,"type":"decision","time":"2026-11-01T12:00:00.000Z","request_id":"r1","client":"192.0.2.1","method":"GET","host":"h","path":"/a","namespace":"shop","route":"web","phase":"request","outcome":"allowed","verdict_status":null,"cause":"","signals":[`)
	for i := 0; i < maxSignals; i++ {
		fmt.Fprintf(&b, `{"id":"rule-%d","layer":"rules"},`, i)
	}
	b.WriteString(`{"id":"budget-exhausted","layer":"parser"}],"signals_left_out":0}`)
	r, err := Parse([]byte(b.String()), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range r.PassReasons {
		if id == "budget-exhausted" {
			found = true
		}
	}
	if !found {
		t.Errorf("fail-open reason dropped by the cap: pass reasons %v, left out %d", r.PassReasons, r.LeftOut)
	}
}

// Every signal the control plane records as a pass reason must be one the
// module both counts as uninspected and orders ahead of the signal cap;
// otherwise a pass reason past the cap is dropped before it ever arrives. The
// two lists are hand-kept, one per language, so hold them in step: every
// passSignals id must be in the module's UNJUDGED_SIGNALS.
func TestPassSignalsPromoted(t *testing.T) {
	src, err := os.ReadFile("../../crates/envoy-module/src/filter.rs")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)UNJUDGED_SIGNALS: &\[&str\] = &\[(.*?)\];`).FindSubmatch(src)
	if block == nil {
		t.Fatal("UNJUDGED_SIGNALS not found in filter.rs")
	}
	promoted := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([a-z0-9-]+)"`).FindAllSubmatch(block[1], -1) {
		promoted[string(m[1])] = true
	}
	if len(promoted) < 20 {
		t.Fatalf("only %d promoted signals found: the search no longer fits the source", len(promoted))
	}
	for id := range passSignals {
		if !promoted[id] {
			t.Errorf("%q is a pass reason the module does not promote; add it to UNJUDGED_SIGNALS in filter.rs", id)
		}
	}
}

// The rate array is kept, bounded as the module bounds it, and cleaned as the
// other fields are: the sender is not trusted.
func TestParseKeepsRateReports(t *testing.T) {
	one := `{"rule":"api-burst","window":10,"threshold":300,"count":312,"state":"over","limited":1}`
	raw := `{"version":1,"type":"uninspected","time":"2026-11-01T12:00:00Z","reason":"behavior-rate-limited","status":429,"rate":[` + one + `]}`
	r, err := Parse([]byte(raw), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	var got []RateReport
	if err := json.Unmarshal(r.Rate, &got); err != nil {
		t.Fatal(err)
	}
	want := RateReport{Rule: "api-burst", Window: 10, Threshold: 300, Count: 312, State: "over", Limited: 1}
	if len(got) != 1 || got[0] != want {
		t.Errorf("%+v", got)
	}
	if !r.security || !r.blocked() {
		t.Errorf("a limited request is a refusal worth keeping: %+v", r)
	}
	none, err := Parse([]byte(decision), "g", t0, false)
	if err != nil || none.Rate != nil {
		t.Errorf("rate without reports: %s %v", none.Rate, err)
	}
	many := strings.Repeat(`{"rule":"r\u0000`+strings.Repeat("x", 400)+`","window":-5,"threshold":99999999999,"count":1,"state":"`+strings.Repeat("s", 40)+`","limited":2,"extra":"dropped"},`, 20)
	raw = `{"version":1,"type":"decision","time":"2026-11-01T12:00:00Z","outcome":"allowed","rate":[` + strings.TrimSuffix(many, ",") + `]}`
	r, err = Parse([]byte(raw), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	if err := json.Unmarshal(r.Rate, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != maxRate {
		t.Errorf("%d reports kept", len(got))
	}
	x := got[0]
	if strings.Contains(x.Rule, "\x00") || len(x.Rule) != maxShort || x.State != "unknown" || x.Window != 0 || x.Threshold != 1<<32-1 {
		t.Errorf("%+v", x)
	}
	for _, state := range []string{"over", "still-over", "released"} {
		if rateState(state) != state {
			t.Errorf("%s not kept", state)
		}
	}
	if rateState("Over") != "unknown" || rateState("") != "unknown" {
		t.Error("an unknown state kept")
	}
	if strings.Contains(string(r.Rate), "extra") {
		t.Errorf("unknown field kept: %s", r.Rate)
	}
}

func TestParseRefuses(t *testing.T) {
	for name, raw := range map[string]string{
		"not json":     `{`,
		"not object":   `[1]`,
		"version":      `{"version":2,"type":"decision","time":"2026-11-01T12:00:00Z"}`,
		"type":         `{"version":1,"type":"x","time":"2026-11-01T12:00:00Z"}`,
		"no time":      `{"version":1,"type":"decision"}`,
		"too old":      `{"version":1,"type":"decision","time":"2026-11-01T10:00:00Z"}`,
		"far future":   `{"version":1,"type":"decision","time":"2026-11-01T12:30:00Z"}`,
		"wrong status": `{"version":1,"type":"uninspected","time":"2026-11-01T12:00:00Z","status":"x"}`,
	} {
		if _, err := Parse([]byte(raw), "g", t0, false); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A NUL in one event would otherwise fail the whole batch in PostgreSQL, and
// a sender's claims of the wrong form are no claims.
func TestParseCleans(t *testing.T) {
	raw := `{"version":1,"type":"decision","time":"2026-11-01T12:00:00Z","path":"/a\u0000b","namespace":"NOT VALID","route":"../x","client":"\u0000","signals":[{"id":"a\u0000","layer":"rules","location":"ARGS:\u0000x","severity":{"a":1}}],"host":"` + strings.Repeat("h", 5000) + `"}`
	r, err := Parse([]byte(raw), "g", t0, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Path != "/ab" || r.Namespace != "" || r.Route != "" || len(r.Host) != maxField || *r.Client != "" {
		t.Errorf("%+v", r)
	}
	if strings.Contains(string(r.Signals), `\u0000`) {
		t.Errorf("NUL kept: %s", r.Signals)
	}
	var s []map[string]any
	if json.Unmarshal(r.Signals, &s) != nil || s[0]["severity"] != nil {
		t.Errorf("signals: %s", r.Signals)
	}
}

func TestCheckDSN(t *testing.T) {
	for dsn, ok := range map[string]bool{
		"postgres://u:p@db.example/x?sslmode=verify-full": true,
		"postgres://u:p@db.example/x":                     false,
		"postgres://u:p@db.example/x?sslmode=disable":     false,
		"postgres://u:p@db.example/x?sslmode=prefer":      false,
		"postgres://u:p@db.example/x?sslmode=require":     false,
		"postgres://u:p@db.example/x?sslmode=verify-ca":   false,
		// A unix socket on this host needs no TLS; any TCP host in the
		// list still does.
		"host=/var/run/postgresql dbname=x user=u sslmode=disable":            true,
		"postgres://u@/x?host=/var/run/postgresql":                            true,
		"host=/var/run/postgresql,db.example dbname=x user=u sslmode=disable": false,
		"host=db.example,/var/run/postgresql dbname=x user=u sslmode=disable": false,
		"host=relative/dir dbname=x user=u sslmode=disable":                   false,
	} {
		_, err := CheckDSN(dsn)
		if (err == nil) != ok {
			t.Errorf("%s: %v", dsn, err)
		}
		if err != nil && strings.Contains(err.Error(), "u:p") {
			t.Errorf("the password shows: %v", err)
		}
	}
	if _, err := CheckDSN("postgres://u:hunter2@[bad"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("%v", err)
	}
}

func TestOfferIsAllOrNothing(t *testing.T) {
	s := &Store{opts: Options{QueueEvents: 3, QueueBytes: 1 << 20, BatchSize: 2}, wake: make(chan struct{}, 1)}
	rows := func(n int) []*Row {
		out := make([]*Row, n)
		for i := range out {
			out[i] = &Row{}
		}
		return out
	}
	if !s.Offer(rows(2)) || s.Offer(rows(2)) || s.Queued() != 2 {
		t.Errorf("queued %d", s.Queued())
	}
	if len(s.take()) != 2 || s.bytes != 0 {
		t.Errorf("bytes %d", s.bytes)
	}
	small := &Store{opts: Options{QueueEvents: 10, QueueBytes: 100}, wake: make(chan struct{}, 1)}
	if small.Offer([]*Row{{Path: strings.Repeat("x", 200)}}) {
		t.Error("over the byte limit")
	}
}

// judgedSignals are the module's signals that do not say a request went
// unjudged, each with why. Every signal is here or in passSignals.
var judgedSignals = map[string]string{
	"behavior-banned": "a finding", "behavior-challenge": "a finding", "behavior-challenge-expired": "a finding",
	"behavior-challenge-invalid": "a finding", "behavior-challenge-missing": "a finding", "behavior-challenge-passed": "judged, and it passed",
	"behavior-enumeration": "a finding", "behavior-network-held": "a finding", "behavior-rate": "a finding", "behavior-rate-released": "judged: a limit ended as its count fell", "behavior-login-failures": "a finding", "behavior-scan": "a finding", "behavior-score": "a finding",
	"blocking-rule-excluded": "what the configuration says", "control-rule-excluded": "what the configuration says",
	"steering-rule-target-excluded": "what the configuration says", "policy-variable-overridden": "what the configuration says",
	"policy-invalid":    "refuses the request",
	"context-held-back": "a finding", "context-invalid-body": "a finding", "context-invalid-parameter": "a finding",
	"context-method-not-allowed": "a finding", "context-missing-body": "a finding", "context-missing-parameter": "a finding",
	"context-unknown-parameter": "a finding", "context-unknown-path": "a finding", "context-unsupported-media-type": "a finding",
	"detection-only-by-rule": "judged; blocking was held back", "rules-detection-only": "judged; blocking was held back",
	"semantic-agrees": "a finding", "semantic-held-back": "a finding",
	"semantic-findings-left-out": "findings beyond the list; those listed were judged",
}

// notSignals are in the module's source with a signal's shape and are not
// signals: uninspected reasons and causes, and counter labels for what a
// configuration did when it loaded, which no request carries (the release
// itself is an event of its own type).
var notSignals = map[string]bool{
	"body-too-large": true, "response-body-encoded": true, "response-body-off": true, "response-body-type": true,
	"semantic-incomplete": true, "behavior-rate-limited": true,
	"behavior-released": true, "behavior-release-future": true,
	// A refusal for want of a network's share of the request-body ceiling,
	// a capacity answer: nothing goes through unjudged.
	"budget-network-full": true,
	// The same for want of the pool of kept copies, or a network's share of it.
	"budget-kept-full": true,
	// The same for a network holding as many bodies as its count can tell.
	"budget-network-count": true,
}

// A signal is written in one of these ways, or carries one of these prefixes
// wherever it is written: a new one is caught by either.
var signalLiteral = []*regexp.Regexp{
	regexp.MustCompile(`(?:\bsignal\(\s*Layer::\w+,|\bfinding\(|\bbehavior_signal\(|\bsignal:|\bSIGNAL_\w+: &str =)\s*"([^"]+)"`),
	// A Signal built field by field: id: "x".to_string().
	regexp.MustCompile(`\bid:\s*"([^"]+)"\.to_string\(\)`),
	regexp.MustCompile(`"((?:body|context|semantic|behavior|response-body|raw-scan|too-many|rule|rules|policy|detection|control|blocking|steering|budget)-[a-z0-9-]+)"`),
}

func moduleSignals(t *testing.T) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	for _, dir := range []string{"../../crates/engine/src", "../../crates/envoy-module/src"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".rs") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			// Tests quote signals of their own.
			src, _, _ := strings.Cut(string(b), "#[cfg(test)]")
			for _, re := range signalLiteral {
				for _, m := range re.FindAllStringSubmatch(src, -1) {
					found[m[1]] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return found
}

// The module and these tables are in different languages and nothing else ties
// them: a signal added there must be decided on here.
func TestSignalsAreClassified(t *testing.T) {
	inSource := moduleSignals(t)
	if len(inSource) < 50 {
		t.Fatalf("only %d signals found: the search no longer fits the source", len(inSource))
	}
	for id := range inSource {
		if _, judged := judgedSignals[id]; !judged && !passSignals[id] && !notSignals[id] {
			t.Errorf("%s is new: decide whether it is let through unjudged", id)
		}
	}
	for _, table := range []map[string]bool{passSignals, notSignals} {
		for id := range table {
			if !inSource[id] {
				t.Errorf("%s is no longer in the module", id)
			}
		}
	}
	for id := range judgedSignals {
		if !inSource[id] {
			t.Errorf("%s is no longer in the module", id)
		}
		if passSignals[id] {
			t.Errorf("%s is in both tables", id)
		}
	}
}

// What the sidecar skips and what the store keeps are one decision, read from
// the event by each on its own.
func TestKeptAsTheSidecarSays(t *testing.T) {
	b, err := os.ReadFile("../eventkind/testdata/events.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string          `json:"name"`
		Event json.RawMessage `json:"event"`
		Keep  bool            `json:"keep"`
		Row   *bool           `json:"row"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		r, err := Parse(c.Event, "infra.edge", t0, false)
		if c.Row != nil && !*c.Row {
			if err == nil {
				t.Errorf("%s: made a row", c.Name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if r.security != c.Keep {
			t.Errorf("%s: keep %v", c.Name, r.security)
		}
	}
}

// Empty means every namespace in the SQL: a tenant's query must never get there.
func TestTenantQueryNeedsANamespace(t *testing.T) {
	var rd Reader
	q := Query{Tenant: true, Gateways: []string{"a.b"}}
	if _, err := rd.ListEvents(t.Context(), q); err != errTenantNoNamespace {
		t.Errorf("list: %v", err)
	}
	if _, err := rd.Summary(t.Context(), q); err != errTenantNoNamespace {
		t.Errorf("summary: %v", err)
	}
	if _, err := rd.Unattributed(t.Context(), q); err != errTenantNoNamespace {
		t.Errorf("unattributed: %v", err)
	}
}

// A signal built field by field is found by its own pattern, whatever its
// prefix: none of the other patterns would see this one.
func TestSignalLiteralFindsFieldBuiltSignals(t *testing.T) {
	src := "Signal {\n        layer: Layer::Parser,\n        id: \"example-signal\".to_string(),\n"
	found := false
	for _, re := range signalLiteral {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			found = found || m[1] == "example-signal"
		}
	}
	if !found {
		t.Fatal(`id: "x".to_string() is not recognised as a signal`)
	}
}
