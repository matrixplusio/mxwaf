package traffic

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 3, 8, 16, 30, 0, time.UTC)

func hllB64(fill byte) string {
	b := make([]byte, HLLRegisters)
	for i := range b {
		b[i] = fill
	}
	return base64.StdEncoding.EncodeToString(b)
}

// summaryJSON is the design's example, with every unit in one part.
func summaryJSON(edit func(m map[string]any)) []byte {
	m := map[string]any{
		"version": 1, "type": "summary", "time": "2026-11-03T08:15:00Z", "instance": "9f2c4e1a7b3d5c60",
		"namespace": "shop", "route": "web", "part": 1, "parts": 1,
		"counts": map[string]any{"requests": 1200, "page_views": 310, "blocked": 14, "recorded": 3, "unjudged": 1,
			"waf":        map[string]any{"1xx": 0, "2xx": 0, "3xx": 2, "4xx": 12, "5xx": 0, "none": 0},
			"upstream":   map[string]any{"1xx": 0, "2xx": 1101, "3xx": 40, "4xx": 42, "5xx": 3, "none": 0},
			"challenge":  map[string]any{"asked": 2, "passed": 1, "invalid": 0},
			"actions":    map[string]any{"record": 0, "challenge": 2, "ban": 0},
			"allow_miss": 1, "list_other": 0, "folded_routes": 0},
		"codes":   []any{[]any{200, "upstream", 1050}, []any{403, "waf", 12}},
		"latency": []any{300, 500, 250, 100, 30, 10, 8, 2, 0, 0, 0, 0, 0, 0, 0, 0},
		"signals": []any{[]any{"behavior-rate", 5}},
		"rate":    []any{[]any{"api-burst", 5, 1}},
		"lists":   []any{[]any{"3fa1c09b2e4d7a10", 4}},
		"hll":     map[string]any{"addresses": hllB64(3), "visitors": hllB64(2)},
		"top": map[string]any{"page": []any{[]any{"/products/{n}", 800, 2}}, "user_agent": []any{[]any{"Mozilla/5.0 (Windows NT 10.0) Chrome/120.0", 900}},
			"host": []any{[]any{"shop.example", 1200}}},
		"networks": map[string]any{"all": []any{[]any{"203.0.113.0/24", 700}, []any{"2001:db8:1::/48", 20}}, "all_other": 480,
			"blocked": []any{[]any{"198.51.100.0/24", 14}}, "blocked_other": 0},
	}
	if edit != nil {
		edit(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func TestParseSummary(t *testing.T) {
	s, err := ParseSummary(summaryJSON(nil), now)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Counters
	if c[CRequests] != 1200 || c[CPageViews] != 310 || c[CWAF4xx] != 12 || c[CUp2xx] != 1101 || c[CChallengeAsked] != 2 || c[CActionChallenge] != 2 ||
		c[CAllowMiss] != 1 || c[CSummaries] != 1 || c[CRateLimited] != 5 || c[CRateStarted] != 1 || c[CListEntries] != 4 || c[CLatency+1] != 500 {
		t.Errorf("%v", c)
	}
	if s.Extras.Codes["200/upstream"] != 1050 || s.Extras.Signals["behavior-rate"] != 5 || s.Extras.Rate["api-burst"] != [2]int64{5, 1} || s.Extras.Lists["3fa1c09b2e4d7a10"] != 4 {
		t.Errorf("%+v", s.Extras)
	}
	if len(s.Addresses) != HLLRegisters || s.Visitors[0] != 2 || s.Page["/products/{n}"].Blocked != 2 || len(s.Networks) != 2 || s.NetworksOther != 480 {
		t.Errorf("%+v", s)
	}
}

func TestParseSummaryRefuses(t *testing.T) {
	for name, edit := range map[string]func(m map[string]any){
		"unknown field":   func(m map[string]any) { m["gateway"] = "forged" },
		"unknown count":   func(m map[string]any) { m["counts"].(map[string]any)["extra"] = 1 },
		"version":         func(m map[string]any) { m["version"] = 2 },
		"type":            func(m map[string]any) { m["type"] = "decision" },
		"instance":        func(m map[string]any) { m["instance"] = "XYZ" },
		"route alone":     func(m map[string]any) { m["namespace"] = "" },
		"namespace alone": func(m map[string]any) { m["route"] = "" },
		"namespace form":  func(m map[string]any) { m["namespace"] = "Shop" },
		"seconds":         func(m map[string]any) { m["time"] = "2026-11-03T08:15:01Z" },
		"negative":        func(m map[string]any) { m["counts"].(map[string]any)["requests"] = -1 },
		"fraction":        func(m map[string]any) { m["counts"].(map[string]any)["requests"] = 1.5 },
		"huge":            func(m map[string]any) { m["counts"].(map[string]any)["requests"] = uint64(1) << 41 },
		"no waf group":    func(m map[string]any) { delete(m["counts"].(map[string]any), "waf") },
		"latency length":  func(m map[string]any) { m["latency"] = []any{1, 2} },
		"code range":      func(m map[string]any) { m["codes"] = []any{[]any{700, "waf", 1}} },
		"code zero":       func(m map[string]any) { m["codes"] = []any{[]any{0, "waf", 1}} },
		"rule alphabet":   func(m map[string]any) { m["rate"] = []any{[]any{"Burst", 1, 1}} },
		"code group":      func(m map[string]any) { m["codes"] = []any{[]any{200, "proxy", 1}} },
		"code twice":      func(m map[string]any) { m["codes"] = []any{[]any{200, "waf", 1}, []any{200, "waf", 2}} },
		"code tuple":      func(m map[string]any) { m["codes"] = []any{[]any{200, "waf"}} },
		"signal id":       func(m map[string]any) { m["signals"] = []any{[]any{"Bad Id", 1}} },
		"rule name":       func(m map[string]any) { m["rate"] = []any{[]any{"a b", 1, 1}} },
		"list id":         func(m map[string]any) { m["lists"] = []any{[]any{"zz", 1}} },
		"hll size": func(m map[string]any) {
			m["hll"] = map[string]any{"addresses": base64.StdEncoding.EncodeToString([]byte("x"))}
		},
		"hll register":      func(m map[string]any) { m["hll"] = map[string]any{"visitors": hllB64(60)} },
		"hll name":          func(m map[string]any) { m["hll"] = map[string]any{"cookies": hllB64(1)} },
		"top name":          func(m map[string]any) { m["top"] = map[string]any{"client": []any{}} },
		"top too long":      func(m map[string]any) { m["top"] = map[string]any{"host": manyTop(33)} },
		"top key size":      func(m map[string]any) { m["top"] = map[string]any{"host": []any{[]any{strings.Repeat("a", 2000), 1}}} },
		"single address":    func(m map[string]any) { m["networks"].(map[string]any)["all"] = []any{[]any{"203.0.113.7/32", 1}} },
		"wide network":      func(m map[string]any) { m["networks"].(map[string]any)["all"] = []any{[]any{"203.0.0.0/16", 1}} },
		"unmasked network":  func(m map[string]any) { m["networks"].(map[string]any)["all"] = []any{[]any{"203.0.113.9/24", 1}} },
		"too many parts":    func(m map[string]any) { m["parts"] = 9 },
		"part past parts":   func(m map[string]any) { m["part"] = 2 },
		"parts missing all": func(m map[string]any) { m["parts_missing"] = 1 },
	} {
		if _, err := ParseSummary(summaryJSON(edit), now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseSummary(append(summaryJSON(nil), []byte(` {}`)...), now); err == nil {
		t.Error("trailing value taken")
	}
	big := summaryJSON(func(m map[string]any) {
		m["top"] = map[string]any{"user_agent": []any{[]any{strings.Repeat("a", MaxSummaryBytes), 1}}}
	})
	if _, err := ParseSummary(big, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversize: %v", err)
	}
	for _, at := range []string{"2026-11-03T07:59:00Z", "2026-11-03T08:20:00Z"} {
		if _, err := ParseSummary(summaryJSON(func(m map[string]any) { m["time"] = at }), now); !errors.Is(err, ErrTime) {
			t.Errorf("%s: %v", at, err)
		}
	}
}

func manyTop(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = []any{strings.Repeat("h", i+1), 1}
	}
	return out
}

// The gateway's own summary, with no traffic, is the heartbeat.
func TestEmptySummaryIsAHeartbeat(t *testing.T) {
	raw := `{"version":1,"type":"summary","time":"2026-11-03T08:16:00Z","instance":"0123456789abcdef","namespace":"","route":"","part":1,"parts":1,
		"counts":{"waf":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0,"none":0},"upstream":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0,"none":0}},
		"latency":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}`
	s, err := ParseSummary([]byte(raw), now)
	if err != nil || s.Route != "" || s.Counters[CSummaries] != 1 || s.Counters[CRequests] != 0 {
		t.Fatalf("%v %+v", err, s)
	}
}

func TestParseRate(t *testing.T) {
	raw := `{"version":1,"type":"rate","time":"2026-11-03T08:16:25Z","instance":"9f2c4e1a7b3d5c60","step":5,"routes":[["shop","web",510,3]],"other":[7,1]}`
	r, err := ParseRate([]byte(raw), now)
	if err != nil || len(r.Routes) != 1 || r.Routes[0].Requests != 510 || r.Other != [2]int64{7, 1} {
		t.Fatalf("%v %+v", err, r)
	}
	for name, bad := range map[string]string{
		"step":            strings.Replace(raw, `"step":5`, `"step":10`, 1),
		"off slot":        strings.Replace(raw, "08:16:25", "08:16:26", 1),
		"route alone":     strings.Replace(raw, `["shop","web",510,3]`, `["","web",510,3]`, 1),
		"namespace alone": strings.Replace(raw, `["shop","web",510,3]`, `["shop","",510,3]`, 1),
		"twice":           strings.Replace(raw, `["shop","web",510,3]`, `["shop","web",510,3],["shop","web",1,1]`, 1),
		"field":           strings.Replace(raw, `"step":5`, `"step":5,"x":1`, 1),
		"negative":        strings.Replace(raw, `510`, `-510`, 1),
		"short":           strings.Replace(raw, `["shop","web",510,3]`, `["shop","web",510]`, 1),
		"other size":      strings.Replace(raw, `[7,1]`, `[7,1,2]`, 1),
	} {
		if _, err := ParseRate([]byte(bad), now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseRate([]byte(strings.Replace(raw, "08:16:25", "08:15:00", 1)), now); !errors.Is(err, ErrTime) {
		t.Errorf("old: %v", err)
	}
}

func TestTypeOf(t *testing.T) {
	if TypeOf(summaryJSON(nil)) != TypeSummary || TypeOf([]byte(`{"type":"rate"}`)) != TypeRate || TypeOf([]byte(`nope`)) != "" || TypeOf([]byte(`{"type":3}`)) != "" {
		t.Error("type")
	}
}

// A part names its own bit; a summary the sidecar gathered stands for all.
func TestPartMask(t *testing.T) {
	part, err := ParseSummary(summaryJSON(func(m map[string]any) { m["part"], m["parts"] = 3, 4 }), now)
	if err != nil || part.PartMask() != 4 || part.Gathered {
		t.Fatalf("%v %+v", err, part)
	}
	whole, err := ParseSummary(summaryJSON(func(m map[string]any) { m["parts"], m["parts_missing"] = 4, 1 }), now)
	if err != nil || whole.PartMask() != 15 || whole.Counters[CPartsMissing] != 1 {
		t.Fatalf("%v %+v", err, whole)
	}
}
