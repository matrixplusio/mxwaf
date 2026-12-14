package traffic

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The module's own messages, written by its tests
// (crates/envoy-module/src/traffic/message.rs, which fails when what it
// writes no longer matches this file): drift on either side fails a test.
func TestParsesTheModulesMessages(t *testing.T) {
	raw, err := os.ReadFile("testdata/module-messages.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var summaries []*Summary
	var rates []*Rate
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(nil, MaxSummaryBytes+1)
	for sc.Scan() {
		line := sc.Bytes()
		var head struct {
			Time string `json:"time"`
		}
		if err := json.Unmarshal(line, &head); err != nil {
			t.Fatal(err)
		}
		at, err := time.Parse(time.RFC3339, head.Time)
		if err != nil {
			t.Fatal(err)
		}
		switch TypeOf(line) {
		case TypeSummary:
			s, err := ParseSummary(line, at.Add(90*time.Second))
			if err != nil {
				t.Fatalf("%v: %s", err, line)
			}
			summaries = append(summaries, s)
		case TypeRate:
			r, err := ParseRate(line, at.Add(5*time.Second))
			if err != nil {
				t.Fatalf("%v: %s", err, line)
			}
			rates = append(rates, r)
		default:
			t.Fatalf("not a traffic message: %s", line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(summaries) != 6 || len(rates) != 1 {
		t.Fatalf("%d summaries, %d rates", len(summaries), len(rates))
	}
	beat := summaries[0]
	if beat.Namespace != "" || beat.Route != "" || beat.Counters[CRequests] != 0 || beat.Counters[CSummaries] != 1 {
		t.Errorf("heartbeat %+v", beat)
	}
	web := summaries[1]
	c := web.Counters
	if c[CRequests] != 4 || c[CBlocked] != 1 || c[CUnjudged] != 1 || c[CWAF4xx] != 1 || c[CUpNone] != 2 || c[CAllowMiss] != 1 ||
		c[CCodesOther] != 1 || c[CReferrerInternal] != 1 || c[CChallengePassed] != 1 || c[CActionRecord] != 1 || c[CRateLimited] != 1 || c[CLatency+2] != 4 {
		t.Errorf("counts %v", c)
	}
	if web.Extras.Codes["403/waf"] != 1 || web.Extras.Signals["behavior-scan"] != 1 || web.Extras.Rate["api-burst"] != [2]int64{1, 1} {
		t.Errorf("tables %+v", web.Extras)
	}
	if len(web.Addresses) != HLLRegisters || len(web.Visitors) != HLLRegisters || web.UA["Mozilla/5.0"].Count != 3 ||
		web.Page["/products/{n}"] != (TopEntry{Count: 4, Blocked: 1}) || len(web.Networks) != 2 || len(web.BlockedNetworks) != 1 {
		t.Errorf("sketches %+v", web)
	}
	// Two addresses (one IPv4, one IPv6): linear counting at this size.
	if n := web.Addresses.Estimate(); n < 1 || n > 3 {
		t.Errorf("estimate of two addresses: %d", n)
	}
	// The parts of one summary: counts in every one, each sketch in one.
	var mask int32
	var nets, ua int
	for _, s := range summaries[2:] {
		if s.Parts != 4 || s.Counters[CRequests] != 40 {
			t.Errorf("part %+v", s)
		}
		mask |= s.PartMask()
		nets += len(s.Networks)
		ua += len(s.UA)
	}
	if mask != 15 || nets != 40 || ua != 32 {
		t.Errorf("parts: mask %b, %d networks, %d user agents", mask, nets, ua)
	}
	r := rates[0]
	if len(r.Routes) != 2 || r.Routes[0] != (RateRoute{Requests: 4}) || r.Other != [2]int64{2, 1} {
		t.Errorf("rate %+v", r)
	}
}
