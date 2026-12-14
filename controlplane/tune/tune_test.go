package tune

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func decision(host, client, outcome string, signals ...string) string {
	return fmt.Sprintf(`{"version":1,"type":"decision","time":"2026-10-31T00:00:00.000Z","request_id":"r","config_version":"","client":%q,"method":"GET","host":%q,"path":"/","phase":"request","outcome":%q,"verdict_status":null,"cause":"rule-949110","signals":[%s],"signals_left_out":0}`,
		client, host, outcome, strings.Join(signals, ","))
}

// at moves an event to another hour of the day.
func at(h int, line string) string {
	return strings.Replace(line, "T00:", fmt.Sprintf("T%02d:", h%24), 1)
}

func rule(id, location string) string {
	return fmt.Sprintf(`{"id":%q,"layer":"rules","category":"sqli","severity":2,"confidence":null,"location":%q}`, id, location)
}

func TestSuggestions(t *testing.T) {
	var log strings.Builder
	for i := range 30 {
		client := fmt.Sprintf("192.0.%d.1", i%6)
		// The same rule and value twice in one request count once.
		log.WriteString(at(i, decision("shop.test", client, "flagged",
			rule("942100", "ARGS:q"), rule("942100", "ARGS:q"),
			rule("941100", "REQUEST_HEADERS:Referer"),
			rule("949110", ""), // the scoring rule names no value
		)) + "\n")
	}
	// Few clients, many requests: not suggested.
	for range 50 {
		log.WriteString(decision("shop.test", "198.51.100.1", "blocked", rule("932100", "ARGS:cmd")) + "\n")
	}
	// Allowed decisions and response decisions are not false positives to tune.
	log.WriteString(decision("shop.test", "192.0.2.1", "allowed", rule("942100", "ARGS:other")) + "\n")
	log.WriteString(strings.Replace(decision("shop.test", "192.0.2.1", "flagged", rule("942100", "ARGS:resp")), `"phase":"request"`, `"phase":"response"`, 1) + "\n")
	// Names the policy cannot hold, and broken lines, are counted, not used.
	log.WriteString(decision("shop.test", "192.0.2.1", "flagged", rule("942100", "ARGS:a b"), rule("942100", "ARGS_GET:q"), rule("x", "ARGS:q")) + "\n")
	log.WriteString("not json\n")
	log.WriteString(`{"version":2,"type":"decision"}` + "\n")

	rep, err := Analyse(strings.NewReader(log.String()), DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	want := []Suggestion{
		{Host: "shop.test", Target: policy.ExcludedTarget{Rule: 941100, Target: "REQUEST_HEADERS:referer"}, Flagged: 30, Clients: 6, Hours: 24, RulesPerRequest: 4},
		{Host: "shop.test", Target: policy.ExcludedTarget{Rule: 942100, Target: "ARGS:q"}, Flagged: 30, Clients: 6, Hours: 24, RulesPerRequest: 4},
	}
	if fmt.Sprint(rep.Suggestions) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", rep.Suggestions, want)
	}
	if rep.Read != 85 || rep.Flagged != 81 {
		t.Errorf("read %d flagged %d", rep.Read, rep.Flagged)
	}
	for reason, n := range map[string]int{
		"unreadable line":                   1,
		"other event version":               1,
		"signal without a rule id":          1,
		"not a target that can be excluded": 30 + 2,
	} {
		if rep.Skipped[reason] != n {
			t.Errorf("%s: %d, want %d (%v)", reason, rep.Skipped[reason], n, rep.Skipped)
		}
	}
}

// Target names come from requests: the analysis keeps a bounded number.
func TestDistinctTargetsAreBounded(t *testing.T) {
	var log strings.Builder
	for i := range 100 {
		log.WriteString(decision("shop.test", "192.0.2.1", "flagged", rule("942100", fmt.Sprintf("ARGS:p%d", i))) + "\n")
	}
	rep, err := Analyse(strings.NewReader(log.String()), Options{MinRequests: 1, MinClients: 1, MinHours: 1, MaxKeys: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Suggestions) != 10 || rep.Skipped["over the distinct target limit"] != 90 {
		t.Errorf("%d suggestions, %v", len(rep.Suggestions), rep.Skipped)
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{}, {MinRequests: 1, MinClients: 1, MaxKeys: 1}, {MinRequests: 1, MinClients: maxClientsCounted + 1, MinHours: 1, MaxKeys: 1}} {
		if _, err := Analyse(strings.NewReader(""), o); !errors.Is(err, ErrOptions) {
			t.Errorf("%+v: %v", o, err)
		}
	}
}

// Many addresses of one network count as one client, and a request the
// semantic layer is sure about is left out.
func TestClientNetworksAndSemanticCertainty(t *testing.T) {
	var log strings.Builder
	for i := range 40 {
		log.WriteString(decision("shop.test", fmt.Sprintf("2001:db8::%x", i+1), "blocked", rule("942100", "ARGS:id")))
		log.WriteString("\n")
		log.WriteString(decision("shop.test", fmt.Sprintf("198.51.100.%d", i+1), "blocked", rule("942100", "ARGS:name")))
		log.WriteString("\n")
	}
	for i := range 40 {
		sure := `{"id":"semantic-sqli","layer":"semantic","category":"sqli","severity":2,"confidence":"high","location":"ARGS:term"}`
		log.WriteString(decision("shop.test", fmt.Sprintf("203.0.%d.1", i), "blocked", rule("942100", "ARGS:term"), sure))
		log.WriteString("\n")
	}
	rep, err := Analyse(strings.NewReader(log.String()), Options{MinRequests: 10, MinClients: 2, MinHours: 1, MaxKeys: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Suggestions) != 0 {
		t.Errorf("%v", rep.Suggestions)
	}
	if rep.Skipped["request with a high-confidence semantic finding"] != 40 {
		t.Errorf("%v", rep.Skipped)
	}
	if rep.ConfigVersions != 1 {
		t.Errorf("config versions %d", rep.ConfigVersions)
	}
}

// One burst, however many networks it comes from, is one hour.
func TestOneHourIsNotEnough(t *testing.T) {
	var log strings.Builder
	for i := range 30 {
		log.WriteString(decision("shop.test", fmt.Sprintf("192.0.%d.1", i), "flagged", rule("942100", "ARGS:q")) + "\n")
	}
	// Overlong hosts are not ones Envoy writes.
	log.WriteString(decision(strings.Repeat("h", maxHost+1), "192.0.2.1", "flagged", rule("942100", "ARGS:q")) + "\n")
	rep, err := Analyse(strings.NewReader(log.String()), DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Suggestions) != 0 || rep.Skipped["host or configuration version too long"] != 1 {
		t.Errorf("%v %v", rep.Suggestions, rep.Skipped)
	}
}

// Where the semantic layer decided, its findings suggest excludedSemantic,
// named as the policy names them (ARGS for query and form alike).
func TestSemanticSuggestions(t *testing.T) {
	sem := func(kind, location, confidence string) string {
		return fmt.Sprintf(`{"id":"semantic-%s","layer":"semantic","category":%q,"severity":2,"confidence":%q,"location":%q}`, kind, kind, confidence, location)
	}
	var log strings.Builder
	for i := range 30 {
		line := at(i, decision("shop.test", fmt.Sprintf("192.0.%d.1", i%6), "blocked",
			sem("sqli", "ARGS_POST:Comment", "high"), `{"id":"semantic-agrees","layer":"semantic","category":"sqli","severity":2,"confidence":null,"location":""}`))
		log.WriteString(strings.Replace(line, `"cause":"rule-949110"`, `"cause":"semantic-sqli"`, 1) + "\n")
	}
	// The rules decided here: no semantic suggestion from it.
	for i := range 30 {
		log.WriteString(at(i, decision("shop.test", fmt.Sprintf("192.0.%d.1", i%6), "blocked", sem("xss", "ARGS_GET:q", "high"))) + "\n")
	}
	rep, err := Analyse(strings.NewReader(log.String()), DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Suggestions) != 1 {
		t.Fatalf("%+v", rep.Suggestions)
	}
	if s := rep.Suggestions[0]; s.Semantic != (policy.SemanticExclusion{Kind: "sqli", Target: "ARGS:comment"}) || s.Blocked != 30 || s.Target.Rule != 0 {
		t.Errorf("%+v", s)
	}
}

// Only the finding that decided counts: not semantic-incomplete, not other
// kinds or medium confidence in the same event, and not a finding a rule
// of the same kind agreed with on that value.
func TestSemanticSuggestionsOnlyFromTheDecidingFinding(t *testing.T) {
	sem := func(kind, location, confidence string) string {
		return fmt.Sprintf(`{"id":"semantic-%s","layer":"semantic","category":%q,"severity":2,"confidence":%q,"location":%q}`, kind, kind, confidence, location)
	}
	cause := func(line, c string) string {
		return strings.Replace(line, `"cause":"rule-949110"`, `"cause":"`+c+`"`, 1) + "\n"
	}
	var log strings.Builder
	for i := range 30 {
		client := fmt.Sprintf("192.0.%d.1", i%6)
		log.WriteString(cause(at(i, decision("shop.test", client, "blocked", sem("xss", "ARGS_GET:c", "medium"), sem("path-traversal", "REQUEST_COOKIES:sess", "high"))), "semantic-incomplete"))
		log.WriteString(cause(at(i, decision("shop.test", client, "blocked", sem("sqli", "ARGS_GET:a", "high"), sem("xss", "ARGS_POST:b", "medium"))), "semantic-sqli"))
		// A SQL injection rule agreeing on the same value: likely an attack.
		agreeing := `{"id":"942100","layer":"rules","category":"sqli","severity":2,"confidence":null,"location":"ARGS:id"}`
		log.WriteString(cause(at(i, decision("shop.test", client, "blocked", sem("sqli", "ARGS_GET:id", "high"), agreeing)), "semantic-sqli"))
		// Values exclude_semantic cannot name.
		log.WriteString(cause(at(i, decision("shop.test", client, "blocked", sem("sqli", "ARGS_POST:json", "high"))), "semantic-sqli"))
		log.WriteString(cause(at(i, decision("shop.test", client, "blocked", sem("path-traversal", "REQUEST_FILENAME", "high"))), "semantic-path-traversal"))
	}
	rep, err := Analyse(strings.NewReader(log.String()), DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range rep.Suggestions {
		if s.Semantic.Kind != "" {
			got = append(got, s.Semantic.Kind+" "+s.Semantic.Target)
		}
	}
	if fmt.Sprint(got) != "[sqli ARGS:a]" {
		t.Errorf("%v", got)
	}
	if rep.Skipped["semantic finding a rule of the same kind agreed with"] != 30 || rep.Skipped["semantic finding on a value exclude_semantic cannot name"] != 60 {
		t.Errorf("%v", rep.Skipped)
	}
}

// Clients are grouped as the behaviour layer and the challenge group them.
func TestNetworkGrouping(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.7":        "198.51.100.0/24",
		"::ffff:198.51.100.7": "198.51.100.0/24",
		"64:ff9b::c633:6407":  "198.51.100.0/24",
		"2001:db8:1:2::1":     "2001:db8:1::/48",
	} {
		p, ok := network(&in)
		if !ok || p.String() != want {
			t.Errorf("%s: %v %v", in, p, ok)
		}
	}
}

// A request the context layer blocked is not the rules' false positive:
// excluding them would not unblock it.
func TestContextBlocksAreNotTuned(t *testing.T) {
	var log strings.Builder
	for i := range 30 {
		line := decision("shop.test", fmt.Sprintf("192.0.%d.1", i%6), "blocked", rule("942100", "ARGS:q"),
			`{"id":"context-unknown-parameter","layer":"context","category":"context","severity":2,"confidence":null,"location":"ARGS:q"}`)
		log.WriteString(at(i, strings.Replace(line, `"cause":"rule-949110"`, `"cause":"context-unknown-path"`, 1)) + "\n")
	}
	rep, err := Analyse(strings.NewReader(log.String()), DefaultOptions)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Suggestions) != 0 || rep.Skipped["blocked by the context layer"] != 30 {
		t.Errorf("%v %v", rep.Suggestions, rep.Skipped)
	}
}
