package mgmtapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// The reviewer's cases, and the plain ones.
func TestRelaxMarks(t *testing.T) {
	for name, c := range map[string]struct {
		w                     writeKind
		before, after         string
		relaxes, mayInherited bool
	}{
		"deny removed":            {accessWrites, `{"targetRef":{"kind":"Namespace"},"deny":["203.0.113.0/24"]}`, `{"targetRef":{"kind":"Namespace"}}`, true, false},
		"deny rewritten the same": {accessWrites, `{"targetRef":{"kind":"Namespace"},"deny":["203.0.113.0/24"]}`, `{"targetRef":{"kind":"Namespace"},"deny":["203.0.113.0/24","198.51.100.0/24"]}`, false, false},
		"access policy deleted":   {accessWrites, `{"targetRef":{"kind":"Namespace"},"deny":["203.0.113.0/24"]}`, "", true, false},
		"allow set":               {accessWrites, "", `{"targetRef":{"kind":"Namespace"},"allow":["10.0.0.0/8"]}`, false, true},
		"observe on new policy":   {wafWrites, "", `{"targetRef":{"kind":"Namespace"},"mode":"Observe","onEngineError":"Allow"}`, false, true},
		"block on new policy":     {wafWrites, "", `{"targetRef":{"kind":"Namespace"},"mode":"Block"}`, false, false},
		"block left out":          {wafWrites, `{"targetRef":{"kind":"Namespace"},"mode":"Block"}`, `{"targetRef":{"kind":"Namespace"}}`, true, false},
		"inherit to observe":      {wafWrites, `{"targetRef":{"kind":"Namespace"}}`, `{"targetRef":{"kind":"Namespace"},"mode":"Observe"}`, false, true},
		"deny on error left out":  {wafWrites, `{"targetRef":{"kind":"Namespace"},"onEngineError":"Deny"}`, `{"targetRef":{"kind":"Namespace"}}`, true, false},
		"exclusion added":         {wafWrites, `{"targetRef":{"kind":"Namespace"}}`, `{"targetRef":{"kind":"Namespace"},"excludedRules":[942100]}`, true, true},
		"tightened":               {wafWrites, `{"targetRef":{"kind":"Namespace"},"mode":"Observe"}`, `{"targetRef":{"kind":"Namespace"},"mode":"Block","level":"Strict"}`, false, false},
		"context recorded":        {wafWrites, "", `{"targetRef":{"kind":"Namespace"},"mode":"Block","context":{"mode":"Record"}}`, false, true},
		"context blocks":          {wafWrites, "", `{"targetRef":{"kind":"Namespace"},"mode":"Block","context":{"mode":"Block"}}`, false, false},
		"parameters allowed":      {wafWrites, "", `{"targetRef":{"kind":"Namespace"},"mode":"Block","context":{"unknownParameters":"Allow"}}`, false, true},
		"waf policy deleted":      {wafWrites, `{"targetRef":{"kind":"Namespace"},"mode":"Block"}`, "", true, false},
	} {
		var before, after []byte
		if c.before != "" {
			before = []byte(c.before)
		}
		if c.after != "" {
			after = []byte(c.after)
		}
		r, m := c.w.relax(before, after)
		if r != c.relaxes || m != c.mayInherited {
			t.Errorf("%s: relaxes %v mayRelaxInherited %v, want %v %v", name, r, m, c.relaxes, c.mayInherited)
		}
	}
}

// Two large specs must not make a line runtimes split.
func TestAuditLineBounded(t *testing.T) {
	var out strings.Builder
	a := NewJSONLines(&out)
	big := `{"x":"` + strings.Repeat(`"`, 8000) + `"}`
	a.Record(map[string]any{"event": "write", "before": big, "after": big})
	line := strings.TrimSuffix(out.String(), "\n")
	var rec map[string]any
	if len(line) > maxAuditLine || json.Unmarshal([]byte(line), &rec) != nil || rec["beforeSHA256"] == nil || rec["after"] != nil {
		t.Errorf("%d bytes: %.200s", len(line), line)
	}
}

func TestTypedNilAudit(t *testing.T) {
	var a *JSONLines
	if _, err := Handler(Config{Forwarder: &fakeForwarder{}, Audit: a}); err == nil {
		t.Error("a nil audit sink was accepted")
	}
}
