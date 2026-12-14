package defaults

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func TestProblems(t *testing.T) {
	for name, c := range map[string]struct {
		s    Settings
		want string
	}{
		"empty":             {Settings{}, ""},
		"all set":           {Settings{Mode: "Block", Level: "Strict", InspectBodyBytes: 1 << 20, TrustedProxies: []string{"192.0.2.0/24", "2001:db8::1"}}, ""},
		"mode off":          {Settings{Mode: "Off"}, "mode must be"},
		"mode lower case":   {Settings{Mode: "block"}, "mode must be"},
		"level":             {Settings{Level: "Paranoid"}, "level must be"},
		"inspect too small": {Settings{InspectBodyBytes: 1024}, "inspectBodyBytes"},
		"inspect too large": {Settings{InspectBodyBytes: 32 << 20}, "inspectBodyBytes"},
		"every address":     {Settings{TrustedProxies: []string{"0.0.0.0/0"}}, "trusted proxy"},
		"host bits":         {Settings{TrustedProxies: []string{"192.0.2.1/24"}}, "trusted proxy"},
		"loopback":          {Settings{TrustedProxies: []string{"127.0.0.1"}}, "trusted proxy"},
		"link-local":        {Settings{TrustedProxies: []string{"169.254.1.0/24"}}, "trusted proxy"},
		"mapped":            {Settings{TrustedProxies: []string{"::ffff:192.0.2.1"}}, "trusted proxy"},
		"zone":              {Settings{TrustedProxies: []string{"fe80::1%eth0"}}, "trusted proxy"},
		"twice":             {Settings{TrustedProxies: []string{"192.0.2.1", "192.0.2.1/32"}}, "listed twice"},
		"too many":          {Settings{TrustedProxies: make([]string, MaxTrustedProxies+1)}, "at most"},
	} {
		got := strings.Join(c.s.Problems(), "; ")
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestParseIsStrict(t *testing.T) {
	if _, err := Parse([]byte(`{"mode":"Block","extra":1}`)); err == nil {
		t.Error("unknown field read")
	}
	if _, err := Parse([]byte(`{"mode":"Off"}`)); err == nil {
		t.Error("invalid settings read")
	}
	if _, err := Parse([]byte(`{} {}`)); err == nil {
		t.Error("two values read")
	}
	s, err := Parse(Encode(Settings{Mode: "Block", TrustedProxies: []string{"198.51.100.7", "192.0.2.0/24"}}))
	if err != nil || s.Mode != "Block" || strings.Join(s.TrustedProxies, ",") != "192.0.2.0/24,198.51.100.7/32" {
		t.Errorf("%v %+v", err, s)
	}
	if Encode(Settings{}) != nil {
		t.Error("empty settings stored")
	}
}

func TestWarnings(t *testing.T) {
	for _, c := range []struct {
		r    string
		wide bool
	}{
		{"192.0.2.0/24", false},
		{"198.51.100.7", false},
		{"10.0.0.0/8", true},
		{"172.16.0.0/12", true},
		{"192.168.0.0/16", true},
		{"100.64.0.0/10", true},
		{netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, 0, 0}), 15).String(), true},
		{"2001:db8::/32", false},
		{"2001:db8::/31", true},
		{"fc00::/7", true},
		{"fd00::/8", true},
		{"fd00:1:2::/48", false},
	} {
		got := len(Settings{TrustedProxies: []string{c.r}}.Warnings()) > 0
		if got != c.wide {
			t.Errorf("%s: wide %v, want %v", c.r, got, c.wide)
		}
	}
}

func TestChanges(t *testing.T) {
	kinds := func(cs []Change) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Field+":"+c.Kind)
		}
		return strings.Join(out, ",")
	}
	for name, c := range map[string]struct {
		before, after Settings
		want          string
		relaxes       bool
	}{
		"nothing":                {Settings{}, Settings{}, "", false},
		"to block":               {Settings{}, Settings{Mode: "Block"}, "mode:tightens", false},
		"back to observe":        {Settings{Mode: "Block"}, Settings{}, "mode:relaxes", true},
		"built-in made explicit": {Settings{}, Settings{Mode: "Observe", Level: "Balanced", InspectBodyBytes: policy.DefaultInspectBodyBytes}, "", false},
		"level down":             {Settings{Level: "Strict"}, Settings{Level: "Relaxed"}, "level:relaxes", true},
		"level up":               {Settings{}, Settings{Level: "Strict"}, "level:tightens", false},
		"inspect less":           {Settings{}, Settings{InspectBodyBytes: 256 << 10}, "inspectBodyBytes:relaxes", true},
		"inspect more":           {Settings{}, Settings{InspectBodyBytes: 4 << 20}, "inspectBodyBytes:tightens", false},
		"proxy added":            {Settings{}, Settings{TrustedProxies: []string{"192.0.2.0/24"}}, "trustedProxies:relaxes", true},
		"proxy taken away":       {Settings{TrustedProxies: []string{"192.0.2.0/24"}}, Settings{}, "trustedProxies:availability", false},
		"proxy narrowed":         {Settings{TrustedProxies: []string{"192.0.2.0/24"}}, Settings{TrustedProxies: []string{"192.0.2.0/25"}}, "trustedProxies:availability", false},
		"proxy widened":          {Settings{TrustedProxies: []string{"192.0.2.0/25"}}, Settings{TrustedProxies: []string{"192.0.2.0/24"}}, "trustedProxies:relaxes", true},
		"proxy moved":            {Settings{TrustedProxies: []string{"192.0.2.0/24"}}, Settings{TrustedProxies: []string{"198.51.100.0/24"}}, "trustedProxies:relaxes,trustedProxies:availability", true},
		"same set reordered":     {Settings{TrustedProxies: []string{"192.0.2.0/24", "198.51.100.0/24"}}, Settings{TrustedProxies: []string{"198.51.100.0/24", "192.0.2.0/24"}}, "", false},
	} {
		cs := Changes(c.before, c.after)
		if got := kinds(cs); got != c.want || Relaxing(cs) != c.relaxes {
			t.Errorf("%s: %q relaxes %v", name, got, Relaxing(cs))
		}
	}
}

func TestWAF(t *testing.T) {
	w := Settings{Mode: "Block", Level: "Strict", InspectBodyBytes: 2 << 20}.WAF()
	if w.Mode != policy.ModeBlock || w.Level != policy.LevelStrict || w.InspectBodyBytes != 2<<20 {
		t.Errorf("%+v", w)
	}
	if f := (Settings{Mode: "Block"}).WAF().SetFields(); len(f) != 1 || f[0] != "mode" {
		t.Errorf("fields set: %v", f)
	}
	if f := (Settings{}).WAF().SetFields(); len(f) != 0 {
		t.Errorf("fields set: %v", f)
	}
}

func TestHistory(t *testing.T) {
	var h []Revision
	for i := range MaxHistory + 5 {
		h = ParseHistory(AddHistory(h, Revision{By: "admin", After: Settings{InspectBodyBytes: MinInspectBodyBytes + int64(i)}}))
	}
	if len(h) != MaxHistory || h[0].After.InspectBodyBytes != MinInspectBodyBytes+MaxHistory+4 {
		t.Errorf("%d kept, newest %+v", len(h), h[0])
	}
	if ParseHistory([]byte(`[{"after":{"mode":"Off"}}]`)) != nil || ParseHistory([]byte(`{`)) != nil || ParseHistory(nil) != nil {
		t.Error("a bad history read")
	}
}

// The largest history: 20 changes, each between two sets of 64 of the
// longest ranges, by a name of 256 bytes.
func TestHistoryFitsTheConfigMap(t *testing.T) {
	big := func(k int) Settings {
		s := Settings{Mode: "Block", Level: "Strict", InspectBodyBytes: MaxInspectBodyBytes}
		for i := range MaxTrustedProxies {
			s.TrustedProxies = append(s.TrustedProxies, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x17, 0x28, byte(k), byte(i), 0x9a, 0xbc}), 127).Masked().String())
		}
		return s
	}
	var h []Revision
	var b []byte
	for k := range MaxHistory + 3 {
		b = AddHistory(h, Revision{By: strings.Repeat("a", 256), Before: big(k), After: big(k + 1), Relaxes: true})
		h = ParseHistory(b)
		if h == nil {
			t.Fatalf("change %d: the history does not read back (%d bytes)", k, len(b))
		}
	}
	t.Logf("%d changes in %d bytes", len(h), len(b))
	if len(h) != MaxHistory || len(b) > MaxHistoryBytes {
		t.Errorf("%d changes, %d bytes", len(h), len(b))
	}
}

// Review L-5 and L-1: a range moved inside a wider one is a change that
// rebuilds listeners; an inspection limit past 2 MiB says what it costs; one
// bad entry of a history does not cost the others.
func TestChangesAndHistoryAfterReview(t *testing.T) {
	cs := Changes(Settings{TrustedProxies: []string{"10.0.0.0/8"}}, Settings{TrustedProxies: []string{"10.0.0.0/8", "10.0.4.0/24"}})
	if len(cs) != 1 || cs[0].Kind != Reconnects || Relaxing(cs) {
		t.Errorf("%+v", cs)
	}
	cs = Changes(Settings{}, Settings{InspectBodyBytes: 4 << 20})
	if len(cs) != 1 || !strings.Contains(cs[0].Note, "2 MiB") || cs[0].Kind != Tightens {
		t.Errorf("%+v", cs)
	}
	if cs = Changes(Settings{}, Settings{InspectBodyBytes: 2 << 20}); strings.Contains(cs[0].Note, "2 MiB") {
		t.Errorf("at 2 MiB: %+v", cs)
	}
	good := Revision{By: "admin", After: Settings{Mode: "Block"}}
	b := AddHistory(nil, good)
	mixed := []byte(`[{"by":"x","after":{"mode":"Off"},"before":{},"relaxes":false,"time":"2026-11-28T00:00:00Z"},` + string(b[1:]))
	if h := ParseHistory(mixed); len(h) != 1 || h[0].After.Mode != "Block" {
		t.Errorf("%+v", h)
	}
}
