package fileconfig

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func withGroups(groups, gatewayAccess, routeAccess string) string {
	doc := strings.Replace(good, `{
  "gateways": [{`, `{
  "ipGroups": [`+groups+`],
  "gateways": [{`, 1)
	if gatewayAccess != "" {
		doc = strings.Replace(doc, `"waf": {"mode": "Block", "level": "Strict"},`, `"waf": {"mode": "Block", "level": "Strict"}, "access": `+gatewayAccess+`,`, 1)
	}
	if routeAccess != "" {
		doc = strings.Replace(doc, `"waf": {"mode": "Observe", "excludedRules": [942100]}}`, `"waf": {"mode": "Observe", "excludedRules": [942100]}, "access": `+routeAccess+`}`, 1)
	}
	return doc
}

// Groups are expanded into the lists that name them, each entry once and in
// canonical form, alongside the entries written inline.
func TestIPGroupsExpand(t *testing.T) {
	doc := withGroups(`{"name":"office","description":"offices","entries":["192.0.2.0/24","2001:db8::1"]},
		{"name":"scanners","entries":["198.51.100.7","198.51.100.7/32"]},{"name":"empty","entries":[]}`,
		`{"deny":["203.0.113.9"],"denyGroups":["scanners"]}`, `{"allow":["192.0.2.0/24"],"allowGroups":["office"]}`)
	gws, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	effs, diags := policy.Resolve(gws[0].Access, gws[0].Attachments)
	if len(diags) != 0 {
		t.Fatal(diags)
	}
	web, api := effs[0].Spec, effs[1].Spec
	if web.Allow != nil || !reflect.DeepEqual(web.Deny, []string{"198.51.100.7/32", "203.0.113.9/32"}) {
		t.Errorf("web: allow %v deny %v", web.Allow, web.Deny)
	}
	if !reflect.DeepEqual(api.Allow, []string{"192.0.2.0/24", "2001:db8::1/128"}) {
		t.Errorf("api allow: %v", api.Allow)
	}
	// An allow list made of empty groups lets nobody through.
	gws, err = Parse([]byte(withGroups(`{"name":"empty","entries":[]}`, "", `{"allowGroups":["empty"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	effs, _ = policy.Resolve(gws[0].Access, gws[0].Attachments)
	if a := effs[1].Spec.Allow; a == nil || len(a) != 0 {
		t.Errorf("empty allow group: %v", a)
	}
}

// Every mistake about groups refuses the file: a list never silently loses
// the addresses a group was meant to add.
func TestIPGroupsRefused(t *testing.T) {
	many := make([]string, MaxIPGroupEntries+1)
	for i := range many {
		many[i] = fmt.Sprintf(`"10.%d.%d.0/24"`, i/256, i%256)
	}
	big := make([]string, 5)
	for g := range big {
		e := make([]string, 1000)
		for i := range e {
			e[i] = fmt.Sprintf(`"10.%d.%d.%d"`, g, i/256, i%256)
		}
		big[g] = fmt.Sprintf(`{"name":"g%d","entries":[%s]}`, g, strings.Join(e, ","))
	}
	groupsMany := make([]string, MaxIPGroups+1)
	for i := range groupsMany {
		groupsMany[i] = fmt.Sprintf(`{"name":"g%d","entries":[]}`, i)
	}
	for name, tc := range map[string]struct{ doc, want string }{
		"missing":           {withGroups(`{"name":"a","entries":[]}`, `{"denyGroups":["b"]}`, ""), "does not exist"},
		"named twice":       {withGroups(`{"name":"a","entries":["192.0.2.1"]}`, `{"denyGroups":["a","a"]}`, ""), "named more than once"},
		"defined twice":     {withGroups(`{"name":"a","entries":[]},{"name":"a","entries":[]}`, "", ""), "defined twice"},
		"bad name":          {withGroups(`{"name":"Office","entries":[]}`, "", ""), "lower-case"},
		"bad entry":         {withGroups(`{"name":"a","entries":["10.0.0.1/8"]}`, `{"denyGroups":["a"]}`, ""), "entry"},
		"bad entry unused":  {withGroups(`{"name":"a","entries":["not-an-address"]}`, "", ""), "entry"},
		"too many entries":  {withGroups(`{"name":"a","entries":[`+strings.Join(many, ",")+`]}`, "", ""), "more than 1024 entries"},
		"too many groups":   {withGroups(strings.Join(groupsMany, ","), "", ""), "more than 64 IP groups"},
		"expanded too long": {withGroups(strings.Join(big, ","), `{"denyGroups":["g0","g1","g2","g3","g4"]}`, ""), "more than 4096 entries"},
		"unknown field":     {withGroups(`{"name":"a","entries":[],"namespace":"x"}`, "", ""), ""},
		"bidi description":  {withGroups(`{"name":"a","description":"of\u202efices","entries":[]}`, "", ""), "only printable"},
		"two lines":         {withGroups(`{"name":"a","description":"a\nb","entries":[]}`, "", ""), "only printable"},
		"description bytes": {withGroups(`{"name":"a","description":"`+strings.Repeat("办", 86)+`","entries":[]}`, "", ""), "longer than 256 bytes"},
	} {
		_, err := Parse([]byte(tc.doc))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Widening an allow group, or narrowing a deny group, is a relaxation of the
// lists that name it, judged as if written inline.
func TestIPGroupChangesRelax(t *testing.T) {
	parse := func(entries string) []Gateway {
		t.Helper()
		gws, err := Parse([]byte(withGroups(`{"name":"office","entries":[`+entries+`]}`, "", `{"allowGroups":["office"]}`)))
		if err != nil {
			t.Fatal(err)
		}
		return gws
	}
	narrow, wide := parse(`"192.0.2.0/24"`), parse(`"192.0.2.0/24","198.51.100.0/24"`)
	if rs := Relaxations(narrow, wide); len(rs) == 0 {
		t.Error("an address added to an allow group was not a relaxation")
	}
	if rs := Relaxations(wide, narrow); len(rs) != 0 {
		t.Errorf("narrowing an allow group relaxed: %v", rs)
	}
	deny := func(entries string) []Gateway {
		gws, err := Parse([]byte(withGroups(`{"name":"bad","entries":[`+entries+`]}`, `{"denyGroups":["bad"]}`, "")))
		if err != nil {
			t.Fatal(err)
		}
		return gws
	}
	if rs := Relaxations(deny(`"203.0.113.0/24"`), deny(``)); len(rs) == 0 {
		t.Error("an address taken from a deny group was not a relaxation")
	}
}

// worstGroupsDoc names four full groups on each of routes routes.
func worstGroupsDoc(gateways, routes int) string {
	var b strings.Builder
	b.WriteString(`{"ipGroups":[`)
	for g := 0; g < 4; g++ {
		if g > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":"g%d","entries":[`, g)
		for i := 0; i < MaxIPGroupEntries; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"10.%d.%d.%d/26"`, g, i/4, (i%4)*64)
		}
		b.WriteString(`]}`)
	}
	b.WriteString(`],"gateways":[`)
	for gw := 0; gw < gateways; gw++ {
		if gw > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":"gw%d","listeners":[{"name":"http","port":%d,"routes":[`, gw, 8000+gw)
		for r := 0; r < routes; r++ {
			if r > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"name":"r%d","pathPrefix":"/%d","backend":{"name":"b","endpoints":[{"host":"10.9.0.1","port":80}]},"access":{"allowGroups":["g0","g1","g2","g3"]}}`, r, r)
		}
		b.WriteString(`]}]}`)
	}
	b.WriteString(`]}`)
	return b.String()
}

// Review H-1: groups named on many routes are bounded in all, so a short
// file cannot expand into gigabytes. The worst file accepted parses and is
// judged within a bound of time and memory; past it, the file is refused
// cheaply.
func TestIPGroupExpansionBounded(t *testing.T) {
	per := 4 * MaxIPGroupEntries
	most := MaxGroupExpansion / per
	measure := func(doc string) (time.Duration, uint64, error) {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		start := time.Now()
		before, err := Parse([]byte(doc))
		if err == nil {
			after, _ := Parse([]byte(doc))
			Relaxations(before, after)
		}
		el := time.Since(start)
		runtime.ReadMemStats(&m1)
		return el, (m1.TotalAlloc - m0.TotalAlloc) >> 20, err
	}
	el, mib, err := measure(worstGroupsDoc(1, most))
	if err != nil {
		t.Fatalf("at the bound: %v", err)
	}
	t.Logf("%d routes at the bound: %v, %d MiB allocated", most, el, mib)
	if mib > 100 || el > timeScale*time.Second {
		t.Errorf("at the bound: %v, %d MiB", el, mib)
	}
	for _, c := range []struct{ gws, routes int }{{1, most + 1}, {1, 5000}, {4, 5000}} {
		doc := worstGroupsDoc(c.gws, c.routes)
		el, mib, err := measure(doc)
		if err == nil || !strings.Contains(err.Error(), "more than 400000 entries in all") {
			t.Fatalf("%+v accepted: %v", c, err)
		}
		// What the same routes cost with one inline entry each in place of
		// the four groups: naming the groups may add little to it.
		plain := strings.ReplaceAll(doc, `"allowGroups":["g0","g1","g2","g3"]`, `"allow":["10.0.0.0/8"]`)
		bel, bmib, _ := measure(plain)
		t.Logf("%+v refused: %v, %d MiB; without groups %v, %d MiB", c, el, mib, bel, bmib)
		if mib > bmib+50 || el > bel+timeScale*time.Second {
			t.Errorf("%+v refused at a cost: %v, %d MiB against %v, %d MiB", c, el, mib, bel, bmib)
		}
	}
	// Deny groups count toward the same bound.
	deny := strings.ReplaceAll(worstGroupsDoc(1, 2000), `"allowGroups"`, `"denyGroups"`)
	if _, _, err := measure(deny); err == nil || !strings.Contains(err.Error(), "more than 400000 entries in all") {
		t.Errorf("deny groups past the bound accepted: %v", err)
	}
	// A route naming a group many times is refused without a quadratic walk.
	refs := strings.Repeat(`"g0",`, 100000) + `"g0"`
	doc := strings.Replace(worstGroupsDoc(1, 1), `["g0","g1","g2","g3"]`, "["+refs+"]", 1)
	start := time.Now()
	if _, err := Parse([]byte(doc)); err == nil || time.Since(start) > timeScale*time.Second {
		t.Errorf("many references: %v in %v", err, time.Since(start))
	}
}

// No entry or group name, whatever bytes it holds, makes a route share
// another's expansion: a bad entry or name after a good one is refused as
// when alone (review L-A).
func TestIPGroupCacheKeysAreExact(t *testing.T) {
	route := func(name, access string) string {
		return fmt.Sprintf(`{"name":"%s","pathPrefix":"/%s","backend":{"name":"b","endpoints":[{"host":"10.9.0.1","port":80}]},"access":%s}`, name, name, access)
	}
	doc := func(a, b string) string {
		return `{"ipGroups":[{"name":"g0","entries":["192.0.2.0/24"]},{"name":"g1","entries":["198.51.100.0/24"]}],"gateways":[{"name":"gw","listeners":[{"name":"http","port":8080,"routes":[` +
			route("a", a) + "," + route("b", b) + `]}]}]}`
	}
	for name, c := range map[string][2]string{
		"NUL entry after valid": {`{"allow":["10.0.0.1","10.0.0.2"],"allowGroups":["g0"]}`, `{"allow":["10.0.0.1\u000010.0.0.2"],"allowGroups":["g0"]}`},
		"NUL ref after valid":   {`{"allow":["10.0.0.1"],"allowGroups":["g0","g1"]}`, `{"allow":["10.0.0.1"],"allowGroups":["g0\u0000g1"]}`},
		"deny NUL after valid":  {`{"deny":["10.0.0.1","10.0.0.2"],"denyGroups":["g0"]}`, `{"deny":["10.0.0.1\u000010.0.0.2"],"denyGroups":["g0"]}`},
		"length-like entries":   {`{"allow":["1:a"],"allowGroups":["g0"]}`, `{"allow":["1:a","1:"],"allowGroups":["g0"]}`},
	} {
		if _, err := Parse([]byte(doc(c[0], c[1]))); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// The same lists twice still share one expansion, and are accepted.
	same := `{"allow":["10.0.0.1"],"allowGroups":["g0","g1"]}`
	if _, err := Parse([]byte(doc(same, same))); err != nil {
		t.Errorf("the same list twice: %v", err)
	}
}
