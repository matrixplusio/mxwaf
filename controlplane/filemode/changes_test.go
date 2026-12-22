package filemode

import (
	"strings"
	"testing"
)

func TestChanges(t *testing.T) {
	before := `{"gateways":[{"name":"main","waf":{"mode":"Block"},"ipGroups":[{"name":"office","cidrs":["192.0.2.0/24"]}],
		"listeners":[{"name":"https","port":443,"tls":{"certificate":"/etc/mxwaf/a.crt"}}]}]}`
	after := `{"gateways":[{"name":"main","waf":{"mode":"Observe"},"ipGroups":[{"name":"office","cidrs":["192.0.2.0/25"]},{"name":"walk","cidrs":["198.51.100.1"]}],
		"listeners":[{"name":"https","port":443,"tls":{"certificate":"/etc/mxwaf/b.crt"}}]}]}`
	got := strings.Join(Changes([]byte(before), []byte(after)), "\n")
	want := "gateways[main].ipGroups[office].cidrs: changed\ngateways[main].ipGroups[walk]: added\n" +
		"gateways[main].listeners[https].tls.certificate: changed\ngateways[main].waf.mode: changed"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// Never a value: neither path of the certificate is in it.
	if strings.Contains(got, ".crt") || strings.Contains(got, "192.0.2") {
		t.Errorf("a value in the summary: %s", got)
	}
	// Same file, nothing; lists without names by position.
	if c := Changes([]byte(before), []byte(before)); len(c) != 0 {
		t.Errorf("unchanged: %v", c)
	}
	if c := Changes([]byte(`{"a":[1,2]}`), []byte(`{"a":[1,3]}`)); strings.Join(c, ",") != "a: changed" {
		t.Errorf("unnamed list: %v", c)
	}
	// Order is a change: routes equally specific are tried in it.
	if c := Changes([]byte(`{"routes":[{"name":"a"},{"name":"b"}]}`), []byte(`{"routes":[{"name":"b"},{"name":"c"},{"name":"a"}]}`)); strings.Join(c, ",") != "routes[c]: added,routes: reordered" {
		t.Errorf("reordered: %v", c)
	}
	if c := Changes([]byte(`{"routes":[{"name":"a"},{"name":"b"}]}`), []byte(`{"routes":[{"name":"a"},{"name":"c"},{"name":"b"}]}`)); strings.Join(c, ",") != "routes[c]: added" {
		t.Errorf("an insertion is no reordering: %v", c)
	}
	// Bounded.
	var b strings.Builder
	b.WriteString(`{"x":{`)
	for i := range 100 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"k` + strings.Repeat("z", 300) + string(rune('a'+i%26)) + strings.Repeat("y", i) + `":1`)
	}
	b.WriteString("}}")
	c := Changes([]byte(`{}`), []byte(b.String()))
	if len(c) != 1 {
		t.Fatalf("an added section is one line: %d", len(c))
	}
	many := Changes([]byte(`{"x":{}}`), []byte(b.String()))
	if len(many) != maxChanges+1 || !strings.HasPrefix(many[maxChanges], "… 70 more") {
		t.Errorf("not bounded: %d %q", len(many), many[len(many)-1])
	}
	for _, l := range many {
		if len(l) > maxChangeLen+len("…") {
			t.Errorf("long line: %d", len(l))
		}
	}
}
