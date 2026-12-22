package mgmtapi

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/filemode"
)

// A write says whether the proxies took it: a proxy refusing an update
// keeps running the old one, which the page must not call in effect.
func TestHostWriteSaysWhatTheProxiesDid(t *testing.T) {
	var answers atomic.Value
	asked := atomic.Int32{}
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.Acceptance = func(g string) string {
			if g != "edge" {
				t.Errorf("asked about %q", g)
			}
			n := asked.Add(1)
			seq := answers.Load().([]string)
			if int(n) > len(seq) {
				return seq[len(seq)-1]
			}
			return seq[n-1]
		}
	})
	for _, c := range []struct {
		seq  []string
		mode string
		want string
	}{
		{[]string{"unconfirmed", "unconfirmed", "no"}, "Observe", "accepted"},
		{[]string{"unconfirmed", "refused"}, "Block", "refused"},
		{[]string{"unknown", "no"}, "Observe", "accepted"},
	} {
		answers.Store(c.seq)
		asked.Store(0)
		_, base := hostRead(t, h)
		w := hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(hostDoc(c.mode), base, true, "tuning"))
		if w.Code != 200 {
			t.Fatalf("%v: %d %s", c.seq, w.Code, w.Body)
		}
		var out struct{ Proxies string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Proxies != c.want {
			t.Errorf("%v: %s", c.seq, w.Body)
		}
		if last := (*audit)[len(*audit)-1]; !strings.Contains(last, `"proxies":"`+c.want+`"`) {
			t.Errorf("audit %s", last)
		}
	}

	// The same file again delivers nothing new and asks nothing.
	answers.Store([]string{"refused"})
	asked.Store(0)
	doc, base := hostRead(t, h)
	w := hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(string(doc), base, false, ""))
	if w.Code != 200 || strings.Contains(w.Body.String(), "proxies") || asked.Load() != 0 {
		t.Errorf("unchanged: %d %s, asked %d", w.Code, w.Body, asked.Load())
	}
}
