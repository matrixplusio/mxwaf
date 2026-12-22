package mgmtapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
)

// On a host the block page's look is kept in a file of the control plane's
// own, read and written as in a cluster: administrators read and change it,
// others are refused, every change is audited.
func TestHostAppearance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appearance.json")
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "appearance", Secret: "appearance"}
	store := &KubeAppearance{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "appearance"}
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.Appearance = store })

	w := hostAsk(h, "GET", "/api/v1/info", viewerSession, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"appearance":true`) {
		t.Fatalf("info: %d %s", w.Code, w.Body)
	}
	w = hostAsk(h, "GET", "/api/v1/settings/appearance", testSession, "")
	if w.Code != 200 {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	var v appearanceView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.ResourceVersion != "0" || !v.Settings.IsZero() || v.Problem != "" {
		t.Fatalf("before any write: %+v", v)
	}
	// The default error pages, to show and start an edit from.
	if len(v.ErrorPages) != 4 || v.ErrorPages[0].Status != 404 || v.ErrorPages[3].Status != 504 || v.ErrorPages[1].ContentType != "text/html" || !strings.Contains(v.ErrorPages[2].Body, `data-s="503"`) {
		t.Fatalf("error pages: %d", len(v.ErrorPages))
	}
	body := `{"title":"访问被拒绝","siteName":"示例商城","resourceVersion":"0"}`
	if w := hostAsk(h, "PUT", "/api/v1/settings/appearance", viewerSession, body); w.Code != 403 {
		t.Errorf("viewer: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a refused write made the file")
	}
	if w := hostAsk(h, "PUT", "/api/v1/settings/appearance", testSession, `{"title":"x","resourceVersion":"7"}`); w.Code != 409 {
		t.Errorf("stale version: %d %s", w.Code, w.Body)
	}
	if w := hostAsk(h, "PUT", "/api/v1/settings/appearance", testSession, `{"brandColor":"red","resourceVersion":"0"}`); w.Code != 422 {
		t.Errorf("invalid: %d %s", w.Code, w.Body)
	}
	w = hostAsk(h, "PUT", "/api/v1/settings/appearance", testSession, body)
	if w.Code != 200 {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v", info, err)
	}
	s, version, err := store.Get(t.Context())
	if err != nil || s.Title != "访问被拒绝" || s.SiteName != "示例商城" || version != "1" {
		t.Fatalf("stored: %+v %q %v", s, version, err)
	}
	found := false
	for _, line := range *audit {
		if strings.Contains(line, `"resource":"`+appearanceResource+`"`) && strings.Contains(line, `"outcome":"applied"`) {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit record of the change: %v", *audit)
	}
}

// A look stored but left out of some gateways is said so in GET, with
// where.
func TestHostAppearanceLeftOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appearance.json")
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "appearance", Secret: "appearance"}
	store := &KubeAppearance{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "appearance"}
	leftOut := []string{"edge"}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.Appearance = store
		c.AppearanceLeftOut = func() []string { return leftOut }
	})
	get := func() appearanceView {
		t.Helper()
		w := hostAsk(h, "GET", "/api/v1/settings/appearance", testSession, "")
		var v appearanceView
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("get: %d %s", w.Code, w.Body)
		}
		return v
	}
	if v := get(); v.Problem != "left-out" || len(v.LeftOutOn) != 1 || v.LeftOutOn[0] != "edge" {
		t.Errorf("left out: %+v", v)
	}
	leftOut = nil
	if v := get(); v.Problem != "" || v.LeftOutOn != nil {
		t.Errorf("in use everywhere: %+v", v)
	}
}
