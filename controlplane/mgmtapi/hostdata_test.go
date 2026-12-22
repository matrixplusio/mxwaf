package mgmtapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/geoip"
	"github.com/matrixplusio/mxwaf/controlplane/traffic/mmdbtest"
)

func auditHas(audit []string, resource, outcome string) bool {
	for _, line := range audit {
		if strings.Contains(line, `"resource":"`+resource+`"`) && strings.Contains(line, `"outcome":"`+outcome+`"`) {
			return true
		}
	}
	return false
}

func tokenAsk(h http.Handler, method, target, contentType string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://localhost"+target, bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Authorization", "Bearer "+goodToken)
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// On a host the statistics' switch is kept in a file of the control plane's
// own: administrator accounts change it, over the version they read, and
// every change is audited.
func TestHostTrafficSwitch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "traffic"}
	store := &KubeTrafficSwitch{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "traffic"}
	on := false
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.TrafficSwitch = store
		c.TrafficOn = func() bool { return on }
	})

	w := hostAsk(h, "GET", "/api/v1/info", viewerSession, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"traffic":{"enabled":false,"regions":false,"switchable":true}`) {
		t.Fatalf("info: %d %s", w.Code, w.Body)
	}
	w = hostAsk(h, "GET", "/api/v1/settings/traffic", viewerSession, "")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"enabled":false,"resourceVersion":"0"}` {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	body := `{"enabled":true,"resourceVersion":"0"}`
	if w := hostAsk(h, "PUT", "/api/v1/settings/traffic", viewerSession, body); w.Code != 403 {
		t.Errorf("viewer: %d %s", w.Code, w.Body)
	}
	if w := tokenAsk(h, "PUT", "/api/v1/settings/traffic", "application/json", []byte(body)); w.Code != 403 {
		t.Errorf("token: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a refused write made the file")
	}
	if w := hostAsk(h, "PUT", "/api/v1/settings/traffic", testSession, `{"resourceVersion":"0"}`); w.Code != 400 {
		t.Errorf("no enabled: %d %s", w.Code, w.Body)
	}
	if w := hostAsk(h, "PUT", "/api/v1/settings/traffic", testSession, `{"enabled":true,"resourceVersion":"3"}`); w.Code != 409 {
		t.Errorf("stale: %d %s", w.Code, w.Body)
	}
	w = hostAsk(h, "PUT", "/api/v1/settings/traffic", testSession, body)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"resourceVersion":"1"`) {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	if got, version, err := store.Get(t.Context()); err != nil || !got || version != "1" {
		t.Fatalf("stored: %v %q %v", got, version, err)
	}
	if !auditHas(*audit, trafficResource, "applied") {
		t.Errorf("no audit record: %v", *audit)
	}
	on = true
	if w := hostAsk(h, "GET", "/api/v1/info", viewerSession, ""); !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Errorf("info after: %s", w.Body)
	}
	// A file written past the API is shown off, and can be written over.
	if err := os.WriteFile(path, []byte(`{"configMap":{"version":4,"data":{"traffic.json":"yes"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := hostAsk(h, "GET", "/api/v1/settings/traffic", viewerSession, ""); !strings.Contains(w.Body.String(), `"problem":"unreadable"`) || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Errorf("unreadable: %s", w.Body)
	}
	// The statistics are served on a host: without an event store they
	// answer 503, not 404.
	if w := hostAsk(h, "GET", "/api/v1/traffic/summary?platform=true", viewerSession, ""); w.Code != 503 {
		t.Errorf("summary: %d %s", w.Code, w.Body)
	}
}

func TestTrafficSwitchSaysWhyItHasNoEffect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "traffic"}
	store := &KubeTrafficSwitch{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "traffic"}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.TrafficSwitch = store
		c.TrafficOn = func() bool { return false }
		c.TrafficBlocked = "no-key"
	})
	// Off, nothing to say.
	if w := hostAsk(h, "GET", "/api/v1/settings/traffic", viewerSession, ""); strings.Contains(w.Body.String(), "problem") {
		t.Errorf("off: %s", w.Body)
	}
	w := hostAsk(h, "PUT", "/api/v1/settings/traffic", testSession, `{"enabled":true,"resourceVersion":"0"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"problem":"no-key"`) {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	if w := hostAsk(h, "GET", "/api/v1/settings/traffic", viewerSession, ""); !strings.Contains(w.Body.String(), `"enabled":true`) || !strings.Contains(w.Body.String(), `"problem":"no-key"`) {
		t.Errorf("get: %s", w.Body)
	}
}

func TestTrafficSwitchNotInACluster(t *testing.T) {
	h, _, _ := hostServer(t)
	if w := hostAsk(h, "GET", "/api/v1/settings/traffic", viewerSession, ""); w.Code != 404 {
		t.Errorf("without a store: %d", w.Code)
	}
	if w := hostAsk(h, "GET", "/api/v1/settings/geoip", viewerSession, ""); w.Code != 404 {
		t.Errorf("without a store: %d", w.Code)
	}
}

func uploadAsk(h http.Handler, session, contentType string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://localhost/api/v1/settings/geoip/upload?name=mine.mmdb", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1"
	r.AddCookie(&http.Cookie{Name: fileSessionCookie, Value: session})
	r.Header.Set(csrfHeader, accounts.CSRFToken(session))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHostGeoIP(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := &geoip.Store{Dir: dir}
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.GeoIP = store })
	w := hostAsk(h, "GET", "/api/v1/settings/geoip", viewerSession, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"available":false`) || !strings.Contains(w.Body.String(), `"source":"none"`) {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	db := mmdbtest.Build("DBIP-Country-Lite", 1766000000, map[string]string{"1.1.1.0/24": "AU"})
	if w := uploadAsk(h, viewerSession, "application/octet-stream", db); w.Code != 403 {
		t.Errorf("viewer: %d %s", w.Code, w.Body)
	}
	if w := tokenAsk(h, "POST", "/api/v1/settings/geoip/upload", "application/octet-stream", db); w.Code != 403 {
		t.Errorf("token: %d %s", w.Code, w.Body)
	}
	if w := tokenAsk(h, "POST", "/api/v1/settings/geoip/download", "", nil); w.Code != 403 {
		t.Errorf("token download: %d %s", w.Code, w.Body)
	}
	if w := uploadAsk(h, testSession, "application/json", db); w.Code != 415 {
		t.Errorf("json: %d %s", w.Code, w.Body)
	}
	if w := uploadAsk(h, testSession, "application/octet-stream", []byte("not a database")); w.Code != 422 {
		t.Errorf("bad file: %d %s", w.Code, w.Body)
	}
	if !auditHas(*audit, geoipResource, "refused") {
		t.Errorf("a refused upload is not audited: %v", *audit)
	}
	w = uploadAsk(h, testSession, "application/octet-stream", db)
	if w.Code != 200 {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	var v geoipView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || !v.Available || v.Source != geoip.SourceUpload || v.FileName != "mine.mmdb" ||
		v.UpdatedBy == "" || v.Attribution != "IP Geolocation by DB-IP" || v.AttributionURL != "https://db-ip.com" {
		t.Fatalf("after upload: %+v %v", v, err)
	}
	if !auditHas(*audit, geoipResource, "applied") || !strings.Contains(strings.Join(*audit, "\n"), v.SHA256) {
		t.Errorf("no audit record with the digest: %v", *audit)
	}
	// Too large is refused before it is read.
	r := httptest.NewRequest("POST", "https://localhost/api/v1/settings/geoip/upload", strings.NewReader("x"))
	r.RemoteAddr = "127.0.0.1:1"
	r.AddCookie(&http.Cookie{Name: fileSessionCookie, Value: testSession})
	r.Header.Set(csrfHeader, accounts.CSRFToken(testSession))
	r.Header.Set("Content-Type", "application/octet-stream")
	r.ContentLength = geoip.MaxSent + 1
	big := httptest.NewRecorder()
	h.ServeHTTP(big, r)
	if big.Code != 413 {
		t.Errorf("too large: %d %s", big.Code, big.Body)
	}
}

type fakeGeoIP struct{ err error }

func (f fakeGeoIP) Status() geoip.Status { return geoip.Status{Source: geoip.SourceNone} }
func (f fakeGeoIP) Download(context.Context, bool, string) (geoip.Status, error) {
	return geoip.Status{}, f.err
}
func (f fakeGeoIP) Upload(context.Context, io.Reader, string, string) (geoip.Status, error) {
	return geoip.Status{}, f.err
}

func TestHostGeoIPDownloadAnswers(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
	}{
		{geoip.ErrBusy, 409},
		{errors.Join(geoip.ErrFetch, errors.New("x")), 502},
		{geoip.ErrTooLarge, 413},
		{errors.Join(geoip.ErrInvalid, errors.New("x")), 422},
		{errors.New("disk full"), 503},
	} {
		h, _, audit := hostServerWith(t, func(cfg *Config, _ *filemode.Runner) { cfg.GeoIP = fakeGeoIP{c.err} })
		if w := hostAsk(h, "POST", "/api/v1/settings/geoip/download", testSession, `{"force":true}`); w.Code != c.code {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body)
		}
		if w := hostAsk(h, "POST", "/api/v1/settings/geoip/download", testSession, ""); w.Code != c.code {
			t.Errorf("%v, no body: %d %s", c.err, w.Code, w.Body)
		}
		found := false
		for _, line := range *audit {
			if strings.Contains(line, `"resource":"`+geoipResource+`"`) && strings.Contains(line, `"event":"write"`) {
				found = true
			}
		}
		if !found {
			t.Errorf("%v: not audited: %v", c.err, *audit)
		}
	}
}

// Every body is held to 1 MiB, but for the region database's upload.
func TestBodyLimit(t *testing.T) {
	h := bodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}))
	body := bytes.Repeat([]byte("a"), 2<<20)
	for path, want := range map[string]int{GeoIPUploadPath: 200, apiPrefix + "/host/config": 413, GeoIPUploadPath + "/x": 413} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewReader(body)))
		if w.Code != want {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("PUT", GeoIPUploadPath, bytes.NewReader(body)))
	if w.Code != 413 {
		t.Errorf("PUT: %d", w.Code)
	}
}
