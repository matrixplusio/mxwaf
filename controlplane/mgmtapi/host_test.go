package mgmtapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func hostDoc(mode string) string {
	return `{"gateways":[{"name":"edge","waf":{"mode":"` + mode + `"},"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
}

func hostServer(t *testing.T) (http.Handler, *filemode.Runner, *[]string) {
	t.Helper()
	return hostServerWith(t, nil)
}

func hostServerWith(t *testing.T, more func(*Config, *filemode.Runner)) (http.Handler, *filemode.Runner, *[]string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "mxwaf.json")
	if err := os.WriteFile(path, []byte(hostDoc("Block")), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &filemode.Runner{
		Path:       path,
		Rules:      []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}},
		Publish:    func(context.Context, *snapshot.Snapshot) error { return nil },
		HistoryDir: filepath.Join(dir, "history"),
		UploadDir:  filepath.Join(dir, "uploads"),
	}
	for _, d := range []string{r.HistoryDir, r.UploadDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(dir, "token")
	writeToken(t, tokPath, goodToken, 0o600)
	tok, err := NewStaticToken(tokPath, logr.Discard())
	if err != nil {
		t.Fatal(err)
	}
	var audit []string
	source := func() FileState {
		applied, problem := r.Effect()
		var out FileState
		for _, a := range applied {
			out.Gateways = append(out.Gateways, FileGateway{Gateway: a.Gateway, Snapshot: a.Snapshot})
		}
		out.Problem = problem
		return out
	}
	cfg := Config{Authn: tok, File: source, Host: r, Accounts: testAccounts(), Audit: recorder{&audit}, Log: logr.Discard()}
	if more != nil {
		more(&cfg, r)
	}
	h := mustHandler(t, cfg)
	return h, r, &audit
}

func hostAsk(h http.Handler, method, target, session, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://localhost"+target, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1"
	if session != "" {
		r.AddCookie(&http.Cookie{Name: fileSessionCookie, Value: session})
		r.Header.Set(csrfHeader, accounts.CSRFToken(session))
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func hostRead(t *testing.T, h http.Handler) (doc json.RawMessage, digest string) {
	t.Helper()
	w := hostAsk(h, "GET", "/api/v1/host/config", viewerSession, "")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var v struct {
		Document json.RawMessage `json:"document"`
		Digest   string          `json:"digest"`
		InEffect bool            `json:"inEffect"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || !v.InEffect {
		t.Fatalf("%v %s", err, w.Body)
	}
	return v.Document, v.Digest
}

func putBody(doc, base string, confirm bool, reason string) string {
	b, _ := json.Marshal(map[string]any{"document": json.RawMessage(doc), "base": base, "confirmRelax": confirm, "reason": reason})
	return string(b)
}

func TestHostConfigWrite(t *testing.T) {
	h, r, audit := hostServer(t)
	_, base := hostRead(t, h)

	// Only an administrator of all namespaces writes; the token only reads.
	for name, session := range map[string]string{"viewer": viewerSession, "narrow": narrowSession} {
		if w := hostAsk(h, "PUT", "/api/v1/host/config", session, putBody(hostDoc("Block"), base, false, "")); w.Code != 403 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	tokReq := httptest.NewRequest("PUT", "https://localhost/api/v1/host/config", strings.NewReader(putBody(hostDoc("Block"), base, false, "")))
	tokReq.Header.Set("Authorization", "Bearer "+goodToken)
	tokReq.Header.Set("Content-Type", "application/json")
	tw := httptest.NewRecorder()
	h.ServeHTTP(tw, tokReq)
	if tw.Code != 403 {
		t.Errorf("token write: %d", tw.Code)
	}

	// Check lists the relaxation; a write without confirming it is refused.
	w := hostAsk(h, "POST", "/api/v1/host/config/check", testSession, `{"document":`+hostDoc("Observe")+`}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"WAF mode: block → observe"`) {
		t.Fatalf("check: %d %s", w.Code, w.Body)
	}
	w = hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(hostDoc("Observe"), base, true, ""))
	if w.Code != 409 || !strings.Contains(w.Body.String(), problemRelaxes) {
		t.Fatalf("no reason: %d %s", w.Code, w.Body)
	}
	if w = hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(hostDoc("Observe"), base, true, "tuning")); w.Code != 200 {
		t.Fatalf("confirmed: %d %s", w.Code, w.Body)
	}
	if last := (*audit)[len(*audit)-1]; !strings.Contains(last, `"reason":"tuning"`) || !strings.Contains(last, `"caller":"mxwaf-account:admin"`) {
		t.Errorf("audit: %s", last)
	}
	data, _ := os.ReadFile(r.Path)
	if !strings.Contains(string(data), "\n  \"gateways\": [") {
		t.Errorf("not laid out: %s", data)
	}
	// The old digest no longer writes.
	if w = hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(hostDoc("Block"), base, false, "")); w.Code != 409 || !strings.Contains(w.Body.String(), problemChanged) {
		t.Errorf("stale base: %d %s", w.Code, w.Body)
	}
	// An invalid document is 422 and leaves the file.
	_, base = hostRead(t, h)
	if w = hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(`{"gateways":[{"name":"Bad Name"}]}`, base, false, "")); w.Code != 422 {
		t.Errorf("invalid: %d %s", w.Code, w.Body)
	}
}

// Each admin may write a few times a second; the cases below start
// from a fresh limiter.
func TestHostConfigPathAndCheck(t *testing.T) {
	h, _, _ := hostServer(t)
	_, base := hostRead(t, h)
	// A path the file in effect does not name, outside uploads, is refused.
	evil := strings.Replace(hostDoc("Block"), `"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}`,
		`"backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":443}],"tls":{"serverName":"web","caFile":"/etc/shadow"}}`, 1)
	if w := hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(evil, base, true, "x")); w.Code != 422 || !strings.Contains(w.Body.String(), "uploaded") {
		t.Errorf("path: %d %s", w.Code, w.Body)
	}
	// Check builds the whole configuration: admins only.
	if w := hostAsk(h, "POST", "/api/v1/host/config/check", viewerSession, `{"document":`+hostDoc("Observe")+`}`); w.Code != 403 {
		t.Errorf("viewer check: %d %s", w.Code, w.Body)
	}
	req := httptest.NewRequest("POST", "https://localhost/api/v1/host/config/check", strings.NewReader(`{"document":`+hostDoc("Observe")+`}`))
	req.Header.Set("Authorization", "Bearer "+goodToken)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Errorf("token check: %d %s", w.Code, w.Body)
	}
	// And it counts against the admin's write rate.
	limited := false
	for i := 0; i < 10 && !limited; i++ {
		limited = hostAsk(h, "POST", "/api/v1/host/config/check", testSession, `{"document":`+hostDoc("Observe")+`}`).Code == 429
	}
	if !limited {
		t.Error("check not rate limited")
	}
}

func TestHostConfigRestore(t *testing.T) {
	h, _, _ := hostServer(t)
	_, base := hostRead(t, h)
	if w := hostAsk(h, "PUT", "/api/v1/host/config", testSession, putBody(hostDoc("Observe"), base, true, "tuning")); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	_, base = hostRead(t, h)
	w := hostAsk(h, "GET", "/api/v1/host/config/history", viewerSession, "")
	var hist struct {
		Items []struct{ ID string } `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &hist); err != nil || len(hist.Items) != 1 {
		t.Fatalf("history: %s", w.Body)
	}
	if w = hostAsk(h, "GET", "/api/v1/host/config/history/"+hist.Items[0].ID, viewerSession, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "Block") {
		t.Errorf("history file: %d %s", w.Code, w.Body)
	}
	if w = hostAsk(h, "GET", "/api/v1/host/config/history/1-..", viewerSession, ""); w.Code != 404 {
		t.Errorf("bad id: %d", w.Code)
	}
	if w = hostAsk(h, "POST", "/api/v1/host/config/history/1-"+strings.Repeat("a", 64)+"/restore", testSession, `{"base":"`+base+`"}`); w.Code != 404 {
		t.Errorf("restore unknown: %d %s", w.Code, w.Body)
	}
	body, _ := json.Marshal(map[string]any{"base": base})
	if w = hostAsk(h, "POST", "/api/v1/host/config/history/"+hist.Items[0].ID+"/restore", testSession, string(body)); w.Code != 200 {
		t.Errorf("restore: %d %s", w.Code, w.Body)
	}
}

func hostPEM(t *testing.T) (cert, key string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{"console.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	pk, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
}

func TestHostFiles(t *testing.T) {
	h, _, audit := hostServer(t)
	cert, key := hostPEM(t)
	body, _ := json.Marshal(map[string]string{"certificate": cert, "privateKey": key})
	if w := hostAsk(h, "PUT", "/api/v1/host/files/certificates/console", viewerSession, string(body)); w.Code != 403 {
		t.Errorf("viewer: %d", w.Code)
	}
	w := hostAsk(h, "PUT", "/api/v1/host/files/certificates/console", testSession, string(body))
	if w.Code != 200 || strings.Contains(w.Body.String(), "PRIVATE") || !strings.Contains(w.Body.String(), "console.example.test") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, a := range *audit {
		if strings.Contains(a, "PRIVATE") || strings.Contains(a, "BEGIN") {
			t.Fatalf("audit holds PEM: %s", a)
		}
	}
	noKey, _ := json.Marshal(map[string]string{"certificate": cert})
	if w = hostAsk(h, "PUT", "/api/v1/host/files/certificates/x", testSession, string(noKey)); w.Code != 400 {
		t.Errorf("no key: %d", w.Code)
	}
	if w = hostAsk(h, "PUT", "/api/v1/host/files/cas/internal", testSession, string(noKey)); w.Code != 200 {
		t.Errorf("ca: %d %s", w.Code, w.Body)
	}
	if w = hostAsk(h, "PUT", "/api/v1/host/files/other/x", testSession, string(noKey)); w.Code != 404 {
		t.Errorf("kind: %d", w.Code)
	}
	w = hostAsk(h, "GET", "/api/v1/host/files/certificates", viewerSession, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"console"`) || strings.Contains(w.Body.String(), "PRIVATE") {
		t.Errorf("list: %d %s", w.Code, w.Body)
	}
	if w = hostAsk(h, "DELETE", "/api/v1/host/files/certificates/console", testSession, ""); w.Code != 204 {
		t.Errorf("delete: %d %s", w.Code, w.Body)
	}
}

func TestHostPathsOnlyInHostMode(t *testing.T) {
	tok, _ := fileServer(t)
	h := mustHandler(t, Config{Authn: tok, File: fileSources[t.Name()], Log: logr.Discard()})
	r := httptest.NewRequest("GET", "https://localhost/api/v1/host/config", nil)
	r.Header.Set("Authorization", "Bearer "+goodToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Errorf("%d", w.Code)
	}
}

func TestHostAlerting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerting.json")
	h, _, audit := hostServerWith(t, func(c *Config, r *filemode.Runner) {
		f := &alerting.FileObjects{Path: path, Namespace: "file", ConfigMap: "alerting", Secret: "alerting"}
		st := &alerting.Store{Reader: f, Writer: f, Namespace: "file", ConfigMap: "alerting", Secret: "alerting"}
		c.Alerting = &Alerting{Store: st, Cached: st, Guard: &alerting.Guard{}, Notifier: &alerting.Notifier{Config: st}, Sending: func() bool { return false }}
		c.Certificates = &alerting.CertificateSource{}
	})
	w := hostAsk(h, "GET", "/api/v1/settings/alerting", testSession, "")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var v struct {
		ConfigMapVersion, SecretVersion string
	}
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	body := fmt.Sprintf(`{"settings":{"channels":[],"rules":{"certificate":{"warnDays":20,"criticalDays":5}}},"configMapVersion":%q,"secretVersion":%q}`, v.ConfigMapVersion, v.SecretVersion)
	if w = hostAsk(h, "PUT", "/api/v1/settings/alerting", viewerSession, body); w.Code != 403 {
		t.Errorf("a read-only account writes: %d %s", w.Code, w.Body)
	}
	if w = hostAsk(h, "PUT", "/api/v1/settings/alerting", testSession, body); w.Code != 200 {
		t.Fatalf("write: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("not written to the file: %v", err)
	}
	if len(*audit) == 0 {
		t.Error("not audited")
	}
	if w = hostAsk(h, "GET", "/api/v1/settings/certificates", testSession, ""); w.Code != 200 {
		t.Errorf("certificates: %d %s", w.Code, w.Body)
	}
}

func TestHostReplaceCAInUse(t *testing.T) {
	h, r, audit := hostServer(t)
	ctx := context.Background()
	ca, _ := hostPEM(t)
	u, err := r.PutCA(ctx, "internal", []byte(ca), false)
	if err != nil {
		t.Fatal(err)
	}
	doc := `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,
		"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"api.internal","port":443}],"tls":{"serverName":"api.internal","caFile":"` + u.File + `"}}}]}]}]}`
	_, base, _ := r.Read()
	if _, err := r.Write(ctx, []byte(doc), base, true); err != nil {
		t.Fatal(err)
	}
	other, _ := hostPEM(t)
	body := func(confirm bool, reason string) string {
		b, _ := json.Marshal(map[string]any{"certificate": other, "confirmRelax": confirm, "reason": reason})
		return string(b)
	}
	w := hostAsk(h, "PUT", "/api/v1/host/files/cas/internal", testSession, body(false, ""))
	if w.Code != 409 || !strings.Contains(w.Body.String(), problemRelaxes) || !strings.Contains(w.Body.String(), "edge/web/web") {
		t.Fatalf("unconfirmed: %d %s", w.Code, w.Body)
	}
	if last := (*audit)[len(*audit)-1]; !strings.Contains(last, `"outcome":"refused"`) || !strings.Contains(last, `"resource":"host/files"`) ||
		!strings.Contains(last, `"operation":"upload"`) || !strings.Contains(last, `"namespace":"file"`) {
		t.Errorf("refused audit: %s", last)
	}
	if w = hostAsk(h, "PUT", "/api/v1/host/files/cas/internal", testSession, body(true, "")); w.Code != 409 {
		t.Errorf("no reason: %d %s", w.Code, w.Body)
	}
	if w = hostAsk(h, "PUT", "/api/v1/host/files/cas/internal", testSession, body(true, "ca rotated")); w.Code != 200 {
		t.Fatalf("confirmed: %d %s", w.Code, w.Body)
	}
	if last := (*audit)[len(*audit)-1]; !strings.Contains(last, `"outcome":"applied"`) || !strings.Contains(last, `"reason":"ca rotated"`) ||
		!strings.Contains(last, `"name":"internal"`) {
		t.Errorf("applied audit: %s", last)
	}
}

func TestHostCookieSecureOverTLS(t *testing.T) {
	for _, scheme := range []string{"https", "http"} {
		h, _, _ := hostServer(t)
		r := httptest.NewRequest("DELETE", scheme+"://localhost"+sessionPath, nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.AddCookie(&http.Cookie{Name: fileSessionCookie, Value: viewerSession})
		r.Header.Set(csrfHeader, accounts.CSRFToken(viewerSession))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		c := w.Result().Cookies()
		if w.Code != 204 || len(c) != 1 || c[0].Secure != (scheme == "https") {
			t.Errorf("%s: %d %+v", scheme, w.Code, c)
		}
	}
}

// File mode has one namespace; events under it are read like any other
// namespace's (in acceptance these were 503).
func TestHostNamespaceEvents(t *testing.T) {
	events := &fakeEvents{}
	h, _, _ := hostServerWith(t, func(c *Config, _ *filemode.Runner) { c.Events = events })
	for _, p := range []string{"/api/v1/namespaces/file/events", "/api/v1/namespaces/file/events/counts"} {
		if w := hostAsk(h, "GET", p, testSession, ""); w.Code != 200 {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	if w := hostAsk(h, "GET", "/api/v1/namespaces/other/events", testSession, ""); w.Code == 200 && !strings.Contains(w.Body.String(), incompleteNotServed) {
		t.Errorf("other namespace: %d %s", w.Code, w.Body)
	}
}
