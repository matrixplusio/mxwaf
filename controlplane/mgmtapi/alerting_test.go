package mgmtapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// off makes the next alertingServer one with alerting off.
var off bool

func alertingServer(t *testing.T, audit *[]string, objs ...client.Object) (http.Handler, client.Client) {
	t.Helper()
	if objs == nil {
		objs = []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "cp-alerting"}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "cp-alerting"}},
		}
	}
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(objs...).Build()
	hosts, _ := kube.ParseHostAllowlist("hooks.example.com,open.feishu.cn")
	guard := &alerting.Guard{Hosts: hosts}
	h := settingsServer(t, audit, func(cfg *Config) {
		cfg.Alerting = &Alerting{
			Store:    &alerting.Store{Reader: c, Writer: c, Namespace: "mxwaf-system", ConfigMap: "cp-alerting", Secret: "cp-alerting"},
			Guard:    guard,
			Notifier: &alerting.Notifier{Guard: guard, Log: logr.Discard()},
			Enabled:  !off,
		}
	})
	return h, c
}

func readAlerting(t *testing.T, h http.Handler) alertingView {
	t.Helper()
	w := ask(h, "GET", "/api/v1/settings/alerting", asked{session: testSession})
	var v alertingView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return v
}

func TestAlertingSettings(t *testing.T) {
	var audit []string
	h, c := alertingServer(t, &audit)
	// Read as the audit log is (review L-2).
	for _, rd := range auditReaders {
		for _, path := range []string{"/api/v1/settings/alerting", "/api/v1/settings/alerting/history"} {
			if w := ask(h, "GET", path, rd.as); w.Code != rd.want {
				t.Errorf("read %s, %s: %d", path, rd.name, w.Code)
			}
		}
	}
	v := readAlerting(t, h)
	if v.ConfigMap != "mxwaf-system/cp-alerting" || len(v.AllowedHosts) != 2 || len(v.Unavailable) != 2 || v.Defaults.Attack.Min != alerting.DefaultAttackMin {
		t.Fatalf("%+v", v)
	}
	body := func(settings, secrets string) string {
		return `{"settings":` + settings + `,"secrets":` + secrets + `,"configMapVersion":"` + v.ConfigMapVersion + `","secretVersion":"` + v.SecretVersion + `"}`
	}
	put := func(as asked, b string) int {
		as.body, as.contentType = b, "application/json"
		w := ask(h, "PUT", "/api/v1/settings/alerting", as)
		return w.Code
	}
	ops := `{"channels":[{"id":"ops","type":"webhook","enabled":true}],"rules":{}}`
	csrf := accounts.CSRFToken(testSession)
	admin := asked{session: testSession, csrf: csrf}
	for name, as := range map[string]asked{
		"viewer of every namespace":  {session: viewerSession, csrf: accounts.CSRFToken(viewerSession)},
		"admin of one namespace":     {session: narrowSession, csrf: accounts.CSRFToken(narrowSession)},
		"a token, even cluster-wide": {token: "alice-token"},
		"no CSRF token":              {session: testSession},
	} {
		if code := put(as, body(ops, `{}`)); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// Destinations off the list, not https, or an address; secrets of no
	// channel; DingTalk, not yet.
	for name, b := range map[string]string{
		"off the list":      body(ops, `{"ops.url":"https://elsewhere.example.net/x"}`),
		"http":              body(ops, `{"ops.url":"http://hooks.example.com/x"}`),
		"an address":        body(ops, `{"ops.url":"https://10.0.0.1/x"}`),
		"line break":        body(ops, `{"ops.signingKey":"a\nb"}`),
		"no such channel":   body(ops, `{"other.url":"https://hooks.example.com/x"}`),
		"not the type's":    body(ops, `{"ops.password":"x"}`),
		"dingtalk":          body(`{"channels":[{"id":"dd","type":"dingtalk"}],"rules":{}}`, `{}`),
		"bad email address": body(`{"channels":[{"id":"m","type":"email","email":{"host":"smtp.example.com","port":465,"from":"a@example.com","to":["x\r\nBcc: y@example.net"]}}],"rules":{}}`, `{}`),
	} {
		if code := put(admin, b); code != 422 {
			t.Errorf("%s: %d", name, code)
		}
	}
	audit = nil
	if code := put(admin, body(ops, `{"ops.url":"https://hooks.example.com/a/t0ken","ops.signingKey":"s3cret"}`)); code != 200 {
		t.Fatalf("write: %d", code)
	}
	// Never read back, never recorded.
	v = readAlerting(t, h)
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "t0ken") || strings.Contains(string(raw), "s3cret") || !v.Secrets["ops.url"].Set || v.URLs["ops"] != "https://hooks.example.com/…" {
		t.Errorf("view: %s", raw)
	}
	for _, l := range audit {
		if strings.Contains(l, "t0ken") || strings.Contains(l, "s3cret") {
			t.Errorf("a secret in the audit: %s", l)
		}
	}
	if !strings.Contains(strings.Join(audit, "\n"), `ops.signingKey`) {
		t.Errorf("the audit does not name the secrets set: %v", audit)
	}
	var sec corev1.Secret
	_ = c.Get(context.Background(), client.ObjectKey{Namespace: "mxwaf-system", Name: "cp-alerting"}, &sec)
	if string(sec.Data["ops.url"]) != "https://hooks.example.com/a/t0ken" {
		t.Errorf("%v", sec.Data)
	}
	// Over the versions read before: a conflict.
	if code := put(admin, `{"settings":{"rules":{}},"secrets":{},"configMapVersion":"1","secretVersion":"1"}`); code != 409 {
		t.Errorf("stale: %d", code)
	}
	// History: the leader's, and what this replica sent.
	if w := ask(h, "GET", "/api/v1/settings/alerting/history", asked{session: testSession}); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("history: %d %s", w.Code, w.Body)
	}
}

// A test goes to a stored channel, by a global administrator, at most one
// every few seconds.
func TestAlertingTest(t *testing.T) {
	var audit []string
	h, _ := alertingServer(t, &audit,
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "cp-alerting"},
			Data: map[string]string{alerting.Key: `{"channels":[{"id":"ops","type":"webhook","enabled":true}],"rules":{}}`}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "cp-alerting"}},
	)
	test := func(as asked, ch string) (int, string) {
		as.body, as.contentType = `{"channel":"`+ch+`"}`, "application/json"
		w := ask(h, "POST", "/api/v1/settings/alerting/test", as)
		return w.Code, w.Body.String()
	}
	admin := asked{session: testSession, csrf: accounts.CSRFToken(testSession)}
	if code, _ := test(asked{session: viewerSession, csrf: accounts.CSRFToken(viewerSession)}, "ops"); code != 403 {
		t.Errorf("viewer: %d", code)
	}
	if code, _ := test(admin, "nope"); code != 404 {
		t.Errorf("no such channel: %d", code)
	}
	// Its URL is not set: tried, said, not sent.
	if code, b := test(admin, "ops"); code != 200 || !strings.Contains(b, `"sent":false`) || !strings.Contains(b, "not set") {
		t.Errorf("first: %d %s", code, b)
	}
	if code, _ := test(admin, "ops"); code != 429 {
		t.Errorf("again at once: %d", code)
	}
}

// Off for the installation: nothing is sent, tests included (review L-6).
func TestAlertingTestWhenOff(t *testing.T) {
	var audit []string
	off = true
	defer func() { off = false }()
	h, _ := alertingServer(t, &audit,
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "cp-alerting"},
			Data: map[string]string{alerting.Key: `{"channels":[{"id":"ops","type":"webhook","enabled":true}],"rules":{}}`}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "cp-alerting"}},
	)
	as := asked{session: testSession, csrf: accounts.CSRFToken(testSession), body: `{"channel":"ops"}`, contentType: "application/json"}
	if w := ask(h, "POST", "/api/v1/settings/alerting/test", as); w.Code != 409 || !strings.Contains(w.Body.String(), "alerting.enabled") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// No alerting configured: said, not pretended.
func TestAlertingNotConfigured(t *testing.T) {
	var audit []string
	h := settingsServer(t, &audit, func(*Config) {})
	if w := ask(h, "GET", "/api/v1/settings/alerting", asked{session: testSession}); w.Code != 503 || !strings.Contains(w.Body.String(), "alerting.enabled") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
