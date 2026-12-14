package mgmtapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
)

func TestRetention(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	limits := &eventstore.StoreLimits{RetentionSeconds: 168 * 3600, MaxBytes: 16 << 30, PassesStopAt: 0.9, MinuteRetentionSeconds: 24 * 3600, HourRetentionSeconds: 31 * 24 * 3600, SummaryMaxBytes: 4 << 30}
	rows := []eventstore.ReplicaStatus{
		{Replica: "old", Updated: now.Add(-time.Hour), Counts: eventstore.StoreCounts{Bytes: 1, Measured: float64(now.Add(-time.Hour).Unix()), Connected: true, Limits: &eventstore.StoreLimits{RetentionSeconds: 3600}}},
		{Replica: "new", Updated: now, Counts: eventstore.StoreCounts{Bytes: 5 << 30, PassesStopped: true, Measured: float64(now.Unix()), Connected: true, SummaryBytes: 1 << 20, SummaryMeasured: float64(now.Add(-time.Minute).Unix()), Limits: limits}},
		// From before the limits were written: not taken.
		{Replica: "older-release", Updated: now.Add(time.Minute), Counts: eventstore.StoreCounts{Bytes: 9}},
	}
	read := func(status EventStatus, as asked) (int, retentionView) {
		t.Helper()
		var audit []string
		h := settingsServer(t, &audit, func(c *Config) { c.EventStatus = status })
		w := ask(h, "GET", "/api/v1/settings/retention", as)
		var v retentionView
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return w.Code, v
	}
	for _, rd := range platformReaders {
		if code, _ := read(fakeEventStatus{rows: rows}, rd.as); code != rd.want {
			t.Errorf("%s: %d", rd.name, code)
		}
	}
	code, v := read(fakeEventStatus{rows: rows}, asked{session: testSession})
	e := v.Events
	if code != 200 || e == nil || e.RetentionSeconds != 168*3600 || e.MaxBytes != 16<<30 || e.Bytes == nil || *e.Bytes != 5<<30 || !e.PassesStopped || !e.Measured.Equal(now) ||
		e.Traffic == nil || e.Traffic.HourRetentionSeconds != 31*24*3600 || e.Traffic.Bytes == nil || *e.Traffic.Bytes != 1<<20 {
		t.Errorf("%d %+v %+v", code, e, v)
	}
	if !e.Traffic.Measured.Equal(now.Add(-time.Minute)) {
		t.Errorf("summary measured: %v", e.Traffic.Measured)
	}
	// The summaries not measured yet, or failing, while the events are:
	// unknown, not 0 (review M-1).
	for _, c := range []eventstore.StoreCounts{{Bytes: 1, Measured: float64(now.Unix()), Connected: true, Limits: limits},
		{Bytes: 1, Measured: float64(now.Unix()), Connected: true, SummaryBytes: 7, SummaryMeasured: float64(now.Unix()), SummaryUnknown: true, Limits: limits}} {
		if _, v := read(fakeEventStatus{rows: []eventstore.ReplicaStatus{{Replica: "a", Updated: now, Counts: c}}}, asked{session: testSession}); v.Events == nil || v.Events.Bytes == nil || v.Events.Traffic.Bytes != nil {
			t.Errorf("summary unmeasured: %+v", v.Events.Traffic)
		}
	}
	// Not measured, or not connected: unknown, not 0.
	unmeasured := []eventstore.ReplicaStatus{{Replica: "a", Updated: now, Counts: eventstore.StoreCounts{Limits: limits}}}
	if _, v := read(fakeEventStatus{rows: unmeasured}, asked{session: testSession}); v.Events == nil || v.Events.Bytes != nil || v.Events.Traffic.Bytes != nil {
		t.Errorf("unmeasured: %+v", v.Events)
	}
	if _, v := read(fakeEventStatus{err: eventstore.ErrNoStatus}, asked{session: testSession}); v.Events != nil || v.EventsProblem != "unknown" {
		t.Errorf("no status: %+v", v)
	}
	if _, v := read(nil, asked{session: testSession}); v.EventsProblem != "off" {
		t.Errorf("off: %+v", v)
	}
}

func testCert(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"shop.example.com"}, NotBefore: notAfter.Add(-24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// certServer has infra/edge naming Secrets soon (2 days), fine (200 days),
// gone (missing) and bad (unreadable); every Secret's tls.key is a marker
// that must never show.
func certServer(t *testing.T) func(as asked, path string) (int, string) {
	t.Helper()
	now := time.Now()
	term := gatewayv1.TLSModeTerminate
	var refs []gatewayv1.SecretObjectReference
	for _, n := range []string{"soon", "fine", "gone", "bad"} {
		refs = append(refs, gatewayv1.SecretObjectReference{Name: gatewayv1.ObjectName(n)})
	}
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf",
			Listeners: []gatewayv1.Listener{{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &term, CertificateRefs: refs}}}}},
	}
	for n, crt := range map[string][]byte{"soon": testCert(t, now.Add(2*24*time.Hour)), "fine": testCert(t, now.Add(200*24*time.Hour)), "bad": []byte("nope")} {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: n}, Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": crt, "tls.key": []byte("KEY-MARKER-" + n)}})
	}
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(objs...).Build()
	var audit []string
	h := settingsServer(t, &audit, func(cfg *Config) {
		cfg.Reader = c
		cfg.Certificates = &alerting.CertificateSource{Reader: c, ControllerName: controller.ControllerName, PlatformNamespace: "mxwaf-system"}
		cfg.Snapshots = fakeSnapshots{}
		cfg.Authz = fakeAuthz{"alice list wafpolicies  ": true, "bob get gateways infra edge": true}
	})
	return func(as asked, path string) (int, string) {
		w := ask(h, "GET", path, as)
		return w.Code, w.Body.String()
	}
}

func TestCertificates(t *testing.T) {
	get := certServer(t)
	for _, rd := range platformReaders {
		if code, _ := get(rd.as, "/api/v1/settings/certificates"); code != rd.want {
			t.Errorf("%s: %d", rd.name, code)
		}
	}
	code, body := get(asked{session: testSession}, "/api/v1/settings/certificates")
	var v certificatesView
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil || len(v.Items) != 4 || v.WarnDays != alerting.DefaultWarnDays || v.CriticalDays != alerting.DefaultCriticalDays {
		t.Fatalf("%d %s", code, body)
	}
	states := []string{}
	for _, i := range v.Items {
		states = append(states, i.Name+":"+i.State)
	}
	if strings.Join(states, ",") != "soon:critical,gone:missing,bad:unreadable,fine:ok" {
		t.Errorf("%v", states)
	}
	if v.Items[0].DaysLeft == nil || *v.Items[0].DaysLeft != 1 || strings.Join(v.Items[0].Gateways, ",") != "infra/edge" || v.Items[0].DNSNames[0] != "shop.example.com" {
		t.Errorf("%+v", v.Items[0])
	}
	if strings.Contains(body, "KEY-MARKER") {
		t.Error("a key shows")
	}
}

// A Gateway's own view says when its listeners' certificates expire, to
// whoever may read the Gateway, without the Gateways that share them.
func TestGatewayCertificateExpiry(t *testing.T) {
	get := certServer(t)
	code, body := get(asked{token: "bob-token"}, "/api/v1/namespaces/infra/gateways/edge")
	var v gatewayView
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil || len(v.Listeners) != 1 {
		t.Fatalf("%d %s", code, body)
	}
	got := v.Listeners[0].CertificateExpiry
	if len(got) != 4 || got[0].Name != "soon" || got[0].State != certCritical || got[2].State != certMissing || got[0].Gateways != nil {
		t.Errorf("%+v", got)
	}
	if strings.Contains(body, "KEY-MARKER") {
		t.Error("a key shows")
	}
	// Bob may not read the platform's list.
	if code, _ := get(asked{token: "bob-token"}, "/api/v1/settings/certificates"); code != 403 {
		t.Errorf("bob: %d", code)
	}
}

// Review H-1 and H-2: a Gateway's view matches only the certificates it may
// use. Its spec naming another namespace's Secret without a grant, a Secret
// through another kind, or a name holding a slash, gets nothing of the
// victim's certificate that another Gateway uses; repeated references give
// one entry each.
func TestGatewayCertificateExpiryIsTheGatewaysOwn(t *testing.T) {
	now := time.Now()
	term := gatewayv1.TLSModeTerminate
	ns := func(n string) *gatewayv1.Namespace { v := gatewayv1.Namespace(n); return &v }
	kind := func(k string) *gatewayv1.Kind { v := gatewayv1.Kind(k); return &v }
	https := func(refs ...gatewayv1.SecretObjectReference) gatewayv1.Listener {
		return gatewayv1.Listener{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &term, CertificateRefs: refs}}
	}
	second := func(refs ...gatewayv1.SecretObjectReference) gatewayv1.Listener {
		l := https(refs...)
		l.Name, l.Port = "https2", 8443
		return l
	}
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		// The victim's own Gateway uses victim/site: it is in the list.
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "victim", Name: "gw"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{https(gatewayv1.SecretObjectReference{Name: "site"})}}},
		&gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "evil", Name: "attack"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{
			https(gatewayv1.SecretObjectReference{Namespace: ns("victim"), Name: "site"}, gatewayv1.SecretObjectReference{Kind: kind("ConfigMap"), Namespace: ns("victim"), Name: "site"},
				gatewayv1.SecretObjectReference{Name: "victim/site"}, gatewayv1.SecretObjectReference{Name: "own"}),
			second(gatewayv1.SecretObjectReference{Name: "own"}, gatewayv1.SecretObjectReference{Name: "own"}),
		}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "victim", Name: "site"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": testCert(t, now.Add(100*24*time.Hour)), "tls.key": []byte("k")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "evil", Name: "own"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": longNames(t, now.Add(50*24*time.Hour)), "tls.key": []byte("k")}},
	}
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(objs...).Build()
	var audit []string
	h := settingsServer(t, &audit, func(cfg *Config) {
		cfg.Reader = c
		cfg.Certificates = &alerting.CertificateSource{Reader: c, ControllerName: controller.ControllerName}
		cfg.Snapshots = fakeSnapshots{}
		cfg.Authz = fakeAuthz{"bob get gateways evil attack": true}
	})
	w := ask(h, "GET", "/api/v1/namespaces/evil/gateways/attack", asked{token: "bob-token"})
	var v gatewayView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	got := v.Listeners[0].CertificateExpiry
	if len(got) != 1 || got[0].Namespace != "evil" || got[0].Name != "own" {
		t.Fatalf("%+v", got)
	}
	// Named twice on the second listener: once.
	if again := v.Listeners[1].CertificateExpiry; len(again) != 1 {
		t.Errorf("%+v", again)
	}
	for _, n := range got[0].DNSNames {
		if len(n) > 253 {
			t.Errorf("a %d-character name kept", len(n))
		}
	}
	if strings.Contains(w.Body.String(), "victim") && strings.Contains(w.Body.String(), "notAfter\":\""+now.Add(100*24*time.Hour).UTC().Format("2006-01-02")) {
		t.Error("the victim's certificate shows")
	}
}

// longNames is a certificate with a name of 300 characters and short ones.
func longNames(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{strings.Repeat("a", 300) + ".example.com", "own.example.com"}, NotBefore: notAfter.Add(-24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Review L-1: the audit counts are the audit log's readers'.
func TestRetentionAuditIsTheAuditReaders(t *testing.T) {
	var audit []string
	h := settingsServer(t, &audit, func(c *Config) {
		c.EventStatus = fakeEventStatus{}
		c.AuditLog = NewAuditLog(NewJSONLines(&strings.Builder{}), DefaultAuditRetention, DefaultAuditLimits, logr.Discard())
	})
	for name, c := range map[string]struct {
		as    asked
		audit bool
	}{"admin account": {asked{session: testSession}, true}, "viewer of every namespace": {asked{session: viewerSession}, false}, "token that may only list": {asked{token: "alice-token"}, false}} {
		w := ask(h, "GET", "/api/v1/settings/retention", c.as)
		var v retentionView
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || (v.Audit != nil) != c.audit {
			t.Errorf("%s: %d %+v", name, w.Code, v.Audit)
		}
	}
}

// Review 2 M-A and L-D: the list says when it was read and whether it is
// stale; a certificate lists 32 Gateways at most, with how many there are.
func TestCertificatesStaleAndBounded(t *testing.T) {
	now := time.Now()
	term := gatewayv1.TLSModeTerminate
	objs := []client.Object{
		&gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: controller.ControllerName}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "wild"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": testCert(t, now.Add(100*24*time.Hour)), "tls.key": []byte("k")}},
	}
	for i := range alerting.MaxCertificateGateways + 8 {
		objs = append(objs, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "gw" + strconv.Itoa(i)}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf",
			Listeners: []gatewayv1.Listener{{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &term, CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "wild"}}}}}}})
	}
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(objs...).Build()
	src := &alerting.CertificateSource{Reader: c, ControllerName: controller.ControllerName}
	var audit []string
	h := settingsServer(t, &audit, func(cfg *Config) {
		cfg.Reader = c
		cfg.Certificates = src
		cfg.Snapshots = fakeSnapshots{}
	})
	w := ask(h, "GET", "/api/v1/settings/certificates", asked{session: testSession})
	var v certificatesView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Items) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if it := v.Items[0]; len(it.Gateways) != alerting.MaxCertificateGateways || it.GatewaysTotal != alerting.MaxCertificateGateways+8 || v.Stale || v.Measured.IsZero() {
		t.Errorf("%d of %d, stale %v, measured %v", len(it.Gateways), it.GatewaysTotal, v.Stale, v.Measured)
	}
}
