package alerting

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestSettingsProblems(t *testing.T) {
	ok := Settings{Channels: []Channel{
		{ID: "ops", Type: TypeWebhook, Enabled: true, Name: "运维"},
		{ID: "fs", Type: TypeFeishu, Categories: []string{CategoryAttack, CategoryGateway}},
		{ID: "mail", Type: TypeEmail, MinSeverity: SeverityCritical, Email: &Email{Host: "smtp.example.com", Port: 465, From: "a@example.com", To: []string{"b@example.com"}}},
	}, Rules: Rules{Attack: AttackRule{Min: 100, Factor: 5}, Certificate: CertificateRule{WarnDays: 30, CriticalDays: 7}}}
	if p := ok.Problems(); len(p) != 0 {
		t.Fatal(p)
	}
	for name, c := range map[string]struct {
		s    Settings
		want string
	}{
		"dingtalk":         {Settings{Channels: []Channel{{ID: "dd", Type: "dingtalk"}}}, "DingTalk is not supported yet"},
		"unknown type":     {Settings{Channels: []Channel{{ID: "x", Type: "sms"}}}, "webhook, feishu, wecom or email"},
		"id":               {Settings{Channels: []Channel{{ID: "Ops!", Type: TypeWebhook}}}, ".id"},
		"id twice":         {Settings{Channels: []Channel{{ID: "a", Type: TypeWebhook}, {ID: "a", Type: TypeWecomOr()}}}, "used twice"},
		"category":         {Settings{Channels: []Channel{{ID: "a", Type: TypeWebhook, Categories: []string{"gateway", "gateway"}}}}, "named twice"},
		"name control":     {Settings{Channels: []Channel{{ID: "a", Type: TypeWebhook, Name: "a\nb"}}}, ".name"},
		"email missing":    {Settings{Channels: []Channel{{ID: "a", Type: TypeEmail}}}, "email: required"},
		"email port":       {Settings{Channels: []Channel{{ID: "a", Type: TypeEmail, Email: &Email{Host: "smtp.example.com", Port: 25, From: "a@example.com", To: []string{"b@example.com"}}}}}, "465 (TLS) or 587"},
		"email header":     {Settings{Channels: []Channel{{ID: "a", Type: TypeEmail, Email: &Email{Host: "smtp.example.com", Port: 587, From: "a@example.com\r\nBcc: c@example.net", To: []string{"b@example.com"}}}}}, ".from"},
		"email address ip": {Settings{Channels: []Channel{{ID: "a", Type: TypeEmail, Email: &Email{Host: "10.0.0.1", Port: 587, From: "a@example.com", To: []string{"b@example.com"}}}}}, ".host"},
		"too many":         {Settings{Channels: make([]Channel, MaxChannels+1)}, "at most 10"},
		"critical > warn":  {Settings{Rules: Rules{Certificate: CertificateRule{WarnDays: 3, CriticalDays: 7}}}, "criticalDays"},
		"factor":           {Settings{Rules: Rules{Attack: AttackRule{Factor: 1000}}}, "factor"},
	} {
		if p := strings.Join(c.s.Problems(), "; "); !strings.Contains(p, c.want) {
			t.Errorf("%s: %q", name, p)
		}
	}
	if _, err := Parse([]byte(`{"channels":[],"rules":{},"extra":1}`)); err == nil {
		t.Error("an unknown field is read")
	}
	if s, err := Parse(Encode(ok)); err != nil || len(s.Channels) != 3 {
		t.Errorf("%v %v", s, err)
	}
}

// TypeWecomOr names a second type for a table above.
func TypeWecomOr() string { return TypeWeCom }

func storeClient(t *testing.T) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := gatewayv1.Install(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf", Name: "cp-alerting"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf", Name: "cp-alerting"}},
	).Build()
}

// Secrets are written, never read back: the view says whether each is set,
// and a URL as scheme and host. A channel removed takes its secrets.
func TestStoreKeepsSecretsWriteOnly(t *testing.T) {
	c := storeClient(t)
	st := &Store{Reader: c, Writer: c, Namespace: "mxwaf", ConfigMap: "cp-alerting", Secret: "cp-alerting"}
	ctx := context.Background()
	v, err := st.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s := Settings{Channels: []Channel{{ID: "ops", Type: TypeWebhook, Enabled: true}, {ID: "wx", Type: TypeWeCom}}}
	v, err = st.Put(ctx, Change{Settings: s, Secrets: map[string]string{"ops.url": "https://hooks.example.com/a/t0ken", "ops.signingKey": "sk", "wx.url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k3y"},
		ConfigMapVersion: v.ConfigMapVersion, SecretVersion: v.SecretVersion}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "t0ken") || strings.Contains(string(b), "k3y") || strings.Contains(string(b), `"sk"`) {
		t.Errorf("a secret is shown: %s", b)
	}
	if !v.Secrets["ops.url"].Set || !v.Secrets["ops.signingKey"].Set || v.Secrets["ops.url"].Updated == nil || v.URLs["ops"] != "https://hooks.example.com/…" || v.URLs["wx"] != "https://qyapi.weixin.qq.com/…" {
		t.Errorf("%+v", v)
	}
	// The notifier reads them.
	if _, sec, err := st.Load(ctx); err != nil || sec.Get("wx", SecretURL) == "" {
		t.Errorf("%v %v", sec, err)
	}
	// A stale version changes nothing.
	if _, err := st.Put(ctx, Change{Settings: Settings{}, ConfigMapVersion: "1", SecretVersion: v.SecretVersion}, time.Now()); !errors.Is(err, ErrConflict) {
		t.Errorf("stale: %v", err)
	}
	// wx removed, ops's key cleared: their secrets go.
	v, err = st.Put(ctx, Change{Settings: Settings{Channels: s.Channels[:1]}, Secrets: map[string]string{"ops.signingKey": ""},
		ConfigMapVersion: v.ConfigMapVersion, SecretVersion: v.SecretVersion}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var sec corev1.Secret
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf", Name: "cp-alerting"}, &sec)
	if len(sec.Data) != 1 || len(sec.Data["ops.url"]) == 0 || v.Secrets["ops.signingKey"].Set {
		t.Errorf("%v %+v", sec.Data, v.Secrets)
	}
	// Retyped, a channel keeps none of its old secrets.
	v, _ = st.Get(ctx)
	v, err = st.Put(ctx, Change{Settings: Settings{Channels: []Channel{{ID: "ops", Type: TypeFeishu}}},
		ConfigMapVersion: v.ConfigMapVersion, SecretVersion: v.SecretVersion}, time.Now())
	if err != nil || v.Secrets["ops.url"].Set {
		t.Errorf("retyped: %v %+v", err, v.Secrets)
	}
	// A secret for no channel is not stored.
	_, _ = st.Put(ctx, Change{Settings: Settings{Channels: s.Channels[:1]}, Secrets: map[string]string{"other.url": "https://x.example.com/"},
		ConfigMapVersion: v.ConfigMapVersion, SecretVersion: v.SecretVersion}, time.Now())
	_ = c.Get(ctx, client.ObjectKey{Namespace: "mxwaf", Name: "cp-alerting"}, &sec)
	if _, ok := sec.Data["other.url"]; ok {
		t.Error("a secret of no channel is stored")
	}
}

func TestGatewaySource(t *testing.T) {
	c := storeClient(t)
	ctx := context.Background()
	_ = c.Create(ctx, &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/mxwaf"}})
	_ = c.Create(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf"},
		Status: gatewayv1.GatewayStatus{Conditions: []metav1.Condition{{Type: "Programmed", Status: "False", Reason: "AddressNotAssigned", Message: "no address"}}}})
	_ = c.Create(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "theirs"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "other"}})
	reg := prometheus.NewRegistry()
	uninspected := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "mxwaf_controlplane_uninspected_routes"}, []string{"gateway"})
	nack := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_xds_rejected_total"}, []string{"gateway", "type"})
	reg.MustRegister(uninspected, nack)
	uninspected.WithLabelValues("infra.edge").Set(3)
	nack.WithLabelValues("infra.edge", "rds").Add(2)
	s := &GatewaySource{Reader: c, ControllerName: "example.com/mxwaf", Gatherer: reg}
	t0 := time.Now()
	got, err := s.Check(ctx, t0, Rules{})
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]Condition{}
	for _, c := range got {
		scopes[c.Scope] = c
	}
	if p, ok := scopes["infra/edge (programmed)"]; !ok || p.For != 2*time.Minute || !strings.Contains(p.Summary, "AddressNotAssigned") {
		t.Errorf("programmed: %+v", got)
	}
	if u, ok := scopes["infra.edge (uninspected_routes)"]; !ok || u.Metric != "mxwaf_controlplane_uninspected_routes" || u.For != 5*time.Minute {
		t.Errorf("uninspected: %+v", got)
	}
	if _, ok := scopes["infra.edge (xds_rejected)"]; ok || len(got) != 2 {
		t.Errorf("a counter's first value is not an increase: %+v", got)
	}
	nack.WithLabelValues("infra.edge", "rds").Add(1)
	got, _ = s.Check(ctx, t0.Add(time.Minute), Rules{})
	found := false
	for _, c := range got {
		found = found || c.Scope == "infra.edge (xds_rejected)" && strings.Contains(c.Summary, "1 次")
	}
	if !found {
		t.Errorf("an increase is not seen: %+v", got)
	}
	// Past the window, no increase.
	got, _ = s.Check(ctx, t0.Add(7*time.Minute), Rules{})
	for _, c := range got {
		if c.Scope == "infra.edge (xds_rejected)" {
			t.Errorf("an old increase is seen: %+v", c)
		}
	}
}

// The control plane's own counters, with no gateway label, are platform
// alerts: what a host is told an unreadable sign-in rules file and a
// suspended second step by (review H-A, L-B).
func TestGatewaySourcePlatformCounters(t *testing.T) {
	reg := prometheus.NewRegistry()
	unread := prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_login_security_read_errors_total"})
	held := prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_second_step_suspensions_total"})
	locked := prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_account_locks_total"})
	byRecovery := prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_recovery_proof_changes_total"})
	reg.MustRegister(unread, held, locked, byRecovery)
	s := &GatewaySource{Gatherer: reg, Expected: func() []string { return nil }}
	t0 := time.Now()
	if got, err := s.Check(context.Background(), t0, Rules{}); err != nil || len(got) != 0 {
		t.Fatalf("first look: %+v %v", got, err)
	}
	unread.Add(3)
	held.Inc()
	locked.Add(2)
	byRecovery.Inc()
	got, _ := s.Check(context.Background(), t0.Add(15*time.Second), Rules{})
	scopes := map[string]Condition{}
	for _, c := range got {
		scopes[c.Scope] = c
	}
	if c, ok := scopes["control plane (login_security_read_errors)"]; !ok || !c.Platform || c.Severity != SeverityCritical || !strings.Contains(c.Summary, "3 次") {
		t.Errorf("sign-in settings: %+v", got)
	}
	if c, ok := scopes["control plane (second_step_suspensions)"]; !ok || !c.Platform || c.Severity != SeverityWarning || !strings.Contains(c.Summary, "1 次") {
		t.Errorf("suspensions: %+v", got)
	}
	if c, ok := scopes["control plane (account_locks)"]; !ok || !c.Platform || c.Severity != SeverityWarning || !strings.Contains(c.Summary, "2 次") {
		t.Errorf("locks: %+v", got)
	}
	if c, ok := scopes["control plane (recovery_proof_changes)"]; !ok || !c.Platform || c.Severity != SeverityWarning || !strings.Contains(c.Summary, "1 次") ||
		!strings.Contains(c.Summary, `"two-step rebind"`) {
		t.Errorf("recovery proof changes: %+v", got)
	}
	if got, _ := s.Check(context.Background(), t0.Add(10*time.Minute), Rules{}); len(got) != 0 {
		t.Errorf("past the window: %+v", got)
	}
}

func certPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCertificateSource(t *testing.T) {
	c := storeClient(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	ref := func(n string) gatewayv1.SecretObjectReference {
		return gatewayv1.SecretObjectReference{Name: gatewayv1.ObjectName(n)}
	}
	term := gatewayv1.TLSModeTerminate
	_ = c.Create(ctx, &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/mxwaf"}})
	_ = c.Create(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf",
		Listeners: []gatewayv1.Listener{{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &term, CertificateRefs: []gatewayv1.SecretObjectReference{ref("soon"), ref("fine")}}}}}})
	for name, at := range map[string]time.Time{"soon": now.Add(2 * 24 * time.Hour), "fine": now.Add(200 * 24 * time.Hour)} {
		_ = c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: name}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": certPEM(t, at), "tls.key": []byte("k")}})
	}
	dir := t.TempDir()
	xds := filepath.Join(dir, "tls.crt")
	_ = os.WriteFile(xds, certPEM(t, now.Add(10*24*time.Hour)), 0o600)
	s := &CertificateSource{Reader: c, ControllerName: "example.com/mxwaf", Files: map[string]string{"xDS": xds}}
	got, err := s.Check(ctx, now, Rules{}.WithDefaults())
	if err != nil {
		t.Fatal(err)
	}
	sev := map[string]string{}
	for _, c := range got {
		sev[c.Scope] = c.Severity
	}
	if sev["Secret infra/soon"] != SeverityCritical || sev["控制面 control plane: xDS"] != SeverityWarning || len(got) != 2 {
		t.Errorf("%+v", got)
	}
}

type fakeCounter struct{ recent, before map[string]int64 }

func (f fakeCounter) BlockedByNamespace(_ context.Context, since, until time.Time, _ int) (map[string]int64, int64, error) {
	m := f.before
	if until.Sub(since) == 5*time.Minute {
		m = f.recent
	}
	var total int64
	for _, n := range m {
		total += n
	}
	return m, total, nil
}

func TestAttackSource(t *testing.T) {
	r := Rules{}.WithDefaults()
	s := &AttackSource{Counter: fakeCounter{recent: map[string]int64{"shop": 400, "blog": 350}, before: map[string]int64{"shop": 1200, "blog": 12 * 200}}}
	got, err := s.Check(context.Background(), time.Now(), r)
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]bool{}
	for _, c := range got {
		scopes[c.Scope] = true
	}
	// shop: 400 against 100 a window, rising; blog: 350 against 200, not 3 times.
	if !scopes["命名空间 namespace shop"] || scopes["命名空间 namespace blog"] || scopes["全部 all namespaces"] {
		t.Errorf("%+v", got)
	}
}

func TestEventLossSource(t *testing.T) {
	s := &EventLossSource{Problems: func(context.Context) ([]LossProblem, error) {
		return []LossProblem{{Code: "store-full"}, {Code: "ship-silent"}, {Code: "ship-dropped", Gateway: "shop.edge"}, {Code: "ship-dropped", Gateway: "blog.edge"}}, nil
	}}
	got, _ := s.Check(context.Background(), time.Now(), Rules{})
	// Each gateway dropping events its own alert (review L-7); the store's
	// the platform's; quiet sidecars none.
	if len(got) != 3 || got[0].Severity != SeverityCritical || got[0].For != 10*time.Minute || !got[0].Platform || got[1].Platform || got[1].Scope == got[2].Scope {
		t.Errorf("%+v", got)
	}
}

// The list the management API shows: missing and unreadable Secrets named,
// the Gateways naming each, DNS names, and nothing of the key; read once
// in Every.
func TestCertificatesList(t *testing.T) {
	c := storeClient(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	ref := func(n string) gatewayv1.SecretObjectReference {
		return gatewayv1.SecretObjectReference{Name: gatewayv1.ObjectName(n)}
	}
	term := gatewayv1.TLSModeTerminate
	listener := func(refs ...string) gatewayv1.Listener {
		var rs []gatewayv1.SecretObjectReference
		for _, r := range refs {
			rs = append(rs, ref(r))
		}
		return gatewayv1.Listener{Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &term, CertificateRefs: rs}}
	}
	_ = c.Create(ctx, &gatewayv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "mxwaf"}, Spec: gatewayv1.GatewayClassSpec{ControllerName: "example.com/mxwaf"}})
	_ = c.Create(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{listener("site", "gone", "bad")}}})
	_ = c.Create(ctx, &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "edge2"}, Spec: gatewayv1.GatewaySpec{GatewayClassName: "mxwaf", Listeners: []gatewayv1.Listener{listener("site")}}})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"shop.example.com", "*.shop.example.com"}, NotBefore: now, NotAfter: now.Add(30 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	keyDER, _ := x509.MarshalECPrivateKey(k)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// A key put first in tls.crt is skipped, not read as the certificate.
	crt := append(append([]byte{}, keyPEM...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	_ = c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "site"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": crt, "tls.key": keyPEM}})
	_ = c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "bad"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": []byte("not a certificate"), "tls.key": keyPEM}})
	s := &CertificateSource{Reader: c, ControllerName: "example.com/mxwaf", Files: map[string]string{"xDS": filepath.Join(t.TempDir(), "none")}, PlatformNamespace: "mxwaf-system"}
	l, err := s.List(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	list := l.Items
	by := map[string]Certificate{}
	for _, c := range list {
		by[c.File+c.Namespace+"/"+c.Name] = c
	}
	site := by["infra/site"]
	if !site.NotAfter.Equal(now.Add(30*24*time.Hour)) || strings.Join(site.DNSNames, ",") != "shop.example.com,*.shop.example.com" || strings.Join(site.Gateways, ",") != "infra/edge,infra/edge2" || site.Problem != "" {
		t.Errorf("site: %+v", site)
	}
	// By Gateway, what each may use (review 2 H-A).
	if g := l.ForGateway("infra/edge2"); len(g) != 1 || g[0].Name != "site" {
		t.Errorf("edge2: %+v", g)
	}
	if g := l.ForGateway("other/gw"); len(g) != 0 {
		t.Errorf("a Gateway naming nothing: %+v", g)
	}
	if by["infra/gone"].Problem != CertificateMissing || by["infra/bad"].Problem != CertificateUnreadable || by["xDS/"].Problem != CertificateMissing || !by["xDS/"].Platform {
		t.Errorf("%+v", list)
	}
	b, _ := json.Marshal(list)
	if strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), base64.StdEncoding.EncodeToString(keyDER)[:16]) {
		t.Error("the key shows")
	}
	// Within Every, not read again.
	_ = c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "site"}})
	if again, _ := s.List(ctx, now.Add(30*time.Second)); len(again.Items) != len(list) || again.Items[1].Problem != list[1].Problem || !again.At.Equal(now) {
		t.Errorf("read again: %+v", again)
	}
	later, _ := s.List(ctx, now.Add(DefaultCertificateEvery+time.Second))
	if later.Items[slices.IndexFunc(later.Items, func(c Certificate) bool { return c.Name == "site" })].Problem != CertificateMissing || later.Stale {
		t.Errorf("not read again after Every: %+v", later)
	}
}

// Review 2 L-A and L-C: the leaf is the first certificate, as Envoy serves
// it, whatever follows; a name over 253 characters, or with characters no
// host name has, is not kept.
func TestCertificateLeafOfAChain(t *testing.T) {
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now, NotAfter: now.Add(3650 * 24 * time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &k.PublicKey, k)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{strings.Repeat("a", 260) + ".example.com", "shop.example.com", "x\"y.example.com"}, NotBefore: now, NotAfter: now.Add(9 * 24 * time.Hour)}
	parent, _ := x509.ParseCertificate(caDER)
	leafDER, _ := x509.CreateCertificate(rand.Reader, leaf, parent, &k.PublicKey, k)
	block := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
	var c Certificate
	c.leaf(append(block(leafDER), block(caDER)...))
	if c.Problem != "" || !c.NotAfter.Equal(now.Add(9*24*time.Hour)) || strings.Join(c.DNSNames, ",") != "shop.example.com" {
		t.Errorf("leaf first: %+v", c)
	}
	// Written CA first, the CA is what Envoy serves, and what is shown.
	var reversed Certificate
	reversed.leaf(append(block(caDER), block(leafDER)...))
	if !reversed.NotAfter.Equal(now.Add(3650 * 24 * time.Hour)) {
		t.Errorf("CA first: %+v", reversed)
	}
}

// failingReader fails every read, counting them.
type failingReader struct {
	client.Reader
	reads int
}

func (f *failingReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	f.reads++
	return errors.New("the API server is away")
}

// Review L-3 and 2 M-A: a failed read is not tried again for a while; what
// was read before is answered meanwhile, stale and with its time, and the
// alerts take it as the error it is.
func TestCertificatesFailedReadWaits(t *testing.T) {
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	f := &failingReader{}
	s := &CertificateSource{Reader: f, ControllerName: "example.com/mxwaf"}
	if _, err := s.List(context.Background(), now); err == nil {
		t.Fatal("a failed read passed")
	}
	for range 5 {
		if _, err := s.List(context.Background(), now.Add(time.Second)); err == nil {
			t.Fatal("a failed read passed")
		}
	}
	if f.reads != 1 {
		t.Errorf("%d reads within %v", f.reads, failedFor)
	}
	_, _ = s.List(context.Background(), now.Add(failedFor+time.Second))
	if f.reads != 2 {
		t.Errorf("%d reads after %v", f.reads, failedFor)
	}
	// With a list read before, it is answered on a failure, stale.
	s.last, s.at = &CertificateList{Items: []Certificate{{Name: "kept"}}, At: now}, now
	got, err := s.List(context.Background(), now.Add(time.Hour))
	if err != nil || len(got.Items) != 1 || got.Items[0].Name != "kept" || !got.Stale || !got.At.Equal(now) {
		t.Errorf("%v %+v", err, got)
	}
	if _, err := s.Check(context.Background(), now.Add(time.Hour), Rules{}.WithDefaults()); err == nil {
		t.Error("the alerts took a stale list as news")
	}
}
