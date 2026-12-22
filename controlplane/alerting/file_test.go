package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func fileStore(path string) (*FileObjects, *Store) {
	f := &FileObjects{Path: path, Namespace: "file", ConfigMap: "alerting", Secret: "alerting"}
	return f, &Store{Reader: f, Writer: f, Namespace: "file", ConfigMap: "alerting", Secret: "alerting"}
}

func TestFileObjectsStore(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "alerting.json")
	f, st := fileStore(path)
	v, err := st.Get(ctx)
	if err != nil || v.ConfigMapVersion != "0" || len(v.Settings.Channels) != 0 {
		t.Fatalf("no file yet: %+v %v", v, err)
	}
	s := Settings{Channels: []Channel{{ID: "ops", Type: TypeWebhook, Enabled: true}}}
	v, err = st.Put(ctx, Change{Settings: s, Secrets: map[string]string{"ops.url": "https://hooks.example.com/a/t0ken"},
		ConfigMapVersion: v.ConfigMapVersion, SecretVersion: v.SecretVersion}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(v); strings.Contains(string(b), "t0ken") || !v.Secrets["ops.url"].Set {
		t.Errorf("view: %s", b)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("written %v %v", info, err)
	}
	// Read back by a new reader, as after a restart.
	_, st2 := fileStore(path)
	if _, sec, err := st2.Load(ctx); err != nil || sec.Get("ops", SecretURL) != "https://hooks.example.com/a/t0ken" {
		t.Errorf("reloaded: %v %v", sec, err)
	}
	if _, err := st.Put(ctx, Change{Settings: Settings{}, ConfigMapVersion: "0", SecretVersion: v.SecretVersion}, time.Now()); !errors.Is(err, ErrConflict) {
		t.Errorf("stale: %v", err)
	}
	// Only its two objects.
	if err := f.Get(ctx, client.ObjectKey{Namespace: "file", Name: "other"}, &corev1.ConfigMap{}); err == nil {
		t.Error("another ConfigMap is read")
	}
	if err := f.Create(ctx, &corev1.ConfigMap{}); err == nil {
		t.Error("a create is taken")
	}
	// Readable by others: refused, not read.
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Errorf("a file others read: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx); err == nil {
		t.Error("a broken file reads")
	}
}

func TestHostGatewaySourceAndCertificates(t *testing.T) {
	ctx := context.Background()
	reg := prometheus.NewRegistry()
	connected := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "mxwaf_xds_connected_proxies"}, []string{"gateway"})
	reg.MustRegister(connected)
	connected.WithLabelValues("edge").Set(1)
	connected.WithLabelValues("gone").Set(0)
	s := &GatewaySource{Gatherer: reg, Expected: func() []string { return []string{"edge", "gone", "never"} }}
	got, err := s.Check(ctx, time.Now(), Rules{})
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]bool{}
	for _, c := range got {
		scopes[c.Scope] = c.Platform && c.Severity == SeverityCritical
	}
	if len(got) != 2 || !scopes["gone (connected)"] || !scopes["never (connected)"] {
		t.Errorf("%+v", got)
	}

	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	soon := filepath.Join(dir, "soon.crt")
	_ = os.WriteFile(soon, certPEM(t, now.Add(2*24*time.Hour)), 0o600)
	cs := &CertificateSource{Listed: func() []ListedCertificate {
		return []ListedCertificate{{Gateway: "file/edge", Namespace: "file", Name: "https.c0", Path: soon}, {Gateway: "file/edge", Namespace: "file", Name: "https.c1", Path: filepath.Join(dir, "none")}}
	}}
	l, err := cs.List(ctx, now)
	if err != nil || len(l.Items) != 2 || len(l.ForGateway("file/edge")) != 2 || l.Items[1].Problem != CertificateMissing {
		t.Fatalf("%+v %v", l, err)
	}
	conds, err := (&CertificateSource{Listed: cs.Listed}).Check(ctx, now, Rules{}.WithDefaults())
	if err != nil || len(conds) != 1 || conds[0].Scope != "Secret file/https.c0" {
		t.Errorf("%+v %v", conds, err)
	}
}

func TestReadCertFileRefusesFIFOAndHuge(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	if _, err := readCertFile(fifo); err == nil {
		t.Error("FIFO read")
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, maxCertFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCertFile(big); err == nil {
		t.Error("huge file read")
	}
	ok := filepath.Join(dir, "ok")
	_ = os.WriteFile(ok, []byte("x"), 0o600)
	if b, err := readCertFile(ok); err != nil || string(b) != "x" {
		t.Errorf("%q %v", b, err)
	}
}
