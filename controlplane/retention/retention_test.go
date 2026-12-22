package retention_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/retention"
)

func TestParse(t *testing.T) {
	if s, err := retention.Parse([]byte(`{"eventsHours":720,"auditHours":4380}`)); err != nil || s.EventsHours != 720 || s.AuditHours != 4380 {
		t.Errorf("valid: %+v %v", s, err)
	}
	for name, raw := range map[string]string{
		"unknown field": `{"eventsHours":24,"traffic":1}`,
		"too short":     `{"auditHours":1}`,
		"too long":      `{"eventsHours":9000}`,
		"negative":      `{"eventsHours":-5}`,
		"fraction":      `{"eventsHours":0.5}`,
		"not json":      `24h`,
		"two values":    `{"eventsHours":8760}{"eventsHours":1}`,
		"trailing junk": `{"eventsHours":24} x`,
		"huge":          `{"eventsHours":24` + strings.Repeat(" ", 5000) + `}`,
	} {
		if _, err := retention.Parse([]byte(raw)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if retention.Encode(retention.Settings{}) != nil {
		t.Error("unset encodes")
	}
}

// What the control plane writes through its store is what the event store
// reads, and a file others may read or change is refused.
func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "retention.json")
	if _, err := retention.ReadFile(path); !errors.Is(err, retention.ErrNotThere) {
		t.Fatalf("missing: %v", err)
	}
	objects := &alerting.FileObjects{Path: path, Namespace: "file", ConfigMap: "retention", Secret: "retention"}
	var cm corev1.ConfigMap
	if err := objects.Get(context.Background(), client.ObjectKey{Namespace: "file", Name: "retention"}, &cm); err != nil {
		t.Fatal(err)
	}
	cm.Data = map[string]string{retention.Key: string(retention.Encode(retention.Settings{EventsHours: 48}))}
	if err := objects.Update(context.Background(), &cm); err != nil {
		t.Fatal(err)
	}
	if s, err := retention.ReadFile(path); err != nil || s.EventsHours != 48 || s.AuditHours != 0 {
		t.Fatalf("written by the control plane: %+v %v", s, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := retention.ReadFile(path); err == nil {
		t.Error("a file others may read was read")
	}
	_ = os.Chmod(path, 0o600)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := retention.ReadFile(link); err == nil {
		t.Error("a directory was read")
	}
	if err := os.WriteFile(path, []byte(`{"configMap":{"data":{"retention.json":"{\"eventsHours\":1e9}"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := retention.ReadFile(path); err == nil {
		t.Error("out of bounds was read")
	}
}

func TestSourceWarnsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "retention.json")
	var warned int
	src := &retention.Source{Path: path, Warn: func(error) { warned++ }}
	if s, ok := src.Read(); !ok || !s.IsZero() {
		t.Fatalf("missing is unset: %+v %v", s, ok)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, ok := src.Read(); ok {
			t.Fatal("broken read")
		}
	}
	if warned != 1 {
		t.Errorf("warned %d times", warned)
	}
}

func TestAccessLogSettings(t *testing.T) {
	s, err := retention.Parse([]byte(`{"eventsHours":24,"accessLogHours":48,"accessLogMaxMiB":2048,"accessLogOff":true}`))
	if err != nil || s.AccessLogHours != 48 || s.AccessLogMaxMiB != 2048 || !s.AccessLogOff {
		t.Fatalf("valid: %+v %v", s, err)
	}
	if a := s.AccessLog(); a.On || a.Age != 48*time.Hour || a.MaxBytes != 2048<<20 {
		t.Errorf("in effect %+v", a)
	}
	// Unset: on, a week, 4 GiB.
	if a := (retention.Settings{}).AccessLog(); !a.On || a.Age != 168*time.Hour || a.MaxBytes != 4096<<20 {
		t.Errorf("defaults %+v", a)
	}
	for name, raw := range map[string]string{
		"hours too long":  `{"accessLogHours":8761}`,
		"hours negative":  `{"accessLogHours":-1}`,
		"size too small":  `{"accessLogMaxMiB":63}`,
		"size too large":  `{"accessLogMaxMiB":102401}`,
		"switch a string": `{"accessLogOff":"yes"}`,
	} {
		if _, err := retention.Parse([]byte(raw)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	// Round trip through the stored form.
	back, err := retention.Parse(retention.Encode(retention.Settings{AccessLogOff: true}))
	if err != nil || !back.AccessLogOff || back.AccessLogHours != 0 {
		t.Errorf("round trip %+v %v", back, err)
	}
}
