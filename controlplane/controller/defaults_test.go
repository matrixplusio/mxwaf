package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/defaults"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func defaultsMap(data string) *corev1.ConfigMap {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "defaults"}}
	if data != "" {
		cm.Data = map[string]string{defaults.Key: data}
	}
	return cm
}

// What cannot be read leaves the last read in effect; before anything was
// read, the built-in WAF defaults, and the trusted proxies unknown.
func TestDefaultsRead(t *testing.T) {
	ctx := context.Background()
	if s, known, note := (*Defaults)(nil).settings(ctx); !s.IsZero() || !known || note != "" {
		t.Errorf("nil: %+v %v %q", s, known, note)
	}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(defaultsMap(`{"mode":"Block","trustedProxies":["192.0.2.0/24"]}`)).Build()
	d := &Defaults{Namespace: "mxwaf-system", Name: "defaults", Reader: c}
	s, known, note := d.settings(ctx)
	if s.Mode != "Block" || !known || note != "" || s.WAF().Mode != policy.ModeBlock {
		t.Fatalf("%+v %v %q", s, known, note)
	}
	if p := platformProxies(s, known, true); p == nil || p.Unknown || len(p.Ranges) != 1 {
		t.Errorf("proxies %+v", p)
	}
	if platformProxies(s, known, false) != nil {
		t.Error("proxies without the layer")
	}
	// Written past the API, not valid: the last read stays, said so.
	cm := defaultsMap(`{"mode":"Off"}`)
	var stored corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKeyFromObject(cm), &stored)
	stored.Data = cm.Data
	if err := c.Update(ctx, &stored); err != nil {
		t.Fatal(err)
	}
	s, known, note = d.settings(ctx)
	if s.Mode != "Block" || !known || note == "" {
		t.Errorf("unreadable after a read: %+v %v %q", s, known, note)
	}
	// A replica that never read them: built-in WAF defaults, proxies unknown.
	fresh := &Defaults{Namespace: "mxwaf-system", Name: "defaults", Reader: c}
	s, known, note = fresh.settings(ctx)
	if !s.IsZero() || known || note == "" {
		t.Errorf("never read: %+v %v %q", s, known, note)
	}
	if p := platformProxies(s, known, true); p == nil || !p.Unknown {
		t.Errorf("proxies %+v", p)
	}
	// Gone: the same.
	gone := &Defaults{Namespace: "mxwaf-system", Name: "missing", Reader: c}
	if _, known, note := gone.settings(ctx); known || note == "" {
		t.Errorf("missing: %v %q", known, note)
	}
	// Empty, as the chart makes it: nothing set, known.
	empty := &Defaults{Namespace: "mxwaf-system", Name: "empty", Reader: fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "empty"}}).Build()}
	if s, known, note := empty.settings(ctx); !s.IsZero() || !known || note != "" {
		t.Errorf("empty: %+v %v %q", s, known, note)
	}
}

// Review L-1: the ConfigMap made again empty over settings in effect is
// recorded, counted and said, until settings are saved again.
func TestDefaultsRecreatedEmpty(t *testing.T) {
	ctx := context.Background()
	cm := defaultsMap(`{"mode":"Block"}`)
	cm.UID = "first"
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(cm).Build()
	var records []map[string]any
	d := &Defaults{Namespace: "mxwaf-system", Name: "defaults", Reader: c, Record: func(f map[string]any) { records = append(records, f) }}
	if s, _, note := d.settings(ctx); s.Mode != "Block" || note != "" {
		t.Fatalf("%+v %q", s, note)
	}
	_ = c.Delete(ctx, cm)
	if s, known, note := d.settings(ctx); s.Mode != "Block" || !known || note == "" {
		t.Fatalf("deleted: %+v %q", s, note)
	}
	again := defaultsMap("")
	again.UID = "second"
	if err := c.Create(ctx, again); err != nil {
		t.Fatal(err)
	}
	s, known, note := d.settings(ctx)
	if !s.IsZero() || !known || !strings.Contains(note, "made again") || len(records) != 1 || !strings.Contains(records[0]["before"].(string), "Block") {
		t.Fatalf("recreated: %+v %v %q %v", s, known, note, records)
	}
	// Still said on the next read; not recorded twice.
	if _, _, note := d.settings(ctx); note == "" || len(records) != 1 {
		t.Errorf("%q %d", note, len(records))
	}
	// Saved again (even empty, with its history): no longer said.
	var stored corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKeyFromObject(again), &stored)
	stored.Data = map[string]string{defaults.HistoryKey: "[]"}
	_ = c.Update(ctx, &stored)
	if _, _, note := d.settings(ctx); note != "" {
		t.Errorf("after a save: %q", note)
	}
	// Cleared through the API (same object) is not a reset.
	fresh := &Defaults{Namespace: "mxwaf-system", Name: "defaults", Reader: c, Record: func(f map[string]any) { records = append(records, f) }}
	_, _, _ = fresh.settings(ctx)
	if len(records) != 1 {
		t.Errorf("%d records", len(records))
	}
}
