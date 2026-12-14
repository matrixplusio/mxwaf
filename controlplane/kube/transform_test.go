package kube

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

func TestTransformCached(t *testing.T) {
	g := &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Name: "office",
		Annotations:   map[string]string{lastApplied: "{...}", "team": "ops"},
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}}},
		Spec: v1alpha1.IPGroupSpec{Entries: []string{"2001:0db8:000a:000b:0003:0004:100.200.103.255/128", "192.0.2.1", "not an address"}}}
	out, err := TransformCached(g)
	if err != nil || out != g {
		t.Fatal(err)
	}
	// Only the annotations the control plane reads stay (readAnnotations).
	if g.ManagedFields != nil || len(g.Annotations) != 0 {
		t.Errorf("metadata: %+v", g.ObjectMeta)
	}
	if e := g.Spec.Entries; e[0] != "2001:db8:a:b:3:4:64c8:67ff/128" || e[1] != "192.0.2.1/32" || e[2] != "not an address" {
		t.Errorf("entries: %v", e)
	}
	p := &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{lastApplied: "{...}"}, ManagedFields: []metav1.ManagedFieldsEntry{{}}}}
	_, _ = TransformCached(p)
	if p.ManagedFields != nil || len(p.Annotations) != 0 {
		t.Errorf("policy: %+v", p.ObjectMeta)
	}
}

// liveGroups answers Get from its map, as the API server would: what the
// cache holds without entries is read whole from here.
type liveGroups struct {
	client.Reader
	items map[string]v1alpha1.IPGroup
	err   error
	gets  int
}

func (l *liveGroups) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	l.gets++
	if l.err != nil {
		return l.err
	}
	g, ok := l.items[key.Namespace+"/"+key.Name]
	if !ok {
		return apierrors.NewNotFound(schema.GroupResource{Resource: "ipgroups"}, key.Name)
	}
	*obj.(*v1alpha1.IPGroup) = g
	return nil
}

func slimGroups(n int) []v1alpha1.IPGroup {
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	var out []v1alpha1.IPGroup
	for i := range n {
		g := ipGroup("shop", fmt.Sprintf("g%03d", i), fmt.Sprintf("192.0.2.%d", i%250))
		g.UID, g.Generation = types.UID(fmt.Sprintf("u%d", i)), 1
		g.CreationTimestamp = metav1.NewTime(at.Add(time.Duration(i) * time.Second))
		out = append(out, g)
	}
	return out
}

// Of each namespace the cache keeps the entries of MaxGroupsPerNamespace
// groups; a deletion frees a place for the next one to arrive.
func TestGroupSlimmer(t *testing.T) {
	s := NewGroupSlimmer()
	all := slimGroups(MaxGroupsPerNamespace + 6)
	// Newest first, as a list may come: the oldest arrive past the share.
	var cached []v1alpha1.IPGroup
	for i := len(all) - 1; i >= 0; i-- {
		g := all[i].DeepCopy()
		out, _ := s.Transform(g)
		cached = append(cached, *out.(*v1alpha1.IPGroup))
	}
	slim := 0
	for _, g := range cached {
		if s.Slim(g.UID) {
			slim++
			if len(g.Spec.Entries) != 0 {
				t.Errorf("%s slim with entries", g.Name)
			}
		}
	}
	if slim != 6 {
		t.Fatalf("%d slim, want 6", slim)
	}
	// Another namespace has its own share.
	other := ipGroup("cart", "g", "192.0.2.1")
	other.UID = "c1"
	if _, _ = s.Transform(&other); s.Slim("c1") || len(other.Spec.Entries) != 1 {
		t.Errorf("another namespace's group slimmed")
	}
	// An update of a whole group keeps it whole.
	again := all[len(all)-1].DeepCopy()
	if _, _ = s.Transform(again); s.Slim(again.UID) || len(again.Spec.Entries) != 1 {
		t.Errorf("a whole group slimmed on update")
	}
	// A whole one deleted: a slim one updated next is whole again.
	s.Forget(toolscache.DeletedFinalStateUnknown{Obj: all[len(all)-1].DeepCopy()})
	back := all[0].DeepCopy()
	if !s.Slim(back.UID) {
		t.Fatalf("the oldest should be slim")
	}
	if _, _ = s.Transform(back); s.Slim(back.UID) || len(back.Spec.Entries) != 1 {
		t.Errorf("not whole after a place was freed")
	}
	var none *GroupSlimmer
	g := all[1].DeepCopy()
	if _, _ = none.Transform(g); len(g.Spec.Entries) != 1 || none.Slim(g.UID) {
		t.Errorf("a nil slimmer slims")
	}
}

// Fill reads whole the slim groups the bound keeps, and only those; a group
// gone is left out, a read that fails fails the whole.
func TestGroupSlimmerFill(t *testing.T) {
	s := NewGroupSlimmer()
	all := slimGroups(MaxGroupsPerNamespace + 6)
	live := &liveGroups{items: map[string]v1alpha1.IPGroup{}}
	var cached []v1alpha1.IPGroup
	for i := len(all) - 1; i >= 0; i-- {
		live.items["shop/"+all[i].Name] = *all[i].DeepCopy()
		g := all[i].DeepCopy()
		out, _ := s.Transform(g)
		cached = append(cached, *out.(*v1alpha1.IPGroup))
	}
	got, err := s.Fill(context.Background(), live, cached, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The six oldest are slim and within the bound: read; the six newest
	// are whole and past it.
	if live.gets != 6 {
		t.Errorf("%d reads, want 6", live.gets)
	}
	for _, g := range got {
		if len(g.Spec.Entries) != 1 {
			t.Errorf("%s without entries", g.Name)
		}
	}
	for _, g := range cached {
		if s.Slim(g.UID) && len(g.Spec.Entries) != 0 {
			t.Errorf("the cache's object changed: %s", g.Name)
		}
	}
	// Parsed already: not read again.
	live.gets = 0
	if _, err := s.Fill(context.Background(), live, cached, func(*v1alpha1.IPGroup) bool { return false }); err != nil || live.gets != 0 {
		t.Errorf("%v, %d reads", err, live.gets)
	}
	// Gone meanwhile: left out.
	delete(live.items, "shop/g000")
	got, err = s.Fill(context.Background(), live, cached, nil)
	if err != nil || len(got) != len(cached)-1 || slices.ContainsFunc(got, func(g v1alpha1.IPGroup) bool { return g.Name == "g000" }) {
		t.Errorf("%v, %d of %d", err, len(got), len(cached))
	}
	live.err = errors.New("the API server is away")
	if _, err := s.Fill(context.Background(), live, cached, nil); err == nil {
		t.Errorf("a failed read passed")
	}
	if _, err := s.Fill(context.Background(), nil, cached, nil); err == nil {
		t.Errorf("no reader passed")
	}
}

// Review 6 H-2, part: one namespace of 1000 groups of 1024 entries, as the
// cache holds them. Within 64 the entries are kept; the rest is metadata.
func TestSlimmedNamespaceIsBounded(t *testing.T) {
	s := NewGroupSlimmer()
	before := heapInUse()
	var cached []v1alpha1.IPGroup
	for g := range 1000 {
		entries := make([]string, 1024)
		for i := range entries {
			entries[i] = longCanonical(1, g, i)
		}
		item := ipGroup("shop", fmt.Sprintf("g%04d", g), entries...)
		item.UID = types.UID(fmt.Sprintf("u%d", g))
		one := roundTrip(t, []v1alpha1.IPGroup{item})
		out, _ := s.Transform(&one[0])
		cached = append(cached, *out.(*v1alpha1.IPGroup))
	}
	held := heapInUse() - before
	t.Logf("1000 groups of 1024 43-character entries in one namespace: %d MiB cached", held>>20)
	// 64 whole groups are about 6 MiB; 1000 whole ones were 86 MiB (review 6).
	if held > 16<<20 {
		t.Errorf("%d MiB cached; at most 16", held>>20)
	}
	runtime.KeepAlive(cached)
}
