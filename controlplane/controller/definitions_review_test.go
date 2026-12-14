package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
)

func definitionsOver(c client.Reader, gateway string) *kubeDefinitions {
	return &kubeDefinitions{ctx: context.Background(), log: logr.Discard(), reader: c, namespace: "gw", gateway: gateway,
		resolved: map[string]dataplane.ResolvedDefinition{}, failed: map[string]error{}, read: map[string]*corev1.ConfigMap{}, memory: newDefinitionMemory()}
}

// Every listed definition is looked at, used or not; a good one says nothing.
func TestProblemsCoverEveryListedDefinition(t *testing.T) {
	yes := true
	mk := func(name, body string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "gw", Name: name, Annotations: map[string]string{DefinitionForAnnotation: "gw/edge"}},
			Immutable: &yes, Data: map[string]string{"spec.json": body}}
	}
	idx := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "gw", Name: "edge" + DefinitionIndexSuffix}, Data: map[string]string{"configMaps": "good\nbad\nmissing"}}
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(idx, mk("good", `{"openapi":"3.0.3","paths":{"/a":{}}}`), mk("bad", `{"openapi":"2.0","paths":{}}`)).Build()
	got := strings.Join(definitionsOver(c, "edge").look(), "|")
	if !strings.Contains(got, "1 listed with this problem (names in the log): "+reasonNotOpenAPI) || !strings.Contains(got, "1 listed with this problem (names in the log): "+reasonNotAvailable) {
		t.Errorf("problems: %q", got)
	}
	for _, name := range []string{"good", "bad", "missing", "spec.json"} {
		if strings.Contains(got, name) {
			t.Errorf("%s named in a status: %q", name, got)
		}
	}
}

// A passing failure is not a verdict, and its text does not reach a status.
func TestPassingFailuresStayOutOfTheStatus(t *testing.T) {
	inner := fake.NewClientBuilder().WithScheme(scheme(t)).Build()
	c := interceptor.NewClient(inner, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return errors.New("dial https://10.0.0.1:6443 failed")
	}})
	d := definitionsOver(c, "edge")
	if got := d.look(); len(got) != 0 {
		t.Errorf("problems: %v", got)
	}
	if err := d.Unsettled(); err == nil || strings.Contains(err.Error(), "10.0.0.1") {
		t.Errorf("unsettled: %v", err)
	}
}

// A name no object can have is not asked for: the refusal would read as a
// passing failure, retried with every update held back.
func TestIndexNameTooLongIsNoIndex(t *testing.T) {
	asked := false
	inner := fake.NewClientBuilder().WithScheme(scheme(t)).Build()
	c := interceptor.NewClient(inner, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		asked = true
		return errors.New("bad request")
	}})
	d := definitionsOver(c, strings.Repeat("a", 250))
	if _, err := d.Resolve("cm/key"); err == nil || !strings.Contains(err.Error(), reasonNoIndex) {
		t.Errorf("resolve: %v", err)
	}
	if asked || d.Unsettled() != nil {
		t.Errorf("asked %v unsettled %v", asked, d.Unsettled())
	}
}

func readyDefinition(name, body string) *corev1.ConfigMap {
	yes := true
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "gw", Name: name, UID: "u-" + types.UID(name), ResourceVersion: "1", Annotations: map[string]string{DefinitionForAnnotation: "gw/edge"}},
		Immutable: &yes, Data: map[string]string{"spec.json": body}}
}

func definitionIndex(names string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "gw", Name: "edge" + DefinitionIndexSuffix}, Data: map[string]string{"configMaps": names}}
}

const goodDefinition = `{"openapi":"3.0.3","paths":{"/a":{}}}`

func preflightTool(t *testing.T, body string) *preflight.Checker {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "tool")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return preflight.New(path, dir)
}

// What passes the minimal check and the module would refuse closes the
// route, as does no answer at all; only a pass delivers.
func TestModuleCheckDecides(t *testing.T) {
	for body, want := range map[string]string{"exit 0": "", "exit 1": reasonRefused, "exit 3": reasonNotChecked} {
		c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(definitionIndex("api"), readyDefinition("api", goodDefinition)).Build()
		d := definitionsOver(c, "edge")
		d.checker = preflightTool(t, body)
		_, err := d.Resolve("api/spec.json")
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", body, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: %v", body, err)
		}
		if d.Unsettled() != nil {
			t.Errorf("%s: unsettled would hold back the Gateway: %v", body, d.Unsettled())
		}
	}
}

// A tool that cannot be run is not a pass.
func TestModuleCheckToolMissing(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(definitionIndex("api"), readyDefinition("api", goodDefinition)).Build()
	d := definitionsOver(c, "edge")
	d.checker = preflight.New(filepath.Join(t.TempDir(), "gone"), t.TempDir())
	if _, err := d.Resolve("api/spec.json"); err == nil || !strings.Contains(err.Error(), reasonNotChecked) {
		t.Errorf("resolve: %v", err)
	}
}

func countingGets(t *testing.T, objs ...client.Object) (client.Reader, *int) {
	t.Helper()
	gets := 0
	inner := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).Build()
	return interceptor.NewClient(inner, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, o client.Object, opts ...client.GetOption) error {
		gets++
		return c.Get(ctx, k, o, opts...)
	}}), &gets
}

// Any tenant's write reconciles every Gateway: the look at the index is not
// repeated for each, and what a key holds is judged once per content.
func TestRepeatedReconcilesDoNotRepeatTheWork(t *testing.T) {
	c, gets := countingGets(t, definitionIndex("api"), readyDefinition("api", goodDefinition))
	memory := newDefinitionMemory()
	over := func() *kubeDefinitions {
		d := definitionsOver(c, "edge")
		d.memory = memory
		return d
	}
	r := &Reconciler{Reader: c, defMemory: memory}
	waitForLook := func(r *Reconciler, gw string) {
		t.Helper()
		for range 500 {
			r.indexProblems("gw", gw)
			memory.mu.Lock()
			done := !memory.looking[storeKey("gw", gw)] && !memory.problems[storeKey("gw", gw)].at.IsZero()
			memory.mu.Unlock()
			if done {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("no look finished")
	}
	waitForLook(r, "edge")
	first := *gets
	waitForLook(r, "edge")
	if *gets != first {
		t.Errorf("reads went from %d to %d", first, *gets)
	}
	// No index at all: the same.
	c2, gets2 := countingGets(t)
	r2 := &Reconciler{Reader: c2, defMemory: memory}
	for range 3 {
		waitForLook(r2, "none")
	}
	if *gets2 != 1 {
		t.Errorf("%d reads of a missing index", *gets2)
	}
	runs := filepath.Join(t.TempDir(), "runs")
	tool := preflightTool(t, "echo x >> "+runs)
	for range 3 {
		d := over()
		d.checker = tool
		if _, err := d.Resolve("api/spec.json"); err != nil {
			t.Fatal(err)
		}
	}
	if data, _ := os.ReadFile(runs); len(data) > 0 {
		t.Errorf("judged again: the earlier look already holds the verdict, ran %q", data)
	}
}

func denying(t *testing.T, objs ...client.Object) (client.Reader, *bool) {
	t.Helper()
	deny := false
	inner := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).Build()
	return interceptor.NewClient(inner, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, o client.Object, opts ...client.GetOption) error {
		if deny {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, k.Name, errors.New("no"))
		}
		return c.Get(ctx, k, o, opts...)
	}}), &deny
}

// Denied after working: a mistake in the permissions, the configuration in
// effect stays, for a while.
func TestDeniedReadOfWhatWasReadIsHeld(t *testing.T) {
	c, deny := denying(t, definitionIndex("api"), readyDefinition("api", goodDefinition))
	memory := newDefinitionMemory()
	d := definitionsOver(c, "edge")
	d.memory = memory
	if _, err := d.Resolve("api/spec.json"); err != nil {
		t.Fatal(err)
	}
	*deny = true
	d = definitionsOver(c, "edge")
	d.memory = memory
	d.Resolve("api/spec.json")
	if d.Unsettled() == nil {
		t.Error("the routes would close over a permissions mistake")
	}
	key := "gw/edge" + DefinitionIndexSuffix
	if memory.hold(key, time.Now().Add(forbiddenHold+time.Second)) {
		t.Error("held for good")
	}
}

// Denied from the start: no installation here. Holding the build would let a
// tenant stop every update of the Gateway by naming a definition.
func TestDeniedFirstReadIsAVerdict(t *testing.T) {
	c, deny := denying(t)
	*deny = true
	d := definitionsOver(c, "edge")
	if _, err := d.Resolve("api/spec.json"); err == nil || !strings.Contains(err.Error(), reasonNoIndex) {
		t.Errorf("resolve: %v", err)
	}
	if d.Unsettled() != nil {
		t.Errorf("unsettled: %v", d.Unsettled())
	}
}

// A name no object can have is reported, not retried.
func TestIndexEntryWithBadName(t *testing.T) {
	c, gets := countingGets(t, definitionIndex("Not A Name"))
	d := definitionsOver(c, "edge")
	got := strings.Join(d.look(), "|")
	if !strings.Contains(got, reasonNotAvailable) || strings.Contains(got, "Not A Name") || d.Unsettled() != nil || *gets != 1 {
		t.Errorf("problems %q unsettled %v gets %d", got, d.Unsettled(), *gets)
	}
}

// A caller going away is no verdict, on anything.
func TestCancelledCheckIsNoVerdict(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(definitionIndex("api"), readyDefinition("api", goodDefinition)).Build()
	d := definitionsOver(c, "edge")
	d.checker = preflightTool(t, "exec sleep 30")
	ctx, cancel := context.WithCancel(context.Background())
	d.ctx = ctx
	d.loadIndex()
	d.read["api"] = readyDefinition("api", goodDefinition)
	cancel()
	d.Resolve("api/spec.json")
	if d.Unsettled() == nil {
		t.Error("cancelled, and the route was closed")
	}
}

// The tool down says nothing of what proxies already run: it stays, and the
// build goes on. What is not in effect goes without the context layer.
func TestNoAnswerKeepsADefinitionInEffect(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(definitionIndex("api"), readyDefinition("api", goodDefinition)).Build()
	for name, inEffect := range map[string]bool{"in effect": true, "new": false} {
		d := definitionsOver(c, "edge")
		d.checker = preflightTool(t, "exit 3")
		d.inEffect = func(string) bool { return inEffect }
		r, err := d.Resolve("api/spec.json")
		if inEffect && (err != nil || r.SHA256 == "") {
			t.Errorf("%s: %+v %v", name, r, err)
		}
		if !inEffect && err == nil {
			t.Errorf("%s: passed unchecked", name)
		}
		if d.Unsettled() != nil {
			t.Errorf("%s: unsettled would stop every update: %v", name, d.Unsettled())
		}
	}
}
