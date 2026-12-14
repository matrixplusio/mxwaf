package keyrotation

import (
	"context"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/challenge"
)

var key = client.ObjectKey{Namespace: "mxwaf", Name: "keys"}

func rotator(t *testing.T, objs ...client.Object) (*Rotator, *time.Time) {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	r := &Rotator{Client: fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build(), Secret: key,
		Every: 24 * time.Hour, Propagation: 5 * time.Minute, PassLifetime: time.Hour + time.Minute, Check: time.Minute, Log: logr.Discard()}
	r.now = func() time.Time { return now }
	return r, &now
}

func keysOf(t *testing.T, r *Rotator) ([]challenge.Key, string) {
	t.Helper()
	var s corev1.Secret
	if err := r.Client.Get(context.Background(), key, &s); err != nil {
		t.Fatal(err)
	}
	ks, err := challenge.ParseKeys(s.Data[DataKey])
	if err != nil {
		t.Fatal(err)
	}
	return ks, s.Annotations[phaseAnnotation]
}

func step(t *testing.T, r *Rotator) {
	t.Helper()
	if err := r.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// A whole rotation: nothing signs with a key before every reader had time
// to see it, and the old key stays while passes it signed may live.
func placeholder() *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Type: corev1.SecretTypeOpaque}
}

func TestRotation(t *testing.T) {
	r, now := rotator(t, placeholder())
	step(t, r)
	ks, phase := keysOf(t, r)
	if len(ks) != 1 || phase != phaseStable {
		t.Fatalf("created: %v %s", ks, phase)
	}
	first := ks[0].ID

	*now = now.Add(23 * time.Hour)
	step(t, r)
	if ks, _ := keysOf(t, r); len(ks) != 1 {
		t.Fatal("rotated early")
	}
	*now = now.Add(time.Hour)
	step(t, r)
	ks, phase = keysOf(t, r)
	if len(ks) != 2 || phase != phaseStaged || ks[0].ID != first {
		t.Fatalf("staged: %v %s", ks, phase)
	}
	second := ks[1].ID

	*now = now.Add(4 * time.Minute)
	step(t, r)
	if ks, _ := keysOf(t, r); ks[0].ID != first {
		t.Fatal("switched before every reader could see the new key")
	}
	*now = now.Add(time.Minute)
	step(t, r)
	ks, phase = keysOf(t, r)
	if len(ks) != 2 || phase != phaseSwitched || ks[0].ID != second || ks[1].ID != first {
		t.Fatalf("switched: %v %s", ks, phase)
	}

	*now = now.Add(time.Hour)
	step(t, r)
	if ks, _ := keysOf(t, r); len(ks) != 2 {
		t.Fatal("old key retired while its passes may live")
	}
	*now = now.Add(time.Minute)
	step(t, r)
	ks, phase = keysOf(t, r)
	if len(ks) != 1 || phase != phaseStable || ks[0].ID != second {
		t.Fatalf("retired: %v %s", ks, phase)
	}
}

// A Secret with anything else is left as it is.
func TestForeignSecretLeftAlone(t *testing.T) {
	for name, s := range map[string]*corev1.Secret{
		"not a key file": {ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name,
			Annotations: map[string]string{phaseAnnotation: phaseStable, sinceAnnotation: "2026-01-01T00:00:00Z"}},
			Data: map[string][]byte{DataKey: []byte("garbage")}},
	} {
		r, _ := rotator(t, s)
		if err := r.Step(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		var got corev1.Secret
		_ = r.Client.Get(context.Background(), key, &got)
		if string(got.Data[DataKey]) != string(s.Data[DataKey]) {
			t.Errorf("%s: changed", name)
		}
	}
}

// A key file not made here is taken over with a new key staged at once:
// whoever made it may know its keys.
func TestTakeOver(t *testing.T) {
	file := []byte("k1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
	r, now := rotator(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Data: map[string][]byte{DataKey: file}})
	step(t, r)
	ks, phase := keysOf(t, r)
	if len(ks) != 2 || ks[0].ID != "k1" || phase != phaseStaged {
		t.Fatalf("%v %s", ks, phase)
	}
	*now = now.Add(5 * time.Minute)
	step(t, r)
	*now = now.Add(time.Hour + time.Minute)
	step(t, r)
	if ks, phase := keysOf(t, r); len(ks) != 1 || ks[0].ID == "k1" || phase != phaseStable {
		t.Errorf("the key taken over still signs: %v %s", ks, phase)
	}
}

// The control plane never creates the Secret: that would need the right
// to create Secrets, service account token Secrets included.
func TestMissingSecretIsNotCreated(t *testing.T) {
	r, _ := rotator(t)
	if err := r.Step(context.Background()); err == nil {
		t.Fatal("a missing Secret was not reported")
	}
	var s corev1.Secret
	if err := r.Client.Get(context.Background(), key, &s); err == nil {
		t.Error("created")
	}
}

// Two keys not made here: the second goes after its passes, and the first
// is replaced right after, not a full period later.
func TestTakeOverTwoKeys(t *testing.T) {
	file := []byte("kA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nkB BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA\n")
	r, now := rotator(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}, Data: map[string][]byte{DataKey: file}})
	start := *now
	for range 200 {
		*now = now.Add(time.Minute)
		step(t, r)
		if ks, _ := keysOf(t, r); ks[0].ID != "kA" {
			if d := now.Sub(start); d > 2*time.Hour+30*time.Minute {
				t.Errorf("kA signed for %s", d)
			}
			return
		}
	}
	t.Error("kA still signs after 200 minutes")
}

// Keys replaced behind the annotations (by hand, or a helm rollback) are
// not taken for the control plane's own.
func TestReplacedKeysTakenOver(t *testing.T) {
	r, now := rotator(t, placeholder())
	step(t, r)
	var s corev1.Secret
	_ = r.Client.Get(context.Background(), key, &s)
	s.Data[DataKey] = []byte("kX AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
	if err := r.Client.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	step(t, r)
	if ks, phase := keysOf(t, r); len(ks) != 2 || ks[0].ID != "kX" || phase != phaseStaged {
		t.Errorf("%v %s", ks, phase)
	}
}

// A recorded time far ahead is an error, not a rotation that waits for it.
func TestFutureSince(t *testing.T) {
	r, now := rotator(t, placeholder())
	step(t, r)
	var s corev1.Secret
	_ = r.Client.Get(context.Background(), key, &s)
	s.Annotations[sinceAnnotation] = now.Add(time.Hour).UTC().Format(time.RFC3339)
	_ = r.Client.Update(context.Background(), &s)
	if err := r.Step(context.Background()); err == nil {
		t.Error("a time an hour ahead was accepted")
	}
}

// Data removed under the annotations (a Helm upgrade or rollback) is
// filled again rather than left stuck.
func TestEmptiedSecretFilled(t *testing.T) {
	r, _ := rotator(t, placeholder())
	step(t, r)
	var s corev1.Secret
	_ = r.Client.Get(context.Background(), key, &s)
	delete(s.Data, DataKey)
	_ = r.Client.Update(context.Background(), &s)
	step(t, r)
	if ks, phase := keysOf(t, r); len(ks) != 1 || phase != phaseStable {
		t.Errorf("%v %s", ks, phase)
	}
}
