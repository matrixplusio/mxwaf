package controller

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	kptr "k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// keySecretReader answers for the key Secret alone, as the test sets it.
type keySecretReader struct {
	data []byte
	err  error
	// written are the managed fields' times; none leaves them out.
	written []time.Time
}

func (k *keySecretReader) Get(_ context.Context, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	if k.err != nil {
		return k.err
	}
	s := obj.(*corev1.Secret)
	s.ResourceVersion = "7"
	s.Data = map[string][]byte{"keys": k.data}
	s.ManagedFields = nil
	for _, w := range k.written {
		s.ManagedFields = append(s.ManagedFields, metav1.ManagedFieldsEntry{Manager: "rotator", Time: &metav1.Time{Time: w}})
	}
	return nil
}

func (k *keySecretReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("not used")
}

func TestChallengeKeyFile(t *testing.T) {
	valid := []byte("k1 " + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + "\n")
	start := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	clock := start
	rd := &keySecretReader{}
	keys := &ChallengeKeys{
		Gateways: []types.NamespacedName{{Namespace: "edge", Name: "gw"}},
		Secret:   types.NamespacedName{Namespace: "mxwaf", Name: "keys"},
		File:     "/etc/mxwaf/challenge/keys", Settle: 5 * time.Minute,
		Now: func() time.Time { return clock },
	}
	// The cached client sees no Opaque Secret; the reader does.
	r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(scheme(t)).Build(), Reader: rd, ChallengeKeys: keys}
	step := func(name string, at time.Duration, data []byte, err error, file string, again time.Duration) {
		t.Helper()
		clock, rd.data, rd.err = start.Add(at), data, err
		got, due := r.challengeKeyFile(context.Background(), "edge", "gw")
		if got != file || due != again {
			t.Errorf("%s: %q, again after %v", name, got, due)
		}
	}
	notFound := apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, "keys")
	step("rendered empty", 0, nil, nil, "", keysRecheckMissing)
	step("filled", time.Minute, valid, nil, "", keysRecheckMissing)
	// The wait runs from when the keys were first seen, not from when the
	// Secret was made: an old Secret filled now is no older in the pods.
	step("settling", 5*time.Minute+50*time.Second, valid, nil, "", 10*time.Second)
	step("settled", 6*time.Minute, valid, nil, keys.File, keysRecheckPresent)
	step("rotated, still valid", 30*time.Minute, valid, nil, keys.File, keysRecheckPresent)
	// Other errors keep the last decision.
	step("API error while named", 31*time.Minute, nil, errors.New("timeout"), keys.File, keysRecheckError)
	// Gone or invalid: dropped at once, and the wait starts over.
	step("emptied", 32*time.Minute, nil, nil, "", keysRecheckMissing)
	step("refilled", 33*time.Minute, valid, nil, "", keysRecheckMissing)
	step("API error while waiting", 34*time.Minute, nil, errors.New("timeout"), "", keysRecheckError)
	step("refilled, settled", 38*time.Minute, valid, nil, keys.File, keysRecheckPresent)
	step("deleted", 39*time.Minute, nil, notFound, "", keysRecheckMissing)
	step("not a key file", 40*time.Minute, []byte("k1 short\n"), nil, "", keysRecheckMissing)

	if file, due := r.challengeKeyFile(context.Background(), "edge", "other"); file != "" || due != 0 {
		t.Errorf("another gateway: %q %v", file, due)
	}
	// Without the setting nothing is named, whatever the Secret holds.
	rd.data, rd.err = valid, nil
	if file, _ := (&Reconciler{Client: r.Client, Reader: rd}).challengeKeyFile(context.Background(), "edge", "gw"); file != "" {
		t.Errorf("unset: %q", file)
	}
}

// A control plane started after the keys were written must not wait the
// whole Settle again: the wait runs from the Secret's last write, once the
// proxies all mount it.
func TestChallengeKeyFileAfterRestart(t *testing.T) {
	valid := []byte("k1 " + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + "\n")
	now := time.Date(2026, 11, 25, 2, 0, 0, 0, time.UTC)
	fresh := func(dep func(*appsv1.Deployment), written ...time.Time) *Reconciler {
		r, _ := provisioning(t, 10, keysDeployment(t, dep)...)
		r.Reader = &keySecretReader{data: valid, written: written}
		r.ChallengeKeys = &ChallengeKeys{
			Gateways: []types.NamespacedName{{Namespace: "edge", Name: "gw"}},
			Secret:   types.NamespacedName{Namespace: "mxwaf-system", Name: "keys"},
			File:     "/etc/mxwaf/challenge/keys", Settle: 5 * time.Minute,
			Now: func() time.Time { return now },
		}
		return r
	}
	rolledOut := func(*appsv1.Deployment) {}
	cases := []struct {
		name    string
		dep     func(*appsv1.Deployment)
		written []time.Time
		file    bool
		again   time.Duration
	}{
		{"written long ago", rolledOut, []time.Time{now.Add(-time.Hour)}, true, keysRecheckPresent},
		// The API server's clock may run behind: settleSkew more.
		{"written Settle and the skew ago", rolledOut, []time.Time{now.Add(-5*time.Minute - settleSkew)}, true, keysRecheckPresent},
		{"written exactly Settle ago", rolledOut, []time.Time{now.Add(-5 * time.Minute)}, false, keysRecheckMissing},
		// The latest entry counts: a field written since may be the keys.
		{"one entry recent", rolledOut, []time.Time{now.Add(-time.Hour), now.Add(-5*time.Minute - settleSkew + 10*time.Second)}, false, 10 * time.Second},
		{"just rotated", rolledOut, []time.Time{now.Add(-time.Minute)}, false, keysRecheckMissing},
		// Ahead of this clock: waits from now, never longer than Settle.
		{"from the future", rolledOut, []time.Time{now.Add(time.Hour)}, false, keysRecheckMissing},
		{"no time recorded", rolledOut, nil, false, keysRecheckMissing},
		// Old keys, but pods that may not mount them yet: from now.
		{"no proxies yet", nil, []time.Time{now.Add(-time.Hour)}, true, keysRecheckPresent},
		{"rolling out", func(d *appsv1.Deployment) { d.Status.Replicas, d.Status.UpdatedReplicas = 3, 2 }, []time.Time{now.Add(-time.Hour)}, false, keysRecheckMissing},
		{"template not yet seen", func(d *appsv1.Deployment) { d.Status.ObservedGeneration = 1 }, []time.Time{now.Add(-time.Hour)}, false, keysRecheckMissing},
		{"template without the mount", func(d *appsv1.Deployment) { d.Spec.Template.Spec.Volumes = nil }, []time.Time{now.Add(-time.Hour)}, false, keysRecheckMissing},
		{"an old pod draining", func(d *appsv1.Deployment) { d.Status.TerminatingReplicas = kptr.To[int32](1) }, []time.Time{now.Add(-time.Hour)}, false, keysRecheckMissing},
		{"draining not counted", func(d *appsv1.Deployment) { d.Status.TerminatingReplicas = nil }, []time.Time{now.Add(-time.Hour)}, false, keysRecheckMissing},
		{"someone else's Deployment", func(d *appsv1.Deployment) { d.Annotations[provision.AnnotationGatewayRef] = "edge/other" }, []time.Time{now.Add(-time.Hour)}, false, keysRecheckMissing},
	}
	for _, c := range cases {
		r := fresh(c.dep, c.written...)
		file, due := r.challengeKeyFile(context.Background(), "edge", "gw")
		if (file != "") != c.file || due != c.again {
			t.Errorf("%s: %q, again after %v", c.name, file, due)
		}
	}
	// Without a provisioner nothing says the pods mount it: from now.
	r := fresh(rolledOut, now.Add(-time.Hour))
	r.Provisioner = nil
	if file, _ := r.challengeKeyFile(context.Background(), "edge", "gw"); file != "" {
		t.Errorf("no provisioner: %q", file)
	}
	// From the future: named once Settle has passed on this clock.
	r = fresh(rolledOut, now.Add(time.Hour))
	r.challengeKeyFile(context.Background(), "edge", "gw")
	now = now.Add(5 * time.Minute)
	if file, _ := r.challengeKeyFile(context.Background(), "edge", "gw"); file == "" {
		t.Error("from the future: not named after Settle")
	}
	// Rolling out at the first look and still after the wait: not named
	// while an old pod is left; named as soon as the rollout is done.
	now = now.Add(time.Hour)
	r = fresh(func(d *appsv1.Deployment) { d.Status.UpdatedReplicas = 1 }, now.Add(-time.Hour))
	r.challengeKeyFile(context.Background(), "edge", "gw")
	now = now.Add(5 * time.Minute)
	if file, due := r.challengeKeyFile(context.Background(), "edge", "gw"); file != "" || due != keysRecheckMissing {
		t.Errorf("still rolling out after Settle: %q, again after %v", file, due)
	}
	var dep appsv1.Deployment
	key := types.NamespacedName{Namespace: "mxwaf-system", Name: provision.ObjectName(r.Provisioner.Defaults.NamePrefix, "edge", "gw")}
	if err := r.Provisioner.Client.Get(context.Background(), key, &dep); err != nil {
		t.Fatal(err)
	}
	dep.Status.UpdatedReplicas = dep.Status.Replicas
	if err := r.Provisioner.Client.Status().Update(context.Background(), &dep); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if file, _ := r.challengeKeyFile(context.Background(), "edge", "gw"); file == "" {
		t.Error("rolled out later: not named once the rollout is done")
	}
	// Named once, a rollout later does not take it away: the pods of a
	// template that mounts the file keep mounting it.
	dep.Status.UpdatedReplicas = 1
	if err := r.Provisioner.Client.Status().Update(context.Background(), &dep); err != nil {
		t.Fatal(err)
	}
	if file, _ := r.challengeKeyFile(context.Background(), "edge", "gw"); file == "" {
		t.Error("named, then a rollout: withdrawn")
	}
}

// keysDeployment is edge/gw's proxies, all of a template mounting the keys,
// as dep changes them; none for a nil dep.
func keysDeployment(t *testing.T, dep func(*appsv1.Deployment)) []client.Object {
	t.Helper()
	if dep == nil {
		return nil
	}
	d, err := provision.Parse([]byte(proxyDefaults))
	if err != nil {
		t.Fatal(err)
	}
	o := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "mxwaf-system", Name: provision.ObjectName(d.NamePrefix, "edge", "gw"), Generation: 2,
			Annotations: map[string]string{provision.AnnotationGatewayRef: "edge/gw"},
		},
		Status: appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 2, UpdatedReplicas: 2, TerminatingReplicas: kptr.To[int32](0)},
	}
	o.Spec.Template.Spec.Volumes = []corev1.Volume{{Name: "challenge-keys", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "keys"}}}}
	dep(o)
	return []client.Object{o}
}

// The start carries this clock's monotonic reading, as an API time does not:
// the wait then holds through a step of the wall clock.
func TestSettleFromKeepsTheMonotonicClock(t *testing.T) {
	now := time.Now()
	s := &corev1.Secret{}
	s.ManagedFields = []metav1.ManagedFieldsEntry{{Time: &metav1.Time{Time: now.Add(-time.Hour).Round(0)}}}
	from := settleFrom(s, now)
	// == tells a time with a monotonic reading from one without.
	if from == from.Round(0) {
		t.Error("no monotonic reading")
	}
	if want := now.Add(-time.Hour + settleSkew); !from.Equal(want) {
		t.Errorf("from %v, want %v", from, want)
	}
}

// A write just before a restart still gets the skew, though that puts the
// start ahead of now; one recorded ahead of now starts from now.
func TestSettleFromRecentWrite(t *testing.T) {
	now := time.Date(2026, 11, 25, 2, 0, 0, 0, time.UTC)
	at := func(w time.Time) time.Time {
		s := &corev1.Secret{}
		s.ManagedFields = []metav1.ManagedFieldsEntry{{Time: &metav1.Time{Time: w}}}
		return settleFrom(s, now)
	}
	if got, want := at(now.Add(-10*time.Second)), now.Add(settleSkew-10*time.Second); !got.Equal(want) {
		t.Errorf("written 10s ago: from %v, want %v", got, want)
	}
	if got := at(now); !got.Equal(now.Add(settleSkew)) {
		t.Errorf("written now: from %v", got)
	}
	if got := at(now.Add(time.Second)); !got.Equal(now) {
		t.Errorf("written ahead: from %v", got)
	}
}
