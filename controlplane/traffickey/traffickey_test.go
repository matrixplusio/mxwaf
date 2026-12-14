package traffickey

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var ref = client.ObjectKey{Namespace: "mxwaf-system", Name: "mxwaf-traffic-key"}

func cluster(t *testing.T, s *corev1.Secret) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	b := fake.NewClientBuilder().WithScheme(scheme)
	if s != nil {
		b = b.WithObjects(s)
	}
	return b.Build()
}

func TestEnsureFillsOnceAndKeeps(t *testing.T) {
	c := cluster(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}})
	now := time.Date(2026, 11, 3, 8, 0, 0, 0, time.UTC)
	k, err := Ensure(context.Background(), c, ref, now)
	if err != nil || len(k.Bytes) != keyBytes || !k.Since.Equal(now) {
		t.Fatalf("%v %+v", err, k)
	}
	again, err := Ensure(context.Background(), c, ref, now.Add(time.Hour))
	if err != nil || string(again.Bytes) != string(k.Bytes) || !again.Since.Equal(now) {
		t.Errorf("a restart makes a new key: %v %+v", err, again)
	}
}

func TestEnsureRefuses(t *testing.T) {
	if _, err := Ensure(context.Background(), cluster(t, nil), ref, time.Now()); err == nil {
		t.Error("no Secret: the chart makes it, this does not")
	}
	for name, data := range map[string]map[string][]byte{
		"short key":  {DataKey: []byte("short")},
		"other data": {"password": []byte("x")},
	} {
		c := cluster(t, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}, Data: data})
		if _, err := Ensure(context.Background(), c, ref, time.Now()); !errors.Is(err, ErrNotOurs) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
