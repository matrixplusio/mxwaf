// Package traffickey keeps the hash key of the traffic statistics' sketches
// (docs/design/traffic-stats.md, section 3), and the OIDC sign-in's master
// key, each in a Secret of the control plane's namespace. The Secret is made empty by whoever installs the control
// plane, which then fills it once: the control plane needs no right to
// create Secrets. The key stays as long as the Secret does, uninstalls
// included; a new key makes old and new sketches merge too high, which the
// API says for ranges across the change.
package traffickey

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// DataKey is the Secret's entry holding the key's 16 bytes.
	DataKey = "hash-key"
	// CreatedAnnotation is when the key was made, RFC 3339.
	CreatedAnnotation = "mxwaf.matrixplus.io/hash-key-created"
	keyBytes          = 16
)

// Key is the key and when it was made.
type Key struct {
	Bytes []byte
	Since time.Time
}

// ErrNotOurs is a Secret holding something other than a key: replacing it
// would cost what was made with what it held, so a person decides.
var ErrNotOurs = errors.New("the key Secret holds something that is not a key; empty it, or delete its data, to have a new key made")

// Spec says which key a Secret holds.
type Spec struct {
	// What names the key in errors.
	What, DataKey, CreatedAnnotation string
	Bytes                            int
}

// Traffic is the traffic statistics' hash key.
var Traffic = Spec{What: "traffic key", DataKey: DataKey, CreatedAnnotation: CreatedAnnotation, Bytes: keyBytes}

// OIDC is the master key the OIDC sign-in's cookie keys are derived from:
// one for every replica, so that a cookie signed by one is good on another.
var OIDC = Spec{What: "OIDC key", DataKey: "oidc-key", CreatedAnnotation: "mxwaf.matrixplus.io/oidc-key-created", Bytes: 32}

// Ensure reads the traffic key from the Secret, filling it with a new one
// when it is empty.
func Ensure(ctx context.Context, c client.Client, ref client.ObjectKey, now time.Time) (Key, error) {
	return EnsureSpec(ctx, c, ref, Traffic, now)
}

// EnsureSpec reads a key from the Secret, filling it with a new one when it
// is empty. Two replicas filling it at once conflict, and the loser reads
// the winner's key.
func EnsureSpec(ctx context.Context, c client.Client, ref client.ObjectKey, spec Spec, now time.Time) (Key, error) {
	for attempt := 0; ; attempt++ {
		var s corev1.Secret
		if err := c.Get(ctx, ref, &s); err != nil {
			return Key{}, fmt.Errorf("reading the %s Secret %s: %w", spec.What, ref, err)
		}
		if k, ok, err := read(&s, spec); err != nil || ok {
			return k, err
		}
		b := make([]byte, spec.Bytes)
		if _, err := rand.Read(b); err != nil {
			return Key{}, err
		}
		if s.Data == nil {
			s.Data = map[string][]byte{}
		}
		s.Data[spec.DataKey] = b
		if s.Annotations == nil {
			s.Annotations = map[string]string{}
		}
		at := now.UTC().Truncate(time.Second)
		s.Annotations[spec.CreatedAnnotation] = at.Format(time.RFC3339)
		err := c.Update(ctx, &s)
		switch {
		case err == nil:
			return Key{Bytes: b, Since: at}, nil
		case apierrors.IsConflict(err) && attempt < 3:
			continue
		default:
			return Key{}, fmt.Errorf("writing the %s Secret %s: %w", spec.What, ref, err)
		}
	}
}

func read(s *corev1.Secret, spec Spec) (Key, bool, error) {
	b, ok := s.Data[spec.DataKey]
	if !ok || len(b) == 0 {
		if len(s.Data) > 0 {
			return Key{}, false, ErrNotOurs
		}
		return Key{}, false, nil
	}
	if len(b) != spec.Bytes {
		return Key{}, false, ErrNotOurs
	}
	// A key without its time is still the key: only ranges across a change
	// lose the warning.
	since, _ := time.Parse(time.RFC3339, s.Annotations[spec.CreatedAnnotation])
	return Key{Bytes: b, Since: since}, true, nil
}
