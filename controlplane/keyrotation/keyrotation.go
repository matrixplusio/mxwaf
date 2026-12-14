// Package keyrotation rotates the challenge keys (docs/design/challenge.md,
// section 5) in their Secret, in three steps so that nothing that reads the
// key file refuses a pass while it catches up: a new key is added second,
// then made first once every reader has had time to see it, and the old one
// is removed once passes signed with it have expired.
package keyrotation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/challenge"
)

const (
	// DataKey is the Secret's entry holding the key file.
	DataKey = "keys"

	phaseAnnotation = "mxwaf.matrixplus.io/key-rotation-phase"
	sinceAnnotation = "mxwaf.matrixplus.io/key-rotation-since"
	// digestAnnotation is the SHA-256 of the key file this control plane
	// wrote: a file replaced since (by hand, or by a helm rollback) is not
	// taken for its own. It guards against mistakes, not against whoever
	// can write the Secret, who can change it as well.
	digestAnnotation = "mxwaf.matrixplus.io/key-rotation-sha256"
	// foreignAnnotation marks a rotation started on keys not made here:
	// when it ends, the next one starts at once rather than a full period
	// later, so that a key someone else may know stops signing soon.
	foreignAnnotation = "mxwaf.matrixplus.io/key-rotation-foreign"

	// maxAhead is how far in the future a recorded time may be, for the
	// clocks of successive leaders, before it is taken as wrong.
	maxAhead = 10 * time.Minute

	// stable: one key. staged: a new key second, not yet used to issue.
	// switched: the new key first, the old one still accepted.
	phaseStable   = "stable"
	phaseStaged   = "staged"
	phaseSwitched = "switched"
)

var (
	rotations = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "mxwaf_challenge_key_rotation_steps_total",
		Help: "Steps of the challenge key rotation taken, by step.",
	}, []string{"step"})
	failures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "mxwaf_challenge_key_rotation_failures_total",
		Help: "Checks of the challenge key Secret that failed; the keys are then left as they are.",
	})
	lastGood = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "mxwaf_challenge_key_rotation_last_success_timestamp_seconds",
		Help: "When the challenge key Secret was last checked without a problem; a rotation stuck on a hand-edited Secret shows as this falling behind.",
	})
)

func init() { metrics.Registry.MustRegister(rotations, failures, lastGood) }

// Rotator keeps the challenge keys of one Secret rotated.
type Rotator struct {
	Client client.Client
	// Reader reads the Secret; the API server directly, so that a step is
	// decided on what is there now rather than on a cache. Client when nil.
	Reader client.Reader
	// Secret is the Secret's namespace and name. It is created when
	// missing; one that holds anything else than a valid key file is left
	// alone and reported, never overwritten.
	Secret client.ObjectKey
	// Every is how long a key is the current one.
	Every time.Duration
	// Propagation is how long a new key is held second, for every reader
	// of the mounted file to see it before passes are signed with it.
	Propagation time.Duration
	// PassLifetime is the longest a pass lives, skew included: the old
	// key stays that long once the new one signs.
	PassLifetime time.Duration
	// Check is how often the Secret is looked at.
	Check time.Duration
	Log   logr.Logger
	now   func() time.Time
}

// NeedLeaderElection: one replica rotates, or two would each add a key.
func (r *Rotator) NeedLeaderElection() bool { return true }

// Start checks the Secret until ctx ends.
func (r *Rotator) Start(ctx context.Context) error {
	t := time.NewTicker(r.Check)
	defer t.Stop()
	for {
		if err := r.Step(ctx); err != nil {
			failures.Inc()
			r.Log.Error(err, "rotating the challenge keys; they are left as they are", "secret", r.Secret.String())
		} else {
			lastGood.SetToCurrentTime()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (r *Rotator) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func newKey(now time.Time) (challenge.Key, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return challenge.Key{}, err
	}
	// The time orders keys for a reader of the logs; the random part keeps
	// two leaders with clocks apart from making the same id.
	var tail [3]byte
	if _, err := rand.Read(tail[:]); err != nil {
		return challenge.Key{}, err
	}
	return challenge.Key{ID: "k" + strconv.FormatInt(now.Unix(), 36) + "-" + base64.RawURLEncoding.EncodeToString(tail[:]), Secret: secret}, nil
}

func format(keys []challenge.Key) []byte {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.ID + " " + base64.RawURLEncoding.EncodeToString(k.Secret) + "\n")
	}
	return []byte(b.String())
}

var errNotOurs = errors.New("the Secret is not a challenge key Secret this control plane rotates")

// Step takes the one step due, if any. A conflicting update is left for the
// next check.
func (r *Rotator) Step(ctx context.Context) error {
	now := r.clock()
	var s corev1.Secret
	rd := r.Reader
	if rd == nil {
		rd = r.Client
	}
	err := rd.Get(ctx, r.Secret, &s)
	if err != nil {
		// Missing included: the Secret is made by whoever installs the
		// control plane (the chart, empty), never by the control plane,
		// which would need to create Secrets in its namespace, and with
		// that could create service account token Secrets and read them.
		return err
	}
	// No keys at all, whatever the annotations say (an empty placeholder,
	// or data a Helm upgrade or rollback removed): nothing is known to
	// anyone, so a key is put in and used at once.
	if len(s.Data[DataKey]) == 0 {
		k, err := newKey(now)
		if err != nil {
			return err
		}
		return r.write(ctx, &s, []challenge.Key{k}, phaseStable, now, false, "created")
	}
	keys, err := challenge.ParseKeys(s.Data[DataKey])
	if err != nil {
		return fmt.Errorf("%w: %v", errNotOurs, err)
	}
	phase, since := s.Annotations[phaseAnnotation], s.Annotations[sinceAnnotation]
	sum := sha256.Sum256(s.Data[DataKey])
	if phase == "" || since == "" || s.Annotations[digestAnnotation] != hex.EncodeToString(sum[:]) {
		// A key file not written here, or changed since: its keys may be
		// known to someone else. A new key is staged at once; with two,
		// the second goes after its passes expire and the first is
		// replaced right after.
		if len(keys) == 2 {
			return r.write(ctx, &s, keys, phaseSwitched, now, true, "taken-over")
		}
		k, err := newKey(now)
		if err != nil {
			return err
		}
		return r.write(ctx, &s, []challenge.Key{keys[0], k}, phaseStaged, now, false, "taken-over")
	}
	at, err := time.Parse(time.RFC3339, since)
	if err != nil {
		return fmt.Errorf("%w: no valid %s annotation", errNotOurs, sinceAnnotation)
	}
	// A time far ahead would hold every step back without a word.
	if at.After(now.Add(maxAhead)) {
		return fmt.Errorf("%w: %s is %s, in the future", errNotOurs, sinceAnnotation, since)
	}
	foreign := s.Annotations[foreignAnnotation] == "true"
	var next []challenge.Key
	var nextPhase, step string
	switch {
	case phase == phaseStable && len(keys) == 1 && !now.Before(at.Add(r.Every)):
		k, err := newKey(now)
		if err != nil {
			return err
		}
		next, nextPhase, step = []challenge.Key{keys[0], k}, phaseStaged, "staged"
	case phase == phaseStaged && len(keys) == 2 && !now.Before(at.Add(r.Propagation)):
		next, nextPhase, step = []challenge.Key{keys[1], keys[0]}, phaseSwitched, "switched"
	case phase == phaseSwitched && len(keys) == 2 && !now.Before(at.Add(r.PassLifetime)):
		next, nextPhase, step = keys[:1], phaseStable, "retired"
		if foreign {
			// The key left was not made here: due for rotation at once.
			return r.write(ctx, &s, next, nextPhase, now.Add(-r.Every), false, step)
		}
	case phase == phaseStable && len(keys) == 1, phase == phaseStaged && len(keys) == 2, phase == phaseSwitched && len(keys) == 2:
		return nil
	default:
		return fmt.Errorf("%w: phase %q with %d keys", errNotOurs, phase, len(keys))
	}
	return r.write(ctx, &s, next, nextPhase, now, foreign, step)
}

// write puts keys and the phase into the Secret, checked first as the
// readers will check them. The read's resourceVersion makes it fail rather
// than overwrite a change made since; a conflict waits for the next check.
func (r *Rotator) write(ctx context.Context, s *corev1.Secret, keys []challenge.Key, phase string, since time.Time, foreign bool, step string) error {
	data := format(keys)
	if _, err := challenge.ParseKeys(data); err != nil {
		return fmt.Errorf("the keys to write are not a valid key file: %w", err)
	}
	updated := s.DeepCopy()
	if updated.Data == nil {
		updated.Data = map[string][]byte{}
	}
	if updated.Annotations == nil {
		updated.Annotations = map[string]string{}
	}
	sum := sha256.Sum256(data)
	updated.Data[DataKey] = data
	updated.Annotations[phaseAnnotation] = phase
	updated.Annotations[sinceAnnotation] = since.UTC().Format(time.RFC3339)
	updated.Annotations[digestAnnotation] = hex.EncodeToString(sum[:])
	delete(updated.Annotations, foreignAnnotation)
	if foreign {
		updated.Annotations[foreignAnnotation] = "true"
	}
	if err := r.Client.Update(ctx, updated); err != nil {
		if apierrors.IsConflict(err) {
			return nil
		}
		return err
	}
	rotations.WithLabelValues(step).Inc()
	r.Log.Info("challenge key rotation", "secret", r.Secret.String(), "step", step, "current", keys[0].ID)
	return nil
}
