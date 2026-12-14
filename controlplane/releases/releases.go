// Package releases keeps the bans Gateways' owners asked to lift
// (docs/design/behavior.md, section 12): one ConfigMap, made by the chart in
// the control plane's own namespace, with a key per Gateway, written by the
// management API and read by every replica's reconciler, which sends them to
// the gateway.
package releases

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

const (
	// Keep is how long a release is kept: the longest ban. After it no ban
	// or demand it could lift is left, so one still sent lifts nothing.
	Keep = 24 * time.Hour
	// MaxEntries is the most releases a Gateway holds, as the module takes.
	MaxEntries = 1024
	// MaxBytes bounds a Gateway's release lines in its gateway-wide
	// configuration, whose whole is 64 KiB: 1,024 of the longest IPv4 lines
	// fit, and the rest is left for what else the text holds.
	MaxBytes = 48 << 10
	// MaxObjectBytes bounds the ConfigMap's data, all Gateways together,
	// below the API server's 1 MiB for an object, with room for its metadata.
	MaxObjectBytes = 900 << 10
)

var (
	// ErrFull refuses a release past MaxEntries or MaxBytes.
	ErrFull = errors.New("the gateway holds as many releases as it can take")
	// ErrStoreFull refuses a release past MaxObjectBytes.
	ErrStoreFull = errors.New("the releases of all gateways together fill their ConfigMap")
	// ErrUnreadable refuses a release when what is stored cannot all be read:
	// rewriting it would drop what could not be read without a word.
	ErrUnreadable = errors.New("the gateway's stored releases cannot all be read")
	// ErrMissing: the chart makes the ConfigMap; the control plane may not.
	ErrMissing = errors.New("the releases ConfigMap does not exist")
)

// Key is a Gateway's key in the ConfigMap: a digest, as namespace and name
// together may be longer than a key may be. The value's first line names
// the Gateway, and is checked.
func Key(gw types.NamespacedName) string {
	sum := sha256.Sum256([]byte(gw.Namespace + "/" + gw.Name))
	return "gw-" + hex.EncodeToString(sum[:16])
}

func header(gw types.NamespacedName) string { return "gateway " + gw.Namespace + "/" + gw.Name }

// Owner is the Gateway a value names in its first line.
func Owner(value string) (types.NamespacedName, bool) {
	first, _, _ := strings.Cut(value, "\n")
	ref, ok := strings.CutPrefix(first, "gateway ")
	ns, name, ok2 := strings.Cut(ref, "/")
	if !ok || !ok2 || ns == "" || name == "" {
		return types.NamespacedName{}, false
	}
	return types.NamespacedName{Namespace: ns, Name: name}, true
}

// Gateways are those the ConfigMap holds releases for, as their values name
// them under their own keys.
func Gateways(cm *corev1.ConfigMap) []types.NamespacedName {
	var out []types.NamespacedName
	for k, v := range cm.Data {
		if gw, ok := Owner(v); ok && Key(gw) == k {
			out = append(out, gw)
		}
	}
	return out
}

// Of reads a Gateway's releases from the ConfigMap: none when it has no key.
// A value that is not the Gateway's, or cannot all be read, is problems,
// never quietly cut.
func Of(cm *corev1.ConfigMap, gw types.NamespacedName) ([]dataplane.Release, []string) {
	v, ok := cm.Data[Key(gw)]
	if !ok {
		return nil, nil
	}
	if owner, ok := Owner(v); !ok || owner != gw {
		return nil, []string{"the entry under this Gateway's key names another Gateway"}
	}
	_, body, _ := strings.Cut(v, "\n")
	return Decode(body)
}

// Decode reads release lines. What cannot be read is returned as problems,
// one per line, never left out quietly.
func Decode(text string) ([]dataplane.Release, []string) {
	var out []dataplane.Release
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		network, seconds, ok := strings.Cut(line, " ")
		p, problem := policy.ReleaseNetwork(network)
		t, err := strconv.ParseInt(seconds, 10, 64)
		switch {
		case !ok || problem != "" || p.String() != network:
			problems = append(problems, fmt.Sprintf("line %d: the network %s", i+1, orDefault(problem, "is not written as the control plane writes it")))
		case err != nil || t < 0 || strconv.FormatInt(t, 10) != seconds:
			problems = append(problems, fmt.Sprintf("line %d: the time is not whole seconds since the Unix epoch", i+1))
		default:
			out = append(out, dataplane.Release{Network: p, Before: t})
		}
	}
	return out, problems
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Encode writes release lines in the order they are sent.
func Encode(rs []dataplane.Release) string {
	sorted := append([]dataplane.Release(nil), rs...)
	dataplane.SortReleases(sorted)
	var b strings.Builder
	for _, r := range sorted {
		b.WriteString(r.Network.String() + " " + strconv.FormatInt(r.Before, 10) + "\n")
	}
	return b.String()
}

func expired(r dataplane.Release, now time.Time) bool {
	return now.Unix()-r.Before >= int64(Keep/time.Second)
}

// Current splits stored releases as of now: those to send, and those dated
// after now (a replica whose clock runs ahead wrote them), held back until
// their time, as the module would read them as lifting bans begun after the
// release. Expired ones are still sent: they lift nothing, and dropping them
// would change the configuration, a listener update that drains every
// connection, for nothing. The next write for the Gateway prunes them.
func Current(rs []dataplane.Release, now time.Time) (send, ahead []dataplane.Release) {
	for _, r := range rs {
		if r.Before > now.Unix() {
			ahead = append(ahead, r)
		} else {
			send = append(send, r)
		}
	}
	dataplane.SortReleases(send)
	dataplane.SortReleases(ahead)
	return send, ahead
}

// Live are the releases not yet expired, for display.
func Live(rs []dataplane.Release, now time.Time) []dataplane.Release {
	var out []dataplane.Release
	for _, r := range rs {
		if !expired(r, now) {
			out = append(out, r)
		}
	}
	dataplane.SortReleases(out)
	return out
}

// Next is how long until a held-back release comes due; zero for none.
// Expiry is not waited for: see Current.
func Next(rs []dataplane.Release, now time.Time) time.Duration {
	var next time.Duration
	for _, r := range rs {
		if d := time.Unix(r.Before, 0).Sub(now); d > 0 && (next == 0 || d < next) {
			next = d
		}
	}
	return next
}

func bytesOf(rs []dataplane.Release) int {
	n := 0
	for _, r := range rs {
		n += len(dataplane.ReleaseLine(r))
	}
	return n
}

// Add returns the releases with one more, dated now: expired ones are left
// out, and a network already there gets the new time, being released again,
// rather than a second entry.
func Add(rs []dataplane.Release, r dataplane.Release) ([]dataplane.Release, error) {
	now := time.Unix(r.Before, 0)
	out := make([]dataplane.Release, 0, len(rs)+1)
	again := false
	for _, x := range rs {
		switch {
		case x.Network == r.Network:
			again = true
			out = append(out, r)
		case !expired(x, now):
			out = append(out, x)
		}
	}
	if !again {
		out = append(out, r)
	}
	if len(out) > MaxEntries || bytesOf(out) > MaxBytes {
		return nil, ErrFull
	}
	dataplane.SortReleases(out)
	return out, nil
}

func dataBytes(data map[string]string) int {
	n := 0
	for k, v := range data {
		n += len(k) + len(v)
	}
	return n
}

// Store reads and writes the one ConfigMap.
type Store struct {
	// Client writes, as the control plane; Reader reads from the API server
	// itself, so that a write starts from the version stored. Client when nil.
	Client    client.Client
	Reader    client.Reader
	Namespace string
	Name      string
	Now       func() time.Time
}

func (s *Store) reader() client.Reader {
	if s.Reader != nil {
		return s.Reader
	}
	return s.Client
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) read(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	if err := s.reader().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrMissing
		}
		return nil, err
	}
	return &cm, nil
}

// List returns the Gateway's releases not yet expired, held-back ones
// included.
func (s *Store) List(ctx context.Context, gw types.NamespacedName) ([]dataplane.Release, error) {
	cm, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	rs, problems := Of(cm, gw)
	if len(problems) > 0 {
		return nil, ErrUnreadable
	}
	return Live(rs, s.now()), nil
}

// Release records that the network's bans are lifted as of now, and returns
// the release as stored. A change made meanwhile by another writer is read
// again and the release added to it; a conflict left when the retries are
// spent is returned as one.
func (s *Store) Release(ctx context.Context, gw types.NamespacedName, network string) (dataplane.Release, error) {
	p, problem := policy.ReleaseNetwork(network)
	if problem != "" {
		return dataplane.Release{}, fmt.Errorf("the network %s", problem)
	}
	var added dataplane.Release
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		// Taken anew on each try: a release is dated when it is stored.
		now := s.now()
		added = dataplane.Release{Network: p, Before: now.Unix()}
		cm, err := s.read(ctx)
		if err != nil {
			return err
		}
		rs, problems := Of(cm, gw)
		if len(problems) > 0 {
			return ErrUnreadable
		}
		next, err := Add(rs, added)
		if err != nil {
			return err
		}
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[Key(gw)] = header(gw) + "\n" + Encode(next)
		if dataBytes(cm.Data) > MaxObjectBytes {
			// Only near the limit are other Gateways' expired entries pruned:
			// doing so changes their configuration, and so their listeners.
			for k, v := range cm.Data {
				owner, ok := Owner(v)
				if !ok || Key(owner) != k || owner == gw {
					continue
				}
				theirs, problems := Of(cm, owner)
				if len(problems) > 0 {
					continue
				}
				if live := Live(theirs, now); len(live) == 0 {
					delete(cm.Data, k)
				} else if len(live) < len(theirs) {
					cm.Data[k] = header(owner) + "\n" + Encode(live)
				}
			}
			if dataBytes(cm.Data) > MaxObjectBytes {
				return ErrStoreFull
			}
		}
		// The resourceVersion read is sent with it: a change since makes this
		// a conflict, and the loop reads again.
		return s.Client.Update(ctx, cm)
	})
	return added, err
}
