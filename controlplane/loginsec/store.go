package loginsec

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

var (
	// ErrMissing is a ConfigMap that is not there.
	ErrMissing = errors.New("the sign-in settings ConfigMap does not exist")
	// ErrConflict is a write over a version no longer stored.
	ErrConflict = errors.New("the sign-in settings were changed since they were read")
)

// Store keeps the settings in one ConfigMap of the control plane's
// namespace, made empty by the chart: the control plane may read and
// update it by name, and create none. On a host the ConfigMap is kept in a
// file of its own (alerting.FileObjects).
type Store struct {
	Reader          client.Reader
	Writer          client.Writer
	Namespace, Name string
}

// Where names the ConfigMap, namespace/name.
func (s *Store) Where() string { return s.Namespace + "/" + s.Name }

func (s *Store) read(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrMissing
		}
		return nil, err
	}
	return &cm, nil
}

// Get gives the settings stored and the version read; ErrInvalid, with the
// version, for settings that do not read.
func (s *Store) Get(ctx context.Context) (Settings, string, error) {
	cm, err := s.read(ctx)
	if err != nil {
		return Settings{}, "", err
	}
	raw := cm.Data[Key]
	if raw == "" {
		return Settings{}, cm.ResourceVersion, nil
	}
	st, err := Parse([]byte(raw))
	if err != nil {
		return Settings{}, cm.ResourceVersion, err
	}
	return st, cm.ResourceVersion, nil
}

// History gives the last changes, newest first.
func (s *Store) History(ctx context.Context) ([]Revision, error) {
	cm, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	return ParseHistory([]byte(cm.Data[HistoryKey])), nil
}

// Put stores st over the version given only, rev first in the history,
// and gives the new version.
func (s *Store) Put(ctx context.Context, st Settings, version string, rev Revision) (string, error) {
	cm, err := s.read(ctx)
	if err != nil {
		return "", err
	}
	if cm.ResourceVersion != version {
		return "", ErrConflict
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	if b := Encode(st); b == nil {
		delete(cm.Data, Key)
	} else {
		cm.Data[Key] = string(b)
	}
	cm.Data[HistoryKey] = string(AddHistory(ParseHistory([]byte(cm.Data[HistoryKey])), rev))
	if err := s.Writer.Update(ctx, cm); err != nil {
		switch {
		case apierrors.IsConflict(err):
			return "", ErrConflict
		case apierrors.IsNotFound(err):
			return "", ErrMissing
		}
		return "", err
	}
	return cm.ResourceVersion, nil
}

var (
	readErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "mxwaf_controlplane_login_security_read_errors_total",
		Help: "Readings of the sign-in settings that failed or did not pass: the stricter of the built-in rules and the last ones read stay in effect; until a first reading is known, signing in and setting passwords answer 503.",
	})
	storedValid = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "mxwaf_controlplane_login_security_valid",
		Help: "1 when the sign-in settings were last read and passed, 0 when they did not: the rules in effect are then the stricter of the built-in ones and the last ones read.",
	})
)

func init() { metrics.Registry.MustRegister(readErrors, storedValid) }

// Holder gives the rules in effect, read again every so often, so that a
// change takes effect on every replica without a restart.
type Holder struct {
	Store *Store
	Log   logr.Logger
	// TOTPAvailable says whether codes can be checked here: a requireTOTP
	// stored badly is taken as on only then.
	TOTPAvailable func() bool

	mu       sync.Mutex
	good     accounts.Limits
	haveGood bool
	cur      atomic.Pointer[state]
	ready    atomic.Bool
}

type state struct {
	limits  accounts.Limits
	problem string
}

// Every is how often Run reads the settings again.
const Every = 10 * time.Second

// Limits implements accounts.LimitsSource: until the first reading, while
// signing in and setting a password are refused (Ready), the built-in
// rules with requireTOTP taken as on where codes can be checked (review
// H-1), as Lenient takes one that does not read: what is stored is not
// known, so sessions opened before may only set two-step verification up,
// and it may not be turned off.
func (h *Holder) Limits() accounts.Limits {
	if s := h.cur.Load(); s != nil {
		return s.limits
	}
	return h.unknown()
}

// unknown are the rules while what is stored has never been known.
func (h *Holder) unknown() accounts.Limits {
	l := accounts.DefaultLimits
	l.RequireTOTP = h.TOTPAvailable != nil && h.TOTPAvailable()
	return l
}

// Ready says whether what is stored has been known once: read, invalid
// or not there. Until then the rules stored may be stricter than the
// built-in ones Limits gives, so the API refuses the requests that would
// apply them first (signing in, the second step, turning two-step
// verification on, setting a password) and serves the rest (review H-A): a
// file or ConfigMap out of reach must not keep xDS or the console down.
func (h *Holder) Ready() bool { return h.ready.Load() }

// Problem says why the rules in effect are not those stored; "" when they
// are.
func (h *Holder) Problem() string {
	if s := h.cur.Load(); s != nil {
		return s.problem
	}
	return "the sign-in settings have not been read yet; signing in and setting passwords answer 503 until they are"
}

// Refresh reads the settings now, and says whether it knows what is
// stored: read, invalid, or not there. Whatever fails, nothing is
// loosened: the rules are then the stricter, field by field, of the
// built-in ones and the last ones read, and settings that do not pass are
// read field by field (Lenient).
func (h *Holder) Refresh(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var st Settings
	var raw string
	cm, err := h.Store.read(ctx)
	if err == nil {
		if raw = cm.Data[Key]; raw != "" {
			st, err = Parse([]byte(raw))
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		h.good, h.haveGood = st.Limits(), true
		h.cur.Store(&state{limits: h.good})
		h.ready.Store(true)
		storedValid.Set(1)
		return true
	}
	readErrors.Inc()
	storedValid.Set(0)
	l := accounts.DefaultLimits
	var problem string
	var unread []string
	known := true
	switch {
	case errors.Is(err, ErrMissing):
		problem = "the ConfigMap " + h.Store.Where() + " does not exist; the stricter of the built-in rules and the last ones read are in effect"
	case errors.Is(err, ErrInvalid):
		l, unread = Lenient([]byte(raw), h.TOTPAvailable != nil && h.TOTPAvailable())
		problem = "the stored sign-in settings are not valid; each field that reads is in effect where it is stricter than the built-in rule and the last one read, the others are those"
	default:
		known = false
		problem = "the sign-in settings could not be read; the rules in effect stay, made no looser than the built-in ones"
	}
	if h.haveGood {
		l = Stricter(l, h.good)
	}
	if prev := h.cur.Load(); !known && prev != nil {
		// A failed reading learns nothing new, so it keeps what is in
		// effect as a floor: otherwise rules kept field by field from
		// settings that do not pass (Lenient, never stored as good) would
		// fall back to the built-in ones (review 4 M-2).
		l = Stricter(l, prev.limits)
	}
	if !known && !h.ready.Load() {
		l = h.unknown()
		problem = "the sign-in settings could not be read yet; signing in and setting passwords answer 503 until they are"
	}
	if prev := h.cur.Load(); prev == nil || prev.problem != problem {
		h.Log.Error(err, "sign-in settings not in effect", "where", h.Store.Where(), "reason", problem, "unread", unread)
	}
	h.cur.Store(&state{limits: l, problem: problem})
	if known {
		h.ready.Store(true)
	}
	return known
}

// Run reads the settings at once, then every Every until ctx ends; while
// what is stored has never been known it reads again sooner, from
// startWait doubling up to Every. Nothing waits for it (review H-A): until
// Ready, only signing in is refused.
func (h *Holder) Run(ctx context.Context) {
	wait := startWait
	for {
		next := Every
		if !h.Refresh(ctx) && !h.Ready() {
			next, wait = wait, min(2*wait, Every)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}

// startWait is Run's first wait between readings while none is known.
var startWait = time.Second
