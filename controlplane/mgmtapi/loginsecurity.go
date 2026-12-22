package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/loginsec"
)

// The installation's sign-in rules (docs/design/ui-accounts.md, section
// 6c): read by every account signed in and by the platform's tokens,
// changed by global administrator accounts only; a change that loosens any
// rule takes a reason, and every change is recorded.

const loginSecurityResource = "settings/login-security"

// limits are the sign-in rules in effect on this replica.
func (s *server) limits() accounts.Limits {
	if s.cfg.LoginSecurity != nil {
		return s.cfg.LoginSecurity.Limits()
	}
	return accounts.DefaultLimits
}

// signInRulesKnown refuses, until the sign-in rules stored have been known
// once, the requests that would apply them first: signing in, the second
// step, turning two-step verification on (review H-A). Rules stored
// stricter than the built-in ones (requireTOTP, a longer lock) must not be
// missed; but for setting a password (passwordRulesKnown), nothing else
// waits for them. The caller is not signed in, or
// is about to sign in again: it is told no more than to try again; the
// Holder logs why, and its read-errors counter alerts.
func (s *server) signInRulesKnown(w http.ResponseWriter, r *http.Request) bool {
	return s.rulesKnown(w, r, "signing in")
}

// passwordRulesKnown refuses the same way, until then, setting a password:
// one's own, a new account's, an administrator's reset (review H-1). The
// shortest stored may be longer than the built-in one.
func (s *server) passwordRulesKnown(w http.ResponseWriter, r *http.Request) bool {
	return s.rulesKnown(w, r, "setting a password")
}

func (s *server) rulesKnown(w http.ResponseWriter, r *http.Request, what string) bool {
	if s.cfg.LoginSecurity == nil || s.cfg.LoginSecurity.Ready() {
		return true
	}
	w.Header().Set("Retry-After", "10")
	problem(w, r, http.StatusServiceUnavailable, what+" is not available yet: try again shortly, or ask an administrator")
	return false
}

// twoStep is the store's two-step verification, if it offers it.
func (s *server) twoStep() (accounts.TwoStep, bool) {
	t, ok := s.cfg.Accounts.(accounts.TwoStep)
	return t, ok
}

type twoStepState struct {
	// Available: codes can be made and checked; Reason says why not.
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// RecoveryCodesLeft, of a session's account with two-step verification
	// on, is how many recovery codes it has left.
	RecoveryCodesLeft *int `json:"recoveryCodesLeft,omitempty"`
}

func (s *server) twoStepState() twoStepState {
	t, ok := s.twoStep()
	switch {
	case s.cfg.Accounts == nil || !ok:
		return twoStepState{Reason: "two-step verification is not offered here: the single account of file mode signs in with the API token"}
	case !t.TOTPAvailable():
		reason := s.cfg.TOTPProblem
		if reason == "" {
			reason = "the control plane has no two-step verification key"
		}
		return twoStepState{Reason: reason}
	}
	return twoStepState{Available: true}
}

type loginSecurityView struct {
	// Settings are those stored; Effective those in effect on the replica
	// answering, which differ only while a change is being taken up or when
	// Problem says the stored ones are not in effect.
	Settings  loginsec.Settings `json:"settings"`
	Effective loginsec.Settings `json:"effective"`
	BuiltIn   loginsec.Settings `json:"builtIn"`
	// Ranges are the bounds of the numeric fields.
	Ranges          map[string]loginsec.Range `json:"ranges"`
	ResourceVersion string                    `json:"resourceVersion"`
	ConfigMap       string                    `json:"configMap"`
	// Problem: missing (the ConfigMap is gone), unreadable (written past
	// the API, or not valid) or unavailable (it could not be read now);
	// ProblemDetail says what is in effect instead.
	Problem       string              `json:"problem,omitempty"`
	ProblemDetail string              `json:"problemDetail,omitempty"`
	TwoStep       twoStepState        `json:"twoStep"`
	History       []loginsec.Revision `json:"history"`
}

func (s *server) loginSecurityReady(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.LoginSecurity == nil {
		problem(w, r, http.StatusServiceUnavailable, "the installation keeps no sign-in settings: the built-in rules are in effect")
		return false
	}
	return true
}

// loginSecurityReader authorises reading the rules: any account, and the
// tokens that read the platform's views.
func (s *server) loginSecurityReader(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := accountOf(r); ok {
		return true
	}
	return s.platformAdmin(w, r)
}

func (s *server) loginSecurityView(ctx context.Context, r *http.Request) (loginSecurityView, error) {
	h := s.cfg.LoginSecurity
	v := loginSecurityView{Effective: loginsec.Of(h.Limits()), BuiltIn: loginsec.BuiltIn(), Ranges: loginsec.Ranges,
		ConfigMap: h.Store.Where(), TwoStep: s.twoStepState(), History: []loginsec.Revision{}}
	var err error
	v.Settings, v.ResourceVersion, err = h.Store.Get(ctx)
	switch {
	case errors.Is(err, loginsec.ErrMissing):
		v.Problem = "missing"
	case errors.Is(err, loginsec.ErrInvalid):
		v.Problem = "unreadable"
	case err != nil:
		s.cfg.Log.Error(err, "reading the sign-in settings", "request", requestID(r))
		v.Problem = "unavailable"
	}
	if v.Problem != "" {
		v.ProblemDetail = h.Problem()
		if v.ProblemDetail == "" {
			v.ProblemDetail = "the stored settings could not be read now; those last read are in effect"
		}
	}
	if a, ok := accountOf(r); ok && a.GlobalAdmin() && v.Problem != "missing" && v.Problem != "unavailable" {
		if hist, err := h.Store.History(ctx); err == nil && hist != nil {
			v.History = hist
		}
	}
	return v, nil
}

// getLoginSecurity is GET /settings/login-security.
func (s *server) getLoginSecurity(w http.ResponseWriter, r *http.Request) {
	if !s.loginSecurityReader(w, r) || !noQuery(w, r) || !s.loginSecurityReady(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	v, _ := s.loginSecurityView(ctx, r)
	writeJSON(w, http.StatusOK, v)
}

type loginSecurityWrite struct {
	Settings        loginsec.Settings `json:"settings"`
	ResourceVersion string            `json:"resourceVersion"`
	Reason          string            `json:"reason"`
}

type loginSecurityRestore struct {
	// Index is the change in the history, 0 the newest; its Before is
	// what is restored.
	Index           int    `json:"index"`
	ResourceVersion string `json:"resourceVersion"`
	Reason          string `json:"reason"`
}

// badRequest answers 400 listing what is wrong.
func badRequest(w http.ResponseWriter, r *http.Request, problems []string) {
	body := map[string]any{"type": "about:blank", "title": http.StatusText(http.StatusBadRequest), "status": http.StatusBadRequest,
		"instance": requestID(r), "detail": strings.Join(problems, "; "), "problems": problems}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(body)
}

// relaxRefused answers 409 for a loosening without a reason, listing it.
func relaxRefused(w http.ResponseWriter, r *http.Request, relaxations []loginsec.Relaxation, beforeUnknown bool) {
	detail := "the change loosens the sign-in rules: send a reason"
	if beforeUnknown {
		detail = "the stored settings are not valid, so what the change loosens is not known: send a reason"
	}
	body := map[string]any{"type": "about:blank", "title": http.StatusText(http.StatusConflict), "status": http.StatusConflict,
		"instance": requestID(r), "detail": detail, "relaxations": relaxations, "beforeUnknown": beforeUnknown}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(body)
}

// putLoginSecurity is PUT /settings/login-security: the whole of the
// settings, over the version last read.
func (s *server) putLoginSecurity(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, loginSecurityResource, "", "", http.StatusForbidden)
		return
	}
	if !s.freshlyProven(w, r) {
		return
	}
	if !s.loginSecurityReady(w, r) || !noQuery(w, r) {
		return
	}
	var body loginSecurityWrite
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	s.storeLoginSecurity(w, r, body.Settings, body.ResourceVersion, body.Reason, nil)
}

// restoreLoginSecurity is POST /settings/login-security/restore: what a
// change of the history replaced is stored again, as a change of its own,
// checked like any other.
func (s *server) restoreLoginSecurity(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, loginSecurityResource, "", "", http.StatusForbidden)
		return
	}
	if !s.freshlyProven(w, r) {
		return
	}
	if !s.loginSecurityReady(w, r) || !noQuery(w, r) {
		return
	}
	var body loginSecurityRestore
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if body.Index < 0 || body.Index >= loginsec.MaxHistory {
		badRequest(w, r, []string{"index must be from 0 to 19"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	hist, err := s.cfg.LoginSecurity.Store.History(ctx)
	switch {
	case errors.Is(err, loginsec.ErrMissing):
		problem(w, r, http.StatusConflict, missingSettings)
		return
	case err != nil:
		s.cfg.Log.Error(err, "reading the sign-in settings' history", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	case body.Index >= len(hist):
		problem(w, r, http.StatusNotFound, "the history has no such change")
		return
	case hist[body.Index].BeforeUnknown:
		problem(w, r, http.StatusConflict, "what this change replaced is not known: the stored settings did not read then")
		return
	}
	at := hist[body.Index].Time
	s.storeLoginSecurity(w, r, hist[body.Index].Before, body.ResourceVersion, body.Reason, &at)
}

func (s *server) storeLoginSecurity(w http.ResponseWriter, r *http.Request, after loginsec.Settings, version, reason string, restored *time.Time) {
	if version == "" || len(version) > 64 {
		badRequest(w, r, []string{"resourceVersion, as last read, is required"})
		return
	}
	if problems := after.Problems(); len(problems) > 0 {
		s.auditRefused(r, opReplace, loginSecurityResource, "", "", http.StatusBadRequest)
		badRequest(w, r, problems)
		return
	}
	if reason != "" && !readableReason(reason) {
		badRequest(w, r, []string{"reason must be at most 500 characters of plain text"})
		return
	}
	if ts := s.twoStepState(); after.RequireTOTP && !ts.Available {
		// Requiring what cannot be checked would lock every account out.
		problem(w, r, http.StatusConflict, "two-step verification cannot be required: "+ts.Reason)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	h := s.cfg.LoginSecurity
	before, rv, err := h.Store.Get(ctx)
	unknown := errors.Is(err, loginsec.ErrInvalid)
	switch {
	case errors.Is(err, loginsec.ErrMissing):
		problem(w, r, http.StatusConflict, missingSettings)
		return
	case err != nil && !unknown:
		s.cfg.Log.Error(err, "reading the sign-in settings", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	case rv != version:
		problem(w, r, http.StatusConflict, "the sign-in settings were changed since they were read; read them again")
		return
	}
	// Against the stricter of what is stored and what is in effect here:
	// a replica still on stricter rules than stored (unreadable settings,
	// a change not yet taken up) is not loosened without a reason.
	base := h.Limits()
	if !unknown {
		base = loginsec.Stricter(base, before.Limits())
	}
	relaxations := loginsec.Relaxations(base, after.Limits())
	relaxes := len(relaxations) > 0 || unknown
	if relaxes && reason == "" {
		s.auditRefused(r, opReplace, loginSecurityResource, "", "", http.StatusConflict)
		relaxRefused(w, r, relaxations, unknown)
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	ns, name, _ := strings.Cut(h.Store.Where(), "/")
	rec := auditRecord{op: opReplace, resource: loginSecurityResource, namespace: ns, name: name, relaxes: relaxes, note: auditNote{Reason: reason}}
	s.auditIntent(r, rec)
	if unknown {
		rec.beforeNote = "the stored settings did not read"
	} else {
		rec.before, _ = json.Marshal(before)
	}
	rec.after, _ = json.Marshal(after)
	rev := loginsec.Revision{Time: time.Now().UTC().Truncate(time.Second), By: userOf(r).Name, Before: before, After: after,
		Relaxations: relaxations, Reason: reason, BeforeUnknown: unknown, Restored: restored}
	newVersion, err := h.Store.Put(ctx, after, version, rev)
	status, outcome := http.StatusOK, "applied"
	switch {
	case errors.Is(err, loginsec.ErrConflict), errors.Is(err, loginsec.ErrMissing):
		status, outcome = http.StatusConflict, "refused"
	case err != nil:
		s.cfg.Log.Error(err, "writing the sign-in settings", "request", requestID(r))
		status, outcome = http.StatusServiceUnavailable, "unknown"
	}
	s.audit(r, rec, status, outcome)
	switch {
	case errors.Is(err, loginsec.ErrConflict):
		problem(w, r, http.StatusConflict, "the sign-in settings were changed since they were read; read them again")
		return
	case errors.Is(err, loginsec.ErrMissing):
		problem(w, r, http.StatusConflict, missingSettings)
		return
	case err != nil:
		problem(w, r, http.StatusServiceUnavailable, "the sign-in settings may or may not have been stored; read them again")
		return
	}
	// In effect here at once; the other replicas take it up when they read
	// it next (loginsec.Every).
	h.Refresh(ctx)
	v, _ := s.loginSecurityView(ctx, r)
	v.ResourceVersion = newVersion
	writeJSON(w, http.StatusOK, v)
}

// syncLoginRate keeps the per-source limit on sign-ins at the rule in
// effect.
func (s *server) syncLoginRate() int {
	n := s.limits().SourceSignInsPerMinute
	s.logins.setRate(float64(n)/60, n)
	return n
}

// loginRetryAfter is how long one more try takes to come back, in seconds.
func loginRetryAfter(perMinute int) int {
	return int(math.Ceil(60 / float64(max(perMinute, 1))))
}
