package mgmtapi

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// Two-step verification (docs/design/ui-accounts.md, section 6d): the
// second step of a sign-in, setting it up and turning it off for one's own
// account, and an administrator's reset. Codes, recovery codes and secrets
// are never written to any record or log.

type secondStepToken struct {
	// Token names the sign-in waiting for its second step: good for one
	// try, from the source the password came from, until Expires.
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
	Methods []string  `json:"methods"`
}

type secondStepView struct {
	SecondStep secondStepToken `json:"secondStep"`
}

// twoStepCommand is how two-step verification stops being required when it
// cannot be checked: for the log, not for a caller who is not signed in.
func (s *server) twoStepCommand() string {
	if s.cfg.Host != nil {
		return "run, on the host, sudo -u mxwaf /opt/mxwaf/current/bin/mxwaf-controlplane-file login-security require-totp-off, or restore the key file /etc/mxwaf/totp.key"
	}
	if s.cfg.LoginSecurity != nil {
		return "set requireTOTP to false in the ConfigMap " + s.cfg.LoginSecurity.Store.Where() + " (kubectl edit), or restore the key Secret"
	}
	return "restore the key file"
}

// twoStepUnavailable answers a sign-in the store could not finish because
// codes cannot be checked; it says whether it answered. The caller, not
// signed in, is told only that an administrator is needed (review L-2):
// where the key lives and how it is put right go to the log.
func (s *server) twoStepUnavailable(w http.ResponseWriter, r *http.Request, err error, name, source string) bool {
	var detail, reason, fix string
	switch {
	case errors.Is(err, accounts.ErrTOTPRequiredUnavailable):
		reason, detail, fix = "two-step-required-unavailable",
			"two-step verification is required for every account, and it cannot be checked now: ask an administrator",
			s.twoStepCommand()
	case errors.Is(err, accounts.ErrTOTPUnavailable):
		cli := "mxwaf-controlplane accounts reset-totp NAME, in the control plane's container"
		if s.cfg.Host != nil {
			cli = "sudo -u mxwaf /opt/mxwaf/current/bin/mxwaf-controlplane-file accounts reset-totp NAME, on the host"
		}
		reason, detail, fix = "two-step-unavailable",
			"this account uses two-step verification, and it cannot be checked now: ask an administrator",
			"restore the two-step key, or reset the account's two-step verification ("+cli+")"
	default:
		return false
	}
	f := map[string]any{"event": "sign-in refused", "request": requestID(r), "source": source, "reason": reason}
	if name != "" {
		f["account"] = name
	}
	s.record(f)
	// Only who knows a password gets here: no flood of these.
	s.cfg.Log.Info("a sign-in was refused: two-step verification cannot be checked", "request", requestID(r), "reason", reason, "fix", fix)
	problem(w, r, http.StatusServiceUnavailable, detail)
	return true
}

var secondStepSuspensions = prometheus.NewCounter(prometheus.CounterOpts{Name: "mxwaf_controlplane_second_step_suspensions_total",
	Help: "Times an account's second step was suspended after too many wrong codes in a row, from any source: someone who knows its password is guessing its codes."})

func init() { metrics.Registry.MustRegister(secondStepSuspensions) }

// recordSuspension records a wrong code that suspended the account's second
// step: once each time, for the audit and an alert.
func (s *server) recordSuspension(r *http.Request, refused *accounts.Refused, source, via string) {
	if !refused.Suspended {
		return
	}
	secondStepSuspensions.Inc()
	s.record(map[string]any{"event": "two-step sign-in suspended", "request": requestID(r), "source": source, "account": refused.Name,
		"outcome": "suspended", "via": via, "failures": accounts.MaxSecondStepFailures})
}

// secondStepSuspended answers 429 for an account whose second step is
// suspended; it says whether it answered. Only who knows the password
// learns it.
func (s *server) secondStepSuspended(w http.ResponseWriter, r *http.Request, err error, name, source string) bool {
	var held *accounts.SecondStepSuspended
	if !errors.As(err, &held) {
		return false
	}
	f := map[string]any{"event": "sign-in refused", "request": requestID(r), "source": source, "reason": "second-step-suspended"}
	if name != "" {
		f["account"] = name
	}
	s.record(f)
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(time.Until(held.Until).Seconds())))))
	problem(w, r, http.StatusTooManyRequests, "too many wrong codes in a row: this account's two-step sign-in is suspended for a while; "+
		"try again later, or ask an administrator to unlock the account")
	return true
}

// secondStep is POST /session/second-step: the code, or a recovery code,
// for a sign-in whose password was right.
func (s *server) secondStep(w http.ResponseWriter, r *http.Request) {
	source := loginSource(r)
	if !sameOrigin(r) {
		problem(w, r, http.StatusForbidden, "sign-in from another site is refused")
		return
	}
	if !s.signInRulesKnown(w, r) {
		return
	}
	t, ok := s.twoStep()
	if !ok {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	if !s.loginAllowed(w, r, source) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	var body struct {
		Token        string `json:"token"`
		Code         string `json:"code"`
		RecoveryCode string `json:"recoveryCode"`
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	if (body.Code == "") == (body.RecoveryCode == "") {
		badRequest(w, r, []string{"send exactly one of code and recoveryCode"})
		return
	}
	a, id, method, err := t.SecondStep(r.Context(), body.Token, body.Code, body.RecoveryCode, source)
	var refused *accounts.Refused
	if errors.As(err, &refused) {
		f := map[string]any{"event": "sign-in refused", "request": requestID(r), "source": source, "reason": refused.Reason, "step": "second"}
		if refused.Locked {
			f["locked"] = true
		}
		s.record(f)
		s.recordSuspension(r, refused, source, "sign-in")
		// The token is spent whatever the reason: the sign-in starts again
		// from the password.
		problem(w, r, http.StatusUnauthorized, "the code was not accepted, the sign-in expired, or the account is locked: sign in again")
		return
	}
	if s.secondStepSuspended(w, r, err, "", source) || s.twoStepUnavailable(w, r, err, "", source) || s.busy(w, r, err) {
		return
	}
	if err != nil {
		s.cfg.Log.Error(err, "signing in, second step", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	s.record(map[string]any{"event": "sign-in", "request": requestID(r), "source": source, "account": a.Name, "method": method})
	if method == "recovery" {
		s.record(map[string]any{"event": "recovery code used", "request": requestID(r), "source": source, "account": a.Name})
	}
	s.setSession(w, r, id)
	writeJSON(w, http.StatusOK, s.sessionView(r.Context(), a, id))
}

// twoStepProblem answers the store's two-step errors; it says whether
// there was one.
func (s *server) twoStepProblem(w http.ResponseWriter, r *http.Request, err error, doing string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, accounts.ErrNoSession):
		problem(w, r, http.StatusUnauthorized, "")
	case errors.Is(err, accounts.ErrNoTwoStep):
		problem(w, r, http.StatusNotFound, "two-step verification is not offered here")
	case errors.Is(err, accounts.ErrTOTPUnavailable):
		problem(w, r, http.StatusServiceUnavailable, s.twoStepState().Reason)
	case errors.Is(err, accounts.ErrTOTPEnabled), errors.Is(err, accounts.ErrTOTPNotEnabled), errors.Is(err, accounts.ErrTOTPRequired),
		errors.Is(err, accounts.ErrNoEnrollment):
		problem(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, accounts.ErrWrongCode):
		problem(w, r, http.StatusBadRequest, err.Error())
	case s.busy(w, r, err):
	default:
		s.cfg.Log.Error(err, doing, "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
	}
	return true
}

// beginTOTP is POST /session/totp/enrollment: a new secret for the
// session's account, shown this once. The password comes with it, counted
// as a sign-in (review H-2): a stolen session cookie alone must not turn
// the second step on and lock the owner out.
func (s *server) beginTOTP(w http.ResponseWriter, r *http.Request, id string) {
	t, ok := s.twoStep()
	if !ok {
		problem(w, r, http.StatusNotFound, "two-step verification is not offered here")
		return
	}
	if !s.signInRulesKnown(w, r) {
		return
	}
	if !noQuery(w, r) {
		return
	}
	source := loginSource(r)
	if !s.loginAllowed(w, r, source) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	var body struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	if body.Password == "" {
		badRequest(w, r, []string{"password is required"})
		return
	}
	a, _ := s.cfg.Accounts.Session(r.Context(), id)
	e, err := t.BeginTOTP(r.Context(), id, body.Password, source)
	var refused *accounts.Refused
	if errors.As(err, &refused) {
		f := map[string]any{"event": "two-step enrolment", "request": requestID(r), "source": sourceOf(r), "account": a.Name,
			"outcome": "refused", "reason": refused.Reason}
		if refused.Locked {
			f["locked"] = true
		}
		s.record(f)
		problem(w, r, http.StatusForbidden, "the password is wrong, or the account is locked")
		return
	}
	if s.twoStepProblem(w, r, err, "setting up two-step verification") {
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// confirmTOTP is POST /session/totp/enrollment/confirm: the waiting
// secret's current code turns two-step verification on. The account's
// other sessions end; the recovery codes are shown this once.
func (s *server) confirmTOTP(w http.ResponseWriter, r *http.Request, id string) {
	t, ok := s.twoStep()
	if !ok {
		problem(w, r, http.StatusNotFound, "two-step verification is not offered here")
		return
	}
	if !s.signInRulesKnown(w, r) {
		return
	}
	source := loginSource(r)
	if !s.loginAllowed(w, r, source) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	var body struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	a, _ := s.cfg.Accounts.Session(r.Context(), id)
	codes, newID, err := t.ConfirmTOTP(r.Context(), id, body.Code)
	f := map[string]any{"event": "two-step enrolment", "request": requestID(r), "source": sourceOf(r), "account": a.Name}
	if errors.Is(err, accounts.ErrWrongCode) || errors.Is(err, accounts.ErrNoEnrollment) {
		f["outcome"] = "refused"
		s.record(f)
	}
	if s.twoStepProblem(w, r, err, "confirming two-step verification") {
		return
	}
	f["outcome"] = "enabled"
	s.record(f)
	s.setSession(w, r, newID)
	a.TOTPEnabled, a.MustEnrollTOTP = true, false
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes, "session": s.sessionView(r.Context(), a, newID)})
}

// disableTOTP is POST /session/totp/disable: off for the session's own
// account, with a current code or the password, counted as a sign-in.
func (s *server) disableTOTP(w http.ResponseWriter, r *http.Request, id string) {
	t, ok := s.twoStep()
	if !ok {
		problem(w, r, http.StatusNotFound, "two-step verification is not offered here")
		return
	}
	source := loginSource(r)
	if !s.loginAllowed(w, r, source) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	var body struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	if (body.Code == "") == (body.Password == "") {
		badRequest(w, r, []string{"send exactly one of code and password"})
		return
	}
	a, _ := s.cfg.Accounts.Session(r.Context(), id)
	err := t.DisableTOTP(r.Context(), id, body.Code, body.Password, source)
	f := map[string]any{"event": "two-step disable", "request": requestID(r), "source": sourceOf(r), "account": a.Name}
	var refused *accounts.Refused
	if errors.As(err, &refused) {
		f["outcome"], f["reason"] = "refused", refused.Reason
		if refused.Locked {
			f["locked"] = true
		}
		s.record(f)
		s.recordSuspension(r, refused, source, "disable")
		problem(w, r, http.StatusForbidden, "the code or password is wrong, or the account is locked")
		return
	}
	if s.secondStepSuspended(w, r, err, a.Name, source) || s.twoStepProblem(w, r, err, "turning two-step verification off") {
		return
	}
	f["outcome"] = "disabled"
	s.record(f)
	w.WriteHeader(http.StatusNoContent)
}

// resetTOTP is DELETE /accounts/{name}/totp: an administrator turns an
// account's two-step verification off, ending its sessions, for one who
// lost the device and the recovery codes.
func (s *server) resetTOTP(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdmin(w, r) {
		return
	}
	name := r.PathValue("name")
	if !accounts.ValidName(name) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	// One's own goes through POST /session/totp/disable, which asks for a
	// code or the password (review L-1): a stolen administrator's session
	// must not turn its own second step off.
	if a, _ := accountOf(r); a.Name == name {
		problem(w, r, http.StatusConflict, "an account cannot reset its own two-step verification here: use POST /session/totp/disable, with a code or the password")
		return
	}
	if !s.freshlyProven(w, r) {
		return
	}
	t, ok := s.twoStep()
	if !ok {
		problem(w, r, http.StatusNotFound, "two-step verification is not offered here")
		return
	}
	err := t.ResetTOTP(r.Context(), name)
	s.auditAccount(r, "account two-step reset", name, err, nil)
	if errors.Is(err, accounts.ErrNoTwoStep) {
		problem(w, r, http.StatusNotFound, "two-step verification is not offered here")
		return
	}
	if s.accountProblem(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
