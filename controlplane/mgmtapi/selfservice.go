package mgmtapi

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// Self-service and account management (docs/design/ui-accounts.md, section
// 6e). No record holds a password, a code, a secret, a recovery code or a
// session's own id; a session is named by its public id only.

const (
	reauthPath        = sessionPath + "/reauth"
	ownSessionsPath   = sessionPath + "/sessions"
	endOthersPath     = ownSessionsPath + "/end-others"
	recoveryCodesPath = sessionPath + "/totp/recovery-codes"
	rebindPath        = sessionPath + "/totp/rebind"
	rebindConfirmPath = rebindPath + "/confirm"
	// reauthHeader tells the UI to prove the session again and send the
	// request once more: reauthAny with the password or a code,
	// reauthFactor with a current code or a recovery code.
	reauthHeader = "Mxwaf-Reauth"
	reauthAny    = "required"
	reauthFactor = "second-factor"
	// purposeReauth binds a challenge to re-authentication: one solved for
	// signing in or a password change is not taken here.
	purposeReauth = "reauth"
)

var accountLocks = prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "mxwaf_controlplane_account_locks_total",
	Help: "Times a source was locked out of an account after too many wrong passwords or codes from it: someone is guessing."},
	func() float64 { return float64(accounts.LocksTotal()) })

// recoveryProofChanges counts what a recovery code alone let change, the
// recovery codes or the authenticator: whoever got hold of one may have
// made the second factor theirs, and the owner is told by no one else
// (review 2 M-A).
var recoveryProofChanges = prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "mxwaf_controlplane_recovery_proof_changes_total",
	Help: "Times the recovery codes were renewed or the authenticator rebound on a recovery code's proof: the audit log's \"recovery codes renewed\" and \"two-step rebind\" records with factor recovery say whose."},
	func() float64 { return float64(accounts.RecoveryProofChangesTotal()) })

func init() { metrics.Registry.MustRegister(accountLocks, recoveryProofChanges) }

// selfService is the store's self-service, if it offers it.
func (s *server) selfService() (accounts.SelfService, bool) {
	m, ok := s.cfg.Accounts.(accounts.SelfService)
	return m, ok
}

// freshlyProven lets an operation that changes accounts or how they sign
// in go ahead only for a session proven again in the last
// accounts.ReauthFor; it answers 403 with the reauthHeader otherwise, and
// the operation does nothing. Bearer callers have no session to prove:
// what they may do is decided as before. A store that cannot tell is not
// fresh.
func (s *server) freshlyProven(w http.ResponseWriter, r *http.Request) bool {
	return s.proven(w, r, false, false)
}

// freshlyProvenFactor is freshlyProven for the operations on the second
// factor itself, new recovery codes and a new authenticator: an account
// with two-step verification proves them with a current code or a
// recovery code, never the password alone, which would let whoever has
// a session and the password make a second factor of their own (review
// H-1).
func (s *server) freshlyProvenFactor(w http.ResponseWriter, r *http.Request) bool {
	a, _ := accountOf(r)
	return s.proven(w, r, a.TOTPEnabled, true)
}

// freshlyProvenOnPurpose is freshlyProven not taking the sign-in itself
// for the proof: for what outlives the session, a new API token (review
// M-1). Within ReauthFor of signing in, a script running in the page
// would otherwise get a lasting credential without the password.
func (s *server) freshlyProvenOnPurpose(w http.ResponseWriter, r *http.Request) bool {
	return s.proven(w, r, false, true)
}

func (s *server) proven(w http.ResponseWriter, r *http.Request, factor, onPurpose bool) bool {
	id, ok := sessionOf(r)
	if !ok {
		return true
	}
	proof := accounts.ProofNone
	if f, isF := s.cfg.Accounts.(accounts.FreshChecker); isF {
		var err error
		proof, err = f.Proven(r.Context(), id)
		if err != nil && !errors.Is(err, accounts.ErrNoSelfService) {
			s.cfg.Log.Error(err, "reading a session's re-authentication", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return false
		}
	}
	switch {
	case factor && !proof.Factor():
		s.reauthRequired(w, r, reauthFactor)
		return false
	case proof == accounts.ProofNone, onPurpose && proof == accounts.ProofSignIn:
		s.reauthRequired(w, r, reauthAny)
		return false
	}
	return true
}

// reauthRequired refuses an operation for a proof missing, recorded
// (review L-4): a stolen session trying what it may not is worth seeing.
// It goes through the audit's limits for refusals like any other. The
// operation is the route's pattern, or one of ownSession's fixed paths,
// never the path as sent, whose size the caller chooses (review 2 N-3).
func (s *server) reauthRequired(w http.ResponseWriter, r *http.Request, needs string) {
	a, _ := accountOf(r)
	f := s.selfRecord(r, "re-authentication required", a.Name)
	op := r.Pattern
	switch {
	case op != "":
	case ownSessionRoute(r.URL.Path):
		op = r.URL.Path
	default:
		op = "(unrouted)"
	}
	f["outcome"], f["operation"], f["needs"] = "required", r.Method+" "+op, needs
	s.record(f)
	w.Header().Set(reauthHeader, needs)
	if needs == reauthFactor {
		problem(w, r, http.StatusForbidden, "confirm a current code or a recovery code first (POST "+reauthPath+"), then send this again")
		return
	}
	problem(w, r, http.StatusForbidden, "confirm the password or a current code first (POST "+reauthPath+"), then send this again")
}

// selfProblem answers the store's self-service errors; it says whether
// there was one.
func (s *server) selfProblem(w http.ResponseWriter, r *http.Request, err error, doing string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, accounts.ErrReauthRequired):
		s.reauthRequired(w, r, reauthAny)
	case errors.Is(err, accounts.ErrFactorRequired):
		s.reauthRequired(w, r, reauthFactor)
	case errors.Is(err, accounts.ErrNoSuchSession), errors.Is(err, accounts.ErrNoSelfService):
		problem(w, r, http.StatusNotFound, "")
	default:
		return s.twoStepProblem(w, r, err, doing)
	}
	return true
}

// ownSession serves the session's own self-service requests.
func (s *server) ownSession(w http.ResponseWriter, r *http.Request, id string) {
	method := func(m string) bool {
		if r.Method != m {
			w.Header().Set("Allow", m)
			problem(w, r, http.StatusMethodNotAllowed, "")
			return false
		}
		return true
	}
	m, ok := s.selfService()
	if !ok {
		problem(w, r, http.StatusNotFound, "this needs the account database")
		return
	}
	path := r.URL.Path
	switch {
	case path == reauthPath:
		if method(http.MethodPost) {
			s.reauth(w, r, m, id)
		}
	case path == ownSessionsPath:
		if method(http.MethodGet) && noQuery(w, r) {
			list, err := m.Sessions(r.Context(), id)
			if s.selfProblem(w, r, err, "listing sessions") {
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"items": list})
		}
	case path == endOthersPath:
		if method(http.MethodPost) && noQuery(w, r) {
			s.endOthers(w, r, m, id)
		}
	case strings.HasPrefix(path, ownSessionsPath+"/"):
		if method(http.MethodDelete) && noQuery(w, r) {
			s.endOwnSession(w, r, m, id, strings.TrimPrefix(path, ownSessionsPath+"/"))
		}
	case path == recoveryCodesPath:
		if method(http.MethodPost) && noQuery(w, r) {
			s.newRecoveryCodes(w, r, m, id)
		}
	case path == rebindPath:
		if method(http.MethodPost) && noQuery(w, r) {
			s.beginRebind(w, r, m, id)
		}
	case path == rebindConfirmPath:
		if method(http.MethodPost) && noQuery(w, r) {
			s.confirmRebind(w, r, m, id)
		}
	default:
		problem(w, r, http.StatusNotFound, "")
	}
}

// isOwnSessionPath says whether path is one ownSession serves.
func isOwnSessionPath(path string) bool {
	return ownSessionRoute(path) || strings.HasPrefix(path, ownSessionsPath+"/")
}

// ownSessionRoute says whether path is one of ownSession's fixed paths,
// which it serves outside the mux and so with no pattern.
func ownSessionRoute(path string) bool {
	switch path {
	case reauthPath, ownSessionsPath, endOthersPath, recoveryCodesPath, rebindPath, rebindConfirmPath:
		return true
	}
	return false
}

// selfRecord is a record of what the session's account did to itself.
func (s *server) selfRecord(r *http.Request, event, account string) map[string]any {
	return map[string]any{"event": event, "request": requestID(r), "caller": userOf(r).Name, "source": sourceOf(r), "account": account}
}

// reauth is POST /session/reauth: the password or a current code again.
// It is taken as a sign-in is, before and after the store: the limits per
// source and overall, a challenge after failures, the failures and lock,
// and the second step's suspension for a code.
func (s *server) reauth(w http.ResponseWriter, r *http.Request, m accounts.SelfService, id string) {
	if !s.signInRulesKnown(w, r) || !noQuery(w, r) {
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
		Password     string `json:"password"`
		Code         string `json:"code"`
		RecoveryCode string `json:"recoveryCode"`
		challengeAnswer
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	given := 0
	for _, v := range []string{body.Password, body.Code, body.RecoveryCode} {
		if v != "" {
			given++
		}
	}
	if given != 1 {
		badRequest(w, r, []string{"send exactly one of password, code and recoveryCode"})
		return
	}
	a, err := s.cfg.Accounts.Session(r.Context(), id)
	if err != nil {
		problem(w, r, http.StatusUnauthorized, "")
		return
	}
	if body.Password == "" && !a.TOTPEnabled {
		badRequest(w, r, []string{"a code is taken only from an account with two-step verification: send the password"})
		return
	}
	ok, outcome, release := s.challenged(w, r, purposeReauth, a.Name, source, body.challengeAnswer)
	s.recordChallenge(r, purposeReauth, a.Name, source, outcome)
	if !ok {
		return
	}
	err = m.Reauth(r.Context(), id, body.Password, body.Code, body.RecoveryCode, source)
	giveBack(release, err)
	f := s.selfRecord(r, "re-authentication", a.Name)
	switch {
	case body.Code != "":
		f["method"] = "totp"
	case body.RecoveryCode != "":
		f["method"] = "recovery"
	default:
		f["method"] = "password"
	}
	var refused *accounts.Refused
	var held *accounts.SecondStepSuspended
	switch {
	case errors.As(err, &refused):
		f["outcome"], f["reason"] = "refused", refused.Reason
		if refused.Locked {
			f["locked"] = true
		}
		s.record(f)
		s.recordSuspension(r, refused, source, "reauth")
		problem(w, r, http.StatusForbidden, "the password or code is wrong, or the account is locked")
		return
	case errors.As(err, &held):
		f["outcome"], f["reason"] = "refused", "second-step-suspended"
		s.record(f)
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(time.Until(held.Until).Seconds())))))
		problem(w, r, http.StatusTooManyRequests, "too many wrong codes in a row: this account's codes are not taken for a while; "+
			"send the password instead, or ask an administrator to unlock the account")
		return
	}
	if s.twoStepProblem(w, r, err, "re-authenticating") {
		return
	}
	f["outcome"] = "passed"
	s.record(f)
	w.WriteHeader(http.StatusNoContent)
}

// endOwnSession is DELETE /session/sessions/{id}: one of the account's own
// sessions ends; the current one is a sign-out.
func (s *server) endOwnSession(w http.ResponseWriter, r *http.Request, m accounts.SelfService, id, ref string) {
	a, _ := accountOf(r)
	current, err := m.EndSession(r.Context(), id, ref)
	if s.selfProblem(w, r, err, "ending a session") {
		return
	}
	f := s.selfRecord(r, "session end", a.Name)
	f["outcome"], f["endedRef"], f["current"] = "done", ref, current
	s.record(f)
	if current {
		s.clearSession(w, r)
	}
	w.WriteHeader(http.StatusNoContent)
}

// endOthers is POST /session/sessions/end-others.
func (s *server) endOthers(w http.ResponseWriter, r *http.Request, m accounts.SelfService, id string) {
	a, _ := accountOf(r)
	n, err := m.EndOtherSessions(r.Context(), id)
	if s.selfProblem(w, r, err, "ending sessions") {
		return
	}
	f := s.selfRecord(r, "sessions end others", a.Name)
	f["outcome"], f["ended"] = "done", n
	s.record(f)
	writeJSON(w, http.StatusOK, map[string]any{"ended": n})
}

// newRecoveryCodes is POST /session/totp/recovery-codes: ten new ones,
// shown this once, the old ones void.
func (s *server) newRecoveryCodes(w http.ResponseWriter, r *http.Request, m accounts.SelfService, id string) {
	if !s.freshlyProvenFactor(w, r) {
		return
	}
	a, _ := accountOf(r)
	codes, proof, err := m.NewRecoveryCodes(r.Context(), id)
	if s.selfProblem(w, r, err, "making recovery codes") {
		return
	}
	f := s.selfRecord(r, "recovery codes renewed", a.Name)
	f["outcome"], f["factor"] = "done", proof.Method()
	s.record(f)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}

// beginRebind is POST /session/totp/rebind: a new secret for another
// authenticator, which takes over only once one of its codes is sent.
func (s *server) beginRebind(w http.ResponseWriter, r *http.Request, m accounts.SelfService, id string) {
	if !s.freshlyProvenFactor(w, r) {
		return
	}
	a, _ := accountOf(r)
	e, proof, err := m.BeginRebind(r.Context(), id)
	if s.selfProblem(w, r, err, "starting a new authenticator") {
		return
	}
	f := s.selfRecord(r, "two-step rebind", a.Name)
	f["outcome"], f["factor"] = "started", proof.Method()
	s.record(f)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, e)
}

// confirmRebind is POST /session/totp/rebind/confirm: a code of the new
// authenticator swaps it in. Wrong codes are limited per source only: the
// secret was shown to a session just proven.
func (s *server) confirmRebind(w http.ResponseWriter, r *http.Request, m accounts.SelfService, id string) {
	if !s.signInRulesKnown(w, r) {
		return
	}
	source := loginSource(r)
	if !s.loginAllowed(w, r, source) {
		return
	}
	var body struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	a, _ := accountOf(r)
	newID, proof, err := m.ConfirmRebind(r.Context(), id, body.Code)
	f := s.selfRecord(r, "two-step rebind", a.Name)
	if errors.Is(err, accounts.ErrWrongCode) || errors.Is(err, accounts.ErrNoEnrollment) {
		f["outcome"] = "refused"
		s.record(f)
	}
	if s.selfProblem(w, r, err, "confirming a new authenticator") {
		return
	}
	// The proof the rebind was begun on, a recovery code's being worth an
	// alert (review 2 M-A).
	f["outcome"], f["factor"] = "changed", proof.Method()
	s.record(f)
	s.setSession(w, r, newID)
	view, err := s.cfg.Accounts.Session(r.Context(), newID)
	if err != nil {
		view = a
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": s.sessionView(r.Context(), view, newID)})
}

// unlockAccount is POST /accounts/{name}/unlock: every source's failures
// and lock on the account, and its second step's suspension, end. Unlike
// the command line's accounts unlock, the counts per source over all
// accounts stay (review M-1).
func (s *server) unlockAccount(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdmin(w, r) {
		return
	}
	name := r.PathValue("name")
	if !accounts.ValidName(name) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	if !s.freshlyProven(w, r) {
		return
	}
	m, ok := s.selfService()
	if !ok {
		problem(w, r, http.StatusNotFound, "this needs the account database")
		return
	}
	err := m.UnlockAccount(r.Context(), name)
	var extra map[string]any
	if err == nil {
		extra = map[string]any{"relaxes": true}
	}
	s.auditAccount(r, "account unlock", name, err, extra)
	if errors.Is(err, accounts.ErrNoSelfService) {
		problem(w, r, http.StatusNotFound, "this needs the account database")
		return
	}
	if s.accountProblem(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// endAccountSessions is POST /accounts/{name}/sessions/end: an
// administrator signs an account out everywhere. Ending sessions only
// tightens: no re-authentication.
func (s *server) endAccountSessions(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdmin(w, r) {
		return
	}
	name := r.PathValue("name")
	if !accounts.ValidName(name) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	if a, _ := accountOf(r); a.Name == name {
		problem(w, r, http.StatusConflict, "an account does not end its own sessions here: use POST "+endOthersPath)
		return
	}
	m, ok := s.selfService()
	if !ok {
		problem(w, r, http.StatusNotFound, "this needs the account database")
		return
	}
	n, err := m.EndAccountSessions(r.Context(), name)
	s.auditAccount(r, "account sessions end", name, err, map[string]any{"ended": n})
	if errors.Is(err, accounts.ErrNoSelfService) {
		problem(w, r, http.StatusNotFound, "this needs the account database")
		return
	}
	if s.accountProblem(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ended": n})
}
