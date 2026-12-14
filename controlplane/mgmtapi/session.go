package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

// Sessions of the web UI (docs/design/ui-accounts.md). A request with an
// Authorization header is a bearer request and nothing else; without one,
// the session cookie is looked at.

const (
	// The __Host- prefix makes browsers refuse the cookie unless it is
	// Secure, has Path=/ and no Domain: no other host can set or read it.
	sessionCookie = "__Host-mxwaf_session"
	// File mode serves plain HTTP on a loopback address, where Secure
	// cookies, and so the prefix, are not dependable.
	fileSessionCookie = "mxwaf_session"
	csrfHeader        = "X-MXWAF-CSRF"
	sessionPath       = apiPrefix + "/session"
	passwordPath      = sessionPath + "/password"
	maxLoginBody      = 4 << 10
	accountPrefix     = "mxwaf-account:"
)

// ErrUINeedsAccounts is a UI configured without accounts to sign in with.
var ErrUINeedsAccounts = errors.New("the web UI needs accounts to sign in with")

func (s *server) cookieName() string {
	if s.cfg.File != nil {
		return fileSessionCookie
	}
	return sessionCookie
}

// sessionID is the one session cookie the request carries. Two are not
// a session: which one counts would be up to the parser.
func (s *server) sessionID(r *http.Request) (string, bool) {
	var id string
	n := 0
	for _, c := range r.Cookies() {
		if c.Name == s.cookieName() {
			id, n = c.Value, n+1
		}
	}
	return id, n == 1 && id != ""
}

func (s *server) setSession(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: id, Path: "/", HttpOnly: true, Secure: s.cfg.File == nil,
		SameSite: http.SameSiteStrictMode, MaxAge: int(accounts.AbsoluteTimeout.Seconds())})
}

func (s *server) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", HttpOnly: true, Secure: s.cfg.File == nil,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// userFor is who an account acts as. In file mode it is the static token's
// holder, whom file mode's authoriser knows.
func (s *server) userFor(a accounts.Account) User {
	if s.cfg.File != nil {
		return fileUser
	}
	return User{Name: accountPrefix + a.Name, account: &a}
}

const sessionIDKey ctxKey = 100

func sessionOf(r *http.Request) (string, bool) {
	id, ok := r.Context().Value(sessionIDKey).(string)
	return id, ok
}

// sameOrigin is the second layer against cross-site requests, after the
// CSRF token: what the browser says of where the request comes from must
// not be another site.
func sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if err != nil || u.Scheme != scheme || u.Host != r.Host || u.Path != "" {
			return false
		}
	}
	if f := r.Header.Get("Sec-Fetch-Site"); f != "" && f != "same-origin" && f != "none" {
		return false
	}
	return true
}

func safeMethod(m string) bool { return m == http.MethodGet || m == http.MethodHead }

// beforePasswordChange are the requests an account that must change its
// password may make.
func beforePasswordChange(r *http.Request) bool {
	switch r.URL.Path {
	case sessionPath:
		return r.Method == http.MethodGet || r.Method == http.MethodDelete
	case passwordPath:
		return r.Method == http.MethodPut
	}
	return false
}

// authenticateAny sends bearer requests to authenticate and the rest to
// the session check.
func (s *server) authenticateAny(next http.Handler) http.Handler {
	bearerPath := s.authenticate(next)
	if s.cfg.Accounts == nil {
		return bearerPath
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Authorization")) == 0 {
			if id, ok := s.sessionID(r); ok {
				s.serveSession(w, r, id, next)
				return
			}
		}
		bearerPath.ServeHTTP(w, r)
	})
}

func (s *server) serveSession(w http.ResponseWriter, r *http.Request, id string, next http.Handler) {
	source := sourceOf(r)
	if s.sources.exhausted(source) {
		w.Header().Set("Retry-After", "1")
		problem(w, r, http.StatusTooManyRequests, "")
		return
	}
	a, err := s.cfg.Accounts.Session(r.Context(), id)
	if err != nil {
		if !errors.Is(err, accounts.ErrNoSession) {
			s.cfg.Log.Error(err, "reading a session", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		// Counted like a refused token: guessing session ids is guessing.
		s.sources.allow(source)
		s.clearSession(w)
		problem(w, r, http.StatusUnauthorized, "")
		return
	}
	if !safeMethod(r.Method) && (!accounts.CheckCSRF(id, r.Header.Get(csrfHeader)) || !sameOrigin(r)) {
		problem(w, r, http.StatusForbidden, "the request did not carry this session's "+csrfHeader+" header, or came from another site")
		return
	}
	if a.MustChangePassword && !beforePasswordChange(r) {
		problem(w, r, http.StatusForbidden, "the password must be changed first")
		return
	}
	u := s.userFor(a)
	if !s.callers.allow(accountPrefix + a.Name) {
		w.Header().Set("Retry-After", "1")
		problem(w, r, http.StatusTooManyRequests, "")
		return
	}
	ctx := context.WithValue(context.WithValue(r.Context(), userKey, u), sessionIDKey, id)
	next.ServeHTTP(w, r.WithContext(ctx))
}

// signedIn says whether the request has a session that may see the UI.
// One that must change its password gets the sign-in page, which does it.
func (s *server) signedIn(r *http.Request) bool {
	if s.cfg.Accounts == nil {
		return false
	}
	id, ok := s.sessionID(r)
	if !ok {
		return false
	}
	a, err := s.cfg.Accounts.Session(r.Context(), id)
	return err == nil && !a.MustChangePassword
}

// record writes an audit record; file mode has no sink, and logs instead.
func (s *server) record(fields map[string]any) {
	if s.cfg.Audit != nil {
		s.cfg.Audit.Record(fields)
		return
	}
	kv := make([]any, 0, 2*len(fields))
	for k, v := range fields {
		kv = append(kv, k, v)
	}
	s.cfg.Log.Info("audit", kv...)
}

type sessionView struct {
	Account   accounts.Account `json:"account"`
	CSRFToken string           `json:"csrfToken"`
}

// readJSON reads a small JSON body into v, refusing unknown fields.
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		problem(w, r, http.StatusUnsupportedMediaType, "the body must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		problem(w, r, http.StatusBadRequest, "the body does not parse")
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		problem(w, r, http.StatusBadRequest, "the body holds more than one value")
		return false
	}
	return true
}

// sessionRoutes serves sign-in, which needs no authentication, and hands
// the other session requests to authenticated handlers.
func (s *server) sessionRoutes(api http.Handler) http.Handler {
	if s.cfg.Accounts == nil {
		return api
	}
	session := s.authenticateAny(http.HandlerFunc(s.session))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case sessionPath:
			if r.Method == http.MethodPost {
				s.login(w, r)
				return
			}
			if r.Method == http.MethodGet && s.noSession(w, r) {
				return
			}
			session.ServeHTTP(w, r)
		case passwordPath:
			session.ServeHTTP(w, r)
		default:
			api.ServeHTTP(w, r)
		}
	})
}

// loginSource is what sign-in failures and their limit are counted by: the
// peer address, and for IPv6 its /64, which one client typically holds
// whole.
func loginSource(r *http.Request) string {
	a, err := netip.ParseAddr(sourceOf(r))
	if err != nil {
		return sourceOf(r)
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// noSession answers GET /session for a browser without a live session:
// 200 with no account, so that the sign-in page's question is not logged
// as a failed request. It holds nothing about any session. Every other path
// still answers 401 without one. It says whether it answered.
func (s *server) noSession(w http.ResponseWriter, r *http.Request) bool {
	if len(r.Header.Values("Authorization")) != 0 {
		return false
	}
	id, ok := s.sessionID(r)
	if ok {
		source := sourceOf(r)
		if s.sources.exhausted(source) {
			w.Header().Set("Retry-After", "1")
			problem(w, r, http.StatusTooManyRequests, "")
			return true
		}
		_, err := s.cfg.Accounts.Session(r.Context(), id)
		if err == nil {
			return false
		}
		if !errors.Is(err, accounts.ErrNoSession) {
			s.cfg.Log.Error(err, "reading a session", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return true
		}
		// Counted like any id that is not a session.
		s.sources.allow(source)
		s.clearSession(w)
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": nil})
	return true
}

// loginTimeout bounds a sign-in or password change, waits for a hash and
// the account's delay included.
const loginTimeout = 10 * time.Second

// loginAllowed applies the limits on sign-ins: per source, then all
// together. It answers 429 itself and says whether to go on.
func (s *server) loginAllowed(w http.ResponseWriter, r *http.Request, source string) bool {
	if !s.logins.allow(source) {
		w.Header().Set("Retry-After", "6")
		problem(w, r, http.StatusTooManyRequests, "")
		return false
	}
	if !s.allLogins.Allow() {
		w.Header().Set("Retry-After", "1")
		problem(w, r, http.StatusTooManyRequests, "")
		return false
	}
	return true
}

// busy answers a sign-in the store turned away or that ran out of time.
func (s *server) busy(w http.ResponseWriter, r *http.Request, err error) bool {
	if errors.Is(err, accounts.ErrBusy) || errors.Is(err, context.DeadlineExceeded) {
		w.Header().Set("Retry-After", "1")
		problem(w, r, http.StatusTooManyRequests, "")
		return true
	}
	return false
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	source := loginSource(r)
	if !sameOrigin(r) {
		problem(w, r, http.StatusForbidden, "sign-in from another site is refused")
		return
	}
	if !s.loginAllowed(w, r, source) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	var body struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		challengeAnswer
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	ok, outcome, release := s.challenged(w, r, purposeSignIn, body.Name, source, body.challengeAnswer)
	s.recordChallenge(r, purposeSignIn, body.Name, source, outcome)
	if !ok {
		return
	}
	a, id, err := s.cfg.Accounts.Login(r.Context(), body.Name, body.Password, source)
	giveBack(release, err)
	var refused *accounts.Refused
	if errors.As(err, &refused) {
		f := map[string]any{"event": "sign-in refused", "request": requestID(r), "source": source, "reason": refused.Reason}
		// A name with no account may be a password typed in the wrong box.
		if refused.Reason != "unknown" {
			f["account"] = body.Name
		}
		if refused.Locked {
			f["locked"] = true
		}
		s.record(f)
		problem(w, r, http.StatusUnauthorized, accounts.ErrBadCredentials.Error())
		return
	}
	if s.busy(w, r, err) {
		return
	}
	if err != nil {
		s.cfg.Log.Error(err, "signing in", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	s.record(map[string]any{"event": "sign-in", "request": requestID(r), "source": source, "account": a.Name})
	s.setSession(w, id)
	writeJSON(w, http.StatusOK, sessionView{Account: a, CSRFToken: accounts.CSRFToken(id)})
}

// giveBack returns a counted try when the store turned it away before its
// password was looked at; a refusal is a try that counts.
func giveBack(release func(), err error) {
	var refused *accounts.Refused
	if release != nil && err != nil && !errors.As(err, &refused) &&
		(errors.Is(err, accounts.ErrBusy) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, accounts.ErrWeakPassword) ||
			errors.Is(err, accounts.ErrReadOnly) || errors.Is(err, accounts.ErrNoSession) || errors.Is(err, accounts.ErrUnavailable)) {
		release()
	}
}

// session serves the authenticated session requests.
func (s *server) session(w http.ResponseWriter, r *http.Request) {
	id, ok := sessionOf(r)
	if !ok {
		// A bearer request: it has no session.
		problem(w, r, http.StatusNotFound, "bearer requests have no session")
		return
	}
	if r.URL.Path == passwordPath {
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", "PUT")
			problem(w, r, http.StatusMethodNotAllowed, "")
			return
		}
		s.changePassword(w, r, id)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a, err := s.cfg.Accounts.Session(r.Context(), id)
		if err != nil {
			problem(w, r, http.StatusUnauthorized, "")
			return
		}
		writeJSON(w, http.StatusOK, sessionView{Account: a, CSRFToken: accounts.CSRFToken(id)})
	case http.MethodDelete:
		a, _ := s.cfg.Accounts.Session(r.Context(), id)
		if err := s.cfg.Accounts.Logout(r.Context(), id); err != nil {
			s.cfg.Log.Error(err, "signing out", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		s.record(map[string]any{"event": "sign-out", "request": requestID(r), "source": sourceOf(r), "account": a.Name})
		s.clearSession(w)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		problem(w, r, http.StatusMethodNotAllowed, "")
	}
}

func (s *server) changePassword(w http.ResponseWriter, r *http.Request, id string) {
	source := loginSource(r)
	if !s.loginAllowed(w, r, source) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
		challengeAnswer
	}
	if !readJSON(w, r, maxLoginBody, &body) {
		return
	}
	a, _ := s.cfg.Accounts.Session(r.Context(), id)
	ok, outcome, release := s.challenged(w, r, purposePassword, a.Name, source, body.challengeAnswer)
	s.recordChallenge(r, purposePassword, a.Name, source, outcome)
	if !ok {
		return
	}
	newID, err := s.cfg.Accounts.ChangePassword(r.Context(), id, body.Current, body.New, source)
	giveBack(release, err)
	f := map[string]any{"event": "password change", "request": requestID(r), "source": sourceOf(r), "account": a.Name}
	var refused *accounts.Refused
	switch {
	case errors.As(err, &refused):
		f["outcome"] = "refused"
		f["reason"] = refused.Reason
		if refused.Locked {
			f["locked"] = true
		}
		s.record(f)
		problem(w, r, http.StatusForbidden, "the current password is wrong")
		return
	case errors.Is(err, accounts.ErrWeakPassword):
		problem(w, r, http.StatusBadRequest, err.Error()+"; it must also differ from the current one")
		return
	case errors.Is(err, accounts.ErrReadOnly):
		problem(w, r, http.StatusConflict, "this account's password is the API token file's")
		return
	case errors.Is(err, accounts.ErrNoSession):
		problem(w, r, http.StatusUnauthorized, "")
		return
	case s.busy(w, r, err):
		return
	case err != nil:
		s.cfg.Log.Error(err, "changing a password", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	f["outcome"] = "changed"
	s.record(f)
	s.setSession(w, newID)
	a.MustChangePassword = false
	writeJSON(w, http.StatusOK, sessionView{Account: a, CSRFToken: accounts.CSRFToken(newID)})
}

// accountAuthz decides for accounts; callers with a Kubernetes identity go
// on to next.
type accountAuthz struct{ next Authorizer }

// The resources the API asks about, and of which an account's writes may
// touch only the policies.
var (
	accountReads = map[[2]string]bool{
		{gatewayGroup, "gateways"}:                             true,
		{gatewayGroup, "httproutes"}:                           true,
		{v1alpha1.GroupVersion.Group, wafPolicies.resource}:    true,
		{v1alpha1.GroupVersion.Group, accessPolicies.resource}: true,
		{v1alpha1.GroupVersion.Group, authPolicies.resource}:   true,
		{v1alpha1.GroupVersion.Group, ipGroups.resource}:       true,
		// Read only: the routes the WAF does not see belong on the Gateway
		// pages too, or an account is shown a Gateway without its
		// uninspected entrances.
		{gatewayGroup, "grpcroutes"}:                                  true,
		{gatewayGroup, "tlsroutes"}:                                   true,
		{gatewayGroup, "tcproutes"}:                                   true,
		{v1alpha1.GroupVersion.Group, backendPolicies.resource}:       true,
		{v1alpha1.GroupVersion.Group, gatewayPolicies.resource}:       true,
		{backendTLSPolicies.groupName(), backendTLSPolicies.resource}: true,
	}
	allWrites     = map[string]bool{"create": true, "patch": true, "delete": true}
	accountWrites = map[[2]string]map[string]bool{
		{v1alpha1.GroupVersion.Group, wafPolicies.resource}:    allWrites,
		{v1alpha1.GroupVersion.Group, accessPolicies.resource}: allWrites,
		{v1alpha1.GroupVersion.Group, authPolicies.resource}:   allWrites,
		{v1alpha1.GroupVersion.Group, ipGroups.resource}:       allWrites,
		// Created and replaced, never deleted: the control plane's
		// ClusterRole grants no more.
		{gatewayGroup, "httproutes"}: {"create": true, "patch": true},
	}
)

func (z accountAuthz) Allowed(ctx context.Context, u User, a Attributes) (bool, error) {
	if u.account == nil {
		return z.next.Allowed(ctx, u, a)
	}
	return accountAllows(*u.account, a), nil
}

func accountAllows(acct accounts.Account, a Attributes) bool {
	if acct.Disabled || !acct.Sees(a.Namespace) {
		return false
	}
	res := [2]string{a.Group, a.Resource}
	// A gateway's events are those of every route it serves, in whatever
	// namespace: only an account that sees all namespaces reads them.
	if a.Subresource != "" && !(a.Subresource == "events" && a.Resource == "gateways" && acct.AllNamespaces) {
		return false
	}
	switch a.Verb {
	case "get", "list", "watch":
		return accountReads[res]
	case "create", "patch", "delete":
		return acct.Role == accounts.Admin && a.Subresource == "" && accountWrites[res][a.Verb]
	}
	return false
}

// accountOf is the request's account, if it is an account's.
func accountOf(r *http.Request) (accounts.Account, bool) {
	u := userOf(r)
	if u.account == nil {
		return accounts.Account{}, false
	}
	return *u.account, true
}

// forwarderFor is what a write is made with: the caller's own token, or,
// for an account, which has none, the control plane's identity, after the
// account's own authorisation.
func (s *server) forwarderFor(r *http.Request) (Forwarder, string, bool) {
	if _, ok := accountOf(r); ok {
		return s.cfg.AccountForwarder, "", s.cfg.AccountForwarder != nil
	}
	token, _ := bearer(r)
	return s.cfg.Forwarder, token, true
}
