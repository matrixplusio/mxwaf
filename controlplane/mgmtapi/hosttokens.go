package mgmtapi

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/time/rate"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// A host's API tokens (docs/design/host.md): made and revoked by global
// administrator accounts here, kept in the account database as hashes.
// Either kind reads what a viewer account reads, never what only an
// administrator reads (the audit log, alerting): fileAuthz gives a token
// reading verbs alone (review M-1). A write token may also change the
// host's configuration file (sites, routes, lists), through
// hostConfigWriter, and nothing else: never accounts, tokens, sign-in rules
// or other settings, which take an administrator's account. The static
// token file keeps working.

// HostAuthn authenticates a host's bearer callers: an API token against the
// account database, anything else against the static token file.
type HostAuthn struct {
	static Authenticator
	tokens accounts.Tokens
	log    logr.Logger
	failed *rate.Limiter
	// down is when the account database last failed a lookup: for
	// tokenBackoff after it, tokens are answered 503 without one, so that
	// requests not counted against their source (review L-3) cannot pile
	// lookups onto a database out of reach.
	down atomic.Int64
}

// tokenBackoff is how long after a failed lookup the next one waits.
const tokenBackoff = time.Second

// tokenCheckTimeout bounds a token's lookup: one that cannot be checked is
// answered 503, and must not hold the request meanwhile.
const tokenCheckTimeout = 5 * time.Second

// errTokensUnreachable is an API token that could not be checked: the
// account database is not reached. Answered 503, and not counted as a
// failure of the source (review L-3): the caller did nothing wrong.
var errTokensUnreachable = errors.New("API tokens cannot be checked now")

// NewHostAuthn is the authenticator of a host with an account database.
func NewHostAuthn(static Authenticator, tokens accounts.Tokens, log logr.Logger) *HostAuthn {
	return &HostAuthn{static: static, tokens: tokens, log: log, failed: rate.NewLimiter(rate.Every(time.Minute), 1)}
}

// tokenUserPrefix names a token's caller in audit records: account names
// cannot hold ':', so none is taken for a token's.
const tokenUserPrefix = "api-token:"

// Authenticate implements Authenticator. A secret of an API token's form
// that is no token is still tried against the static file, which may hold
// one that looks alike; so is one that could not be checked, refused with
// errTokensUnreachable unless the file holds it.
func (h *HostAuthn) Authenticate(ctx context.Context, token string) (User, error) {
	unreachable := false
	if h.tokens != nil && accounts.LooksLikeToken(token) {
		if time.Since(time.Unix(0, h.down.Load())) < tokenBackoff {
			unreachable = true
		} else {
			cctx, cancel := context.WithTimeout(ctx, tokenCheckTimeout)
			t, err := h.tokens.TokenAuth(cctx, token)
			cancel()
			switch {
			case err == nil:
				return User{Name: tokenUserPrefix + t.Name, UID: t.ID, token: &t}, nil
			case !errors.Is(err, accounts.ErrNoToken) && !errors.Is(err, accounts.ErrNoTokens):
				// A caller that went away says nothing of the database: it
				// must not hold everyone else's tokens off.
				if ctx.Err() == nil {
					h.down.Store(time.Now().UnixNano())
					if h.failed.Allow() {
						h.log.Error(err, "an API token could not be checked; it is refused")
					}
				}
				unreachable = true
			}
		}
	}
	if unreachable {
		if h.static != nil {
			if u, err := h.static.Authenticate(ctx, token); err == nil {
				return u, nil
			}
		}
		return User{}, errTokensUnreachable
	}
	if h.static == nil {
		return User{}, ErrUnauthenticated
	}
	return h.static.Authenticate(ctx, token)
}

// readVerb is a verb that changes nothing.
func readVerb(v string) bool { return v == "get" || v == "list" || v == "watch" }

// hostConfigWriter lets through what may change the host's configuration
// file: an administrator account of all namespaces, or a write token.
func (s *server) hostConfigWriter(w http.ResponseWriter, r *http.Request) bool {
	if t := userOf(r).token; t != nil {
		if t.Access == accounts.TokenWrite {
			return true
		}
		problem(w, r, http.StatusForbidden, "this API token only reads")
		return false
	}
	return s.globalAdminAccount(w, r)
}

func (s *server) tokenStore() (accounts.Tokens, bool) {
	t, ok := s.cfg.Accounts.(accounts.Tokens)
	return t, ok && s.cfg.Host != nil
}

type tokenList struct {
	// Items are the tokens in effect, every one; Expired the latest to have
	// expired, at most MaxExpired, kept apart so that they never push one in
	// effect out of the list (review M-2).
	Items        []accounts.APIToken `json:"items"`
	Expired      []accounts.APIToken `json:"expired"`
	MaxExpired   int                 `json:"maxExpired"`
	Max          int                 `json:"max"`
	MinHours     int64               `json:"minHours"`
	MaxHours     int64               `json:"maxHours"`
	DefaultHours int64               `json:"defaultHours"`
}

const tokensResource = "settings/api-tokens"

func (s *server) tokenProblem(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, accounts.ErrTokenInvalid):
		invalid(w, r, []string{accounts.ErrTokenInvalid.Error()})
	case errors.Is(err, accounts.ErrTooManyTokens):
		problem(w, r, http.StatusConflict, accounts.ErrTooManyTokens.Error())
	case errors.Is(err, accounts.ErrNoToken):
		problem(w, r, http.StatusNotFound, "")
	case errors.Is(err, accounts.ErrNotFound):
		problem(w, r, http.StatusForbidden, "only an enabled administrator account of all namespaces makes API tokens")
	default:
		s.cfg.Log.Error(err, "API tokens", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
	}
}

func (s *server) auditToken(r *http.Request, event string, t accounts.APIToken, err error) {
	f := map[string]any{"event": event, "request": requestID(r), "caller": userOf(r).Name, "source": sourceOf(r),
		"resource": tokensResource, "name": t.Name, "apiTokenId": t.ID, "access": t.Access}
	if !t.Expires.IsZero() {
		f["expires"] = t.Expires.UTC().Format(time.RFC3339)
	}
	if err != nil {
		f["outcome"] = "refused"
		f["error"] = err.Error()
	} else {
		f["outcome"] = "applied"
	}
	s.record(f)
}

// listTokens is GET /settings/api-tokens.
func (s *server) listTokens(w http.ResponseWriter, r *http.Request) {
	store, _ := s.tokenStore()
	if !s.globalAdminAccount(w, r) || !noQuery(w, r) {
		return
	}
	items, expired, err := store.ListTokens(r.Context())
	if err != nil {
		s.tokenProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, tokenList{Items: items, Expired: expired, MaxExpired: accounts.MaxExpiredListed, Max: accounts.MaxTokens, MinHours: int64(accounts.MinTokenLife / time.Hour),
		MaxHours: int64(accounts.MaxTokenLife / time.Hour), DefaultHours: int64(accounts.DefaultTokenLife / time.Hour)})
}

type tokenCreated struct {
	Token accounts.APIToken `json:"token"`
	// Secret is shown this once; only its hash is kept.
	Secret string `json:"secret"`
}

// createToken is POST /settings/api-tokens.
func (s *server) createToken(w http.ResponseWriter, r *http.Request) {
	store, _ := s.tokenStore()
	if !s.globalAdminAccount(w, r) {
		s.auditToken(r, "api token create refused", accounts.APIToken{}, errors.New("not an administrator account"))
		return
	}
	if !s.freshlyProvenOnPurpose(w, r) {
		return
	}
	if !noQuery(w, r) {
		return
	}
	var body struct {
		Name         string `json:"name"`
		Access       string `json:"access"`
		ExpiresHours int64  `json:"expiresHours"`
	}
	if !readJSON(w, r, maxAccountBody, &body) {
		return
	}
	life := accounts.DefaultTokenLife
	if body.ExpiresHours != 0 {
		if body.ExpiresHours < 0 || body.ExpiresHours > int64(accounts.MaxTokenLife/time.Hour) {
			invalid(w, r, []string{accounts.ErrTokenInvalid.Error()})
			return
		}
		life = time.Duration(body.ExpiresHours) * time.Hour
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	a, _ := accountOf(r)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	t, secret, err := store.CreateToken(ctx, body.Name, body.Access, a.Name, life)
	rec := t
	if err != nil && accounts.ValidName(body.Name) {
		rec = accounts.APIToken{Name: body.Name, Access: body.Access}
	}
	s.auditToken(r, "api token create", rec, err)
	if err != nil {
		s.tokenProblem(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, tokenCreated{Token: t, Secret: secret})
}

// revokeToken is DELETE /settings/api-tokens/{id}: the token stops working
// at its next request.
func (s *server) revokeToken(w http.ResponseWriter, r *http.Request) {
	store, _ := s.tokenStore()
	id := r.PathValue("id")
	if !s.globalAdminAccount(w, r) {
		s.auditToken(r, "api token revoke refused", accounts.APIToken{}, errors.New("not an administrator account"))
		return
	}
	if !noQuery(w, r) {
		return
	}
	if !accounts.ValidTokenID(id) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	t, err := store.RevokeToken(ctx, id)
	if err != nil && t.ID == "" {
		t.ID = id
	}
	s.auditToken(r, "api token revoke", t, err)
	if err != nil {
		s.tokenProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// tokenRoutes registers the token endpoints on a host with an account
// database.
func (s *server) tokenRoutes(route func(string, map[string]http.HandlerFunc)) {
	if _, ok := s.tokenStore(); !ok {
		return
	}
	route("/settings/api-tokens", map[string]http.HandlerFunc{"GET": s.listTokens, "POST": s.createToken})
	route("/settings/api-tokens/{id}", map[string]http.HandlerFunc{"DELETE": s.revokeToken})
}

func (s *server) hasTokens() bool { _, ok := s.tokenStore(); return ok }
