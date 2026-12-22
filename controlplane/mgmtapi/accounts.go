package mgmtapi

import (
	"errors"
	"net/http"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// Account management, for administrators of all namespaces signed in with
// an account. Bearer callers have no account and get 403: who may manage
// accounts is decided here, not by Kubernetes RBAC.

const maxAccountBody = 16 << 10

// globalAdmin answers 403 unless the caller is an administrator of all
// namespaces.
func (s *server) globalAdmin(w http.ResponseWriter, r *http.Request) bool {
	a, ok := accountOf(r)
	if !ok || !a.GlobalAdmin() {
		problem(w, r, http.StatusForbidden, "only an administrator account of all namespaces manages accounts")
		return false
	}
	return true
}

func (s *server) auditAccount(r *http.Request, event, target string, err error, extra map[string]any) {
	f := map[string]any{"event": event, "request": requestID(r), "caller": userOf(r).Name, "source": sourceOf(r), "account": target}
	for k, v := range extra {
		f[k] = v
	}
	if err != nil {
		f["outcome"] = "refused"
		f["error"] = accountErrorText(err)
	} else {
		f["outcome"] = "done"
	}
	s.record(f)
}

// accountProblem answers a store error; it returns false when there was
// none.
func (s *server) accountProblem(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, accounts.ErrNotFound):
		problem(w, r, http.StatusNotFound, "")
	case errors.Is(err, accounts.ErrExists):
		problem(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, accounts.ErrLastAdmin), errors.Is(err, accounts.ErrReadOnly):
		problem(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, accounts.ErrWeakPassword):
		if !writeWeakPassword(w, r, err) {
			problem(w, r, http.StatusBadRequest, err.Error())
		}
	case errors.Is(err, accounts.ErrInvalid):
		problem(w, r, http.StatusBadRequest, err.Error())
	default:
		s.cfg.Log.Error(err, "changing accounts", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
	}
	return true
}

func (s *server) listAccounts(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdmin(w, r) {
		return
	}
	if m, ok := s.selfService(); ok {
		list, err := m.States(r.Context())
		if !errors.Is(err, accounts.ErrNoSelfService) {
			if s.accountProblem(w, r, err) {
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"items": list})
			return
		}
	}
	list, err := s.cfg.Accounts.List(r.Context())
	if s.accountProblem(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *server) createAccount(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdmin(w, r) || !s.freshlyProven(w, r) || !s.passwordRulesKnown(w, r) {
		return
	}
	var body struct {
		Name          string        `json:"name"`
		Role          accounts.Role `json:"role"`
		AllNamespaces bool          `json:"allNamespaces"`
		Namespaces    []string      `json:"namespaces"`
		Password      string        `json:"password"`
	}
	if !readJSON(w, r, maxAccountBody, &body) {
		return
	}
	a, err := s.cfg.Accounts.Create(r.Context(), accounts.Account{Name: body.Name, Role: body.Role, AllNamespaces: body.AllNamespaces,
		Namespaces: body.Namespaces}, body.Password)
	target := body.Name
	if !accounts.ValidName(target) {
		target = ""
	}
	s.auditAccount(r, "account create", target, err, map[string]any{"role": body.Role, "allNamespaces": body.AllNamespaces, "namespaces": body.Namespaces})
	if s.accountProblem(w, r, err) {
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

func (s *server) updateAccount(w http.ResponseWriter, r *http.Request) {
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
	var c accounts.Change
	if !readJSON(w, r, maxAccountBody, &c) {
		return
	}
	a, err := s.cfg.Accounts.Update(r.Context(), name, c)
	s.auditAccount(r, "account update", name, err, map[string]any{"change": c})
	if s.accountProblem(w, r, err) {
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *server) resetPassword(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdmin(w, r) {
		return
	}
	// The name first, as on the other /accounts/{name} operations: one that
	// can be no account is answered before anything is recorded of it.
	name := r.PathValue("name")
	if !accounts.ValidName(name) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	if !s.freshlyProven(w, r) || !s.passwordRulesKnown(w, r) {
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, maxAccountBody, &body) {
		return
	}
	err := s.cfg.Accounts.ResetPassword(r.Context(), name, body.Password)
	s.auditAccount(r, "account password reset", name, err, nil)
	if s.accountProblem(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) deleteAccount(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdmin(w, r) {
		return
	}
	name := r.PathValue("name")
	if !accounts.ValidName(name) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	// The store keeps one administrator of every namespace at least, not the
	// caller's own: an administrator deleting itself would lose the session
	// it is acting in, by a click meant for another row.
	if a, _ := accountOf(r); a.Name == name {
		problem(w, r, http.StatusConflict, "an account cannot delete itself")
		return
	}
	if !s.freshlyProven(w, r) {
		return
	}
	err := s.cfg.Accounts.Delete(r.Context(), name)
	s.auditAccount(r, "account delete", name, err, nil)
	if s.accountProblem(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// accountErrorText is what a record says of a store's error: its own words
// for the errors it names, a word for any other. A database's error can name
// its host, user and database, and the record is read back through the API.
func accountErrorText(err error) string {
	for _, known := range []error{accounts.ErrNotFound, accounts.ErrExists, accounts.ErrLastAdmin, accounts.ErrReadOnly,
		accounts.ErrInvalid, accounts.ErrWeakPassword, accounts.ErrUnavailable, accounts.ErrBusy} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "the account database failed"
}
