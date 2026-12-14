package accounts

import (
	"context"
	"crypto/subtle"
	"sync"
	"time"
)

// Single is one read-only account whose password is checked by a function,
// with sessions in memory: file mode, where the password is the API's
// static token and there is no database. Sessions end with the process.
type Single struct {
	name  string
	check func(ctx context.Context, password string) bool
	now   func() time.Time

	mu       sync.Mutex
	sessions map[string]singleSession
}

type singleSession struct {
	created, lastSeen time.Time
}

// maxSingleSessions bounds the sessions kept; the oldest goes first.
const maxSingleSessions = 64

// NewSingle makes the account name, signed into with whatever check
// accepts.
func NewSingle(name string, check func(ctx context.Context, password string) bool) *Single {
	return &Single{name: name, check: check, now: time.Now, sessions: map[string]singleSession{}}
}

func (s *Single) account() Account {
	return Account{Name: s.name, Role: Viewer, AllNamespaces: true, Namespaces: []string{}}
}

// Login implements Store.
func (s *Single) Login(ctx context.Context, name, password, _ string) (Account, string, error) {
	// The check runs whatever the name, so that the time taken says nothing.
	ok := s.check(ctx, password)
	if subtle.ConstantTimeCompare([]byte(name), []byte(s.name)) != 1 {
		return Account{}, "", &Refused{Reason: "unknown"}
	}
	if !ok {
		return Account{}, "", &Refused{Reason: "password"}
	}
	id, sum, err := newSessionID()
	if err != nil {
		return Account{}, "", err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if s.expired(v, now) {
			delete(s.sessions, k)
		}
	}
	for len(s.sessions) >= maxSingleSessions {
		var oldest string
		var at time.Time
		for k, v := range s.sessions {
			if oldest == "" || v.created.Before(at) {
				oldest, at = k, v.created
			}
		}
		delete(s.sessions, oldest)
	}
	s.sessions[string(sum)] = singleSession{created: now, lastSeen: now}
	return s.account(), id, nil
}

func (s *Single) expired(v singleSession, now time.Time) bool {
	return !now.Before(v.created.Add(AbsoluteTimeout)) || now.Sub(v.lastSeen) >= IdleTimeout
}

// Session implements Store.
func (s *Single) Session(_ context.Context, id string) (Account, error) {
	if len(id) != sessionIDLen {
		return Account{}, ErrNoSession
	}
	key := string(digest(id))
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[key]
	if !ok {
		return Account{}, ErrNoSession
	}
	if s.expired(v, now) {
		delete(s.sessions, key)
		return Account{}, ErrNoSession
	}
	v.lastSeen = now
	s.sessions[key] = v
	return s.account(), nil
}

// Logout implements Store.
func (s *Single) Logout(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, string(digest(id)))
	return nil
}

// ChangePassword implements Store: the password is the token file's.
func (s *Single) ChangePassword(context.Context, string, string, string, string) (string, error) {
	return "", ErrReadOnly
}

// List implements Store.
func (s *Single) List(context.Context) ([]Account, error) { return []Account{s.account()}, nil }

// Create implements Store.
func (s *Single) Create(context.Context, Account, string) (Account, error) {
	return Account{}, ErrReadOnly
}

// Update implements Store.
func (s *Single) Update(context.Context, string, Change) (Account, error) {
	return Account{}, ErrReadOnly
}

// ResetPassword implements Store.
func (s *Single) ResetPassword(context.Context, string, string) error { return ErrReadOnly }

// Delete implements Store.
func (s *Single) Delete(context.Context, string) error { return ErrReadOnly }
