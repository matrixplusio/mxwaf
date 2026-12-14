package accounts

import (
	"context"
	"errors"
	"sync/atomic"
)

// ErrUnavailable is any call before the store is there.
var ErrUnavailable = errors.New("the account database is not available yet")

// Deferred is a Store that arrives later: the database may come up after
// the control plane, which must not stop reconciling and serving xDS for
// it. Until Set, every call fails with ErrUnavailable, so nobody signs in
// and no session is accepted.
type Deferred struct {
	s atomic.Pointer[box]
}

type box struct{ Store }

// Set makes s the store; later calls go to it.
func (d *Deferred) Set(s Store) { d.s.Store(&box{s}) }

func (d *Deferred) get() (Store, error) {
	if b := d.s.Load(); b != nil {
		return b.Store, nil
	}
	return nil, ErrUnavailable
}

// Login implements Store.
func (d *Deferred) Login(ctx context.Context, name, password, source string) (Account, string, error) {
	s, err := d.get()
	if err != nil {
		return Account{}, "", err
	}
	return s.Login(ctx, name, password, source)
}

// Session implements Store.
func (d *Deferred) Session(ctx context.Context, id string) (Account, error) {
	s, err := d.get()
	if err != nil {
		return Account{}, err
	}
	return s.Session(ctx, id)
}

// Logout implements Store.
func (d *Deferred) Logout(ctx context.Context, id string) error {
	s, err := d.get()
	if err != nil {
		return err
	}
	return s.Logout(ctx, id)
}

// ChangePassword implements Store.
func (d *Deferred) ChangePassword(ctx context.Context, id, current, next, source string) (string, error) {
	s, err := d.get()
	if err != nil {
		return "", err
	}
	return s.ChangePassword(ctx, id, current, next, source)
}

// List implements Store.
func (d *Deferred) List(ctx context.Context) ([]Account, error) {
	s, err := d.get()
	if err != nil {
		return nil, err
	}
	return s.List(ctx)
}

// Create implements Store.
func (d *Deferred) Create(ctx context.Context, a Account, password string) (Account, error) {
	s, err := d.get()
	if err != nil {
		return Account{}, err
	}
	return s.Create(ctx, a, password)
}

// Update implements Store.
func (d *Deferred) Update(ctx context.Context, name string, c Change) (Account, error) {
	s, err := d.get()
	if err != nil {
		return Account{}, err
	}
	return s.Update(ctx, name, c)
}

// ResetPassword implements Store.
func (d *Deferred) ResetPassword(ctx context.Context, name, password string) error {
	s, err := d.get()
	if err != nil {
		return err
	}
	return s.ResetPassword(ctx, name, password)
}

// Delete implements Store.
func (d *Deferred) Delete(ctx context.Context, name string) error {
	s, err := d.get()
	if err != nil {
		return err
	}
	return s.Delete(ctx, name)
}
