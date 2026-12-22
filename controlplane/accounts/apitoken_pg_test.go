package accounts

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPGTokens(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	now := time.Now()
	p.now = func() time.Time { return now }
	if _, err := p.Bootstrap(ctx, "a first password, generated", false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(ctx, Account{Name: "watcher", Role: Viewer, AllNamespaces: true}, "another long password here"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.CreateToken(ctx, "x", TokenRead, "watcher", DefaultTokenLife); !errors.Is(err, ErrNotFound) {
		t.Errorf("a viewer makes a token: %v", err)
	}
	if _, _, err := p.CreateToken(ctx, "x", TokenRead, "nobody", DefaultTokenLife); !errors.Is(err, ErrNotFound) {
		t.Errorf("no account makes a token: %v", err)
	}
	for _, c := range []struct {
		name, access string
		life         time.Duration
	}{{"Bad Name", TokenRead, time.Hour}, {"x", "admin", time.Hour}, {"x", TokenRead, time.Minute}, {"x", TokenRead, 400 * 24 * time.Hour}} {
		if _, _, err := p.CreateToken(ctx, c.name, c.access, "admin", c.life); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	tok, secret, err := p.CreateToken(ctx, "ci", TokenWrite, "admin", 2*time.Hour)
	if err != nil || !LooksLikeToken(secret) || !strings.HasPrefix(secret, tok.Hint) || len(tok.Hint) != len(TokenPrefix)+4 {
		t.Fatalf("made: %+v %v", tok, err)
	}
	var hash []byte
	if err := p.pool.QueryRow(ctx, "SELECT hash FROM api_tokens WHERE id = $1", tok.ID).Scan(&hash); err != nil || len(hash) != 32 || strings.Contains(string(hash), secret[len(TokenPrefix):]) {
		t.Fatalf("stored: %x %v", hash, err)
	}
	got, err := p.TokenAuth(ctx, secret)
	if err != nil || got.ID != tok.ID || got.Access != TokenWrite || got.LastUsed == nil {
		t.Fatalf("auth: %+v %v", got, err)
	}
	if _, err := p.TokenAuth(ctx, secret[:len(secret)-1]+"x"); !errors.Is(err, ErrNoToken) {
		t.Errorf("another secret: %v", err)
	}
	// The maker loses its rights: its tokens go, whatever their access, and
	// do not come back with them (review H-1, L-1).
	if _, err := p.Create(ctx, Account{Name: "second", Role: Admin, AllNamespaces: true}, "a third long password here"); err != nil {
		t.Fatal(err)
	}
	viewer, admin, off, on, some := Viewer, Admin, true, false, false
	for _, c := range []struct {
		name   string
		change Change
	}{{"demoted", Change{Role: &viewer}}, {"disabled", Change{Disabled: &off}}, {"one namespace", Change{AllNamespaces: &some, Namespaces: &[]string{"shop"}}}} {
		_, ws, err := p.CreateToken(ctx, "w", TokenWrite, "admin", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, rs, err := p.CreateToken(ctx, "r", TokenRead, "admin", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Update(ctx, "admin", c.change); err != nil {
			t.Fatal(err)
		}
		all := true
		if _, err := p.Update(ctx, "admin", Change{Role: &admin, Disabled: &on, AllNamespaces: &all}); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{ws, rs} {
			if _, err := p.TokenAuth(ctx, s); !errors.Is(err, ErrNoToken) {
				t.Errorf("maker %s, then restored: %v", c.name, err)
			}
		}
	}
	// The first token went with the first demotion.
	if _, err := p.TokenAuth(ctx, secret); !errors.Is(err, ErrNoToken) {
		t.Errorf("maker demoted: %v", err)
	}
	// A change that keeps an administrator of all namespaces keeps them.
	tok, secret, err = p.CreateToken(ctx, "ci", TokenWrite, "admin", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Update(ctx, "admin", Change{Namespaces: &[]string{"shop"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.TokenAuth(ctx, secret); err != nil {
		t.Errorf("maker unchanged: %v", err)
	}
	// Expired, then revoked.
	now = now.Add(2 * time.Hour)
	if _, err := p.TokenAuth(ctx, secret); !errors.Is(err, ErrNoToken) {
		t.Errorf("expired: %v", err)
	}
	if live, expired, err := p.ListTokens(ctx); err != nil || len(live) != 0 || len(expired) != 1 || !expired[0].Expired(now) {
		t.Errorf("listed: %+v %+v %v", live, expired, err)
	}
	if _, err := p.RevokeToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.RevokeToken(ctx, tok.ID); !errors.Is(err, ErrNoToken) {
		t.Errorf("twice: %v", err)
	}
	// At most MaxTokens, even made at once.
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for range MaxTokens + 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := p.CreateToken(ctx, "many", TokenRead, "second", time.Hour); err == nil {
				mu.Lock()
				made++
				mu.Unlock()
			} else if !errors.Is(err, ErrTooManyTokens) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if made != MaxTokens {
		t.Errorf("made %d", made)
	}
}

// Review H-1: a deleted maker's tokens are deleted with it, and an account
// made again under its name, whatever its role, gets none of them.
func TestPGTokensGoWithTheirMaker(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	if _, err := p.Bootstrap(ctx, "a first password, generated", false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(ctx, Account{Name: "alice", Role: Admin, AllNamespaces: true}, "another long password here"); err != nil {
		t.Fatal(err)
	}
	_, wsecret, err := p.CreateToken(ctx, "alice-ci", TokenWrite, "alice", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, rsecret, err := p.CreateToken(ctx, "alice-ro", TokenRead, "alice", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.CreateToken(ctx, "admin-ci", TokenRead, "admin", 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM api_tokens WHERE created_by = 'alice'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left for alice: %d %v", n, err)
	}
	if live, _, err := p.ListTokens(ctx); err != nil || len(live) != 1 || live[0].CreatedBy != "admin" {
		t.Errorf("listed after the delete: %+v %v", live, err)
	}
	if _, err := p.Create(ctx, Account{Name: "alice", Role: Viewer, AllNamespaces: true}, "a third long password here"); err != nil {
		t.Fatal(err)
	}
	if got, err := p.TokenAuth(ctx, rsecret); err == nil {
		t.Errorf("read token back with a viewer of that name: %+v", got)
	}
	admin := Admin
	if _, err := p.Update(ctx, "alice", Change{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{wsecret, rsecret} {
		if got, err := p.TokenAuth(ctx, s); err == nil {
			t.Errorf("token back with an administrator of that name: %+v", got)
		}
	}
	// Left by a version that kept them: a token of a viewer is not taken,
	// and the next start deletes it.
	if _, err := p.pool.Exec(ctx, `INSERT INTO api_tokens (id, name, hint, hash, access, created_by, created, expires)
		VALUES ('00000000000000aa', 'old', 'mxwt_', $1, 'read', 'watcher', now(), now() + interval '1 day')`, tokenHash(TokenPrefix+strings.Repeat("Q", 43))); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Create(ctx, Account{Name: "watcher", Role: Viewer, AllNamespaces: true}, "a fourth long password here"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.TokenAuth(ctx, TokenPrefix+strings.Repeat("Q", 43)); !errors.Is(err, ErrNoToken) {
		t.Errorf("a viewer's token: %v", err)
	}
	if _, err := p.pool.Exec(ctx, tokenSchema); err != nil {
		t.Fatal(err)
	}
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM api_tokens WHERE created_by = 'watcher'").Scan(&n); err != nil || n != 0 {
		t.Errorf("left at start: %d %v", n, err)
	}
}

// Review M-2: every token in effect is listed, however many expired ones
// were made since; the expired ones apart, the latest few.
func TestPGTokensListedInEffect(t *testing.T) {
	p := testPG(t)
	ctx := context.Background()
	now := time.Now()
	p.now = func() time.Time { return now }
	if _, err := p.Bootstrap(ctx, "a first password, generated", false); err != nil {
		t.Fatal(err)
	}
	long, _, err := p.CreateToken(ctx, "persist", TokenWrite, "admin", 300*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for range 210 {
		now = now.Add(time.Minute)
		if _, _, err := p.CreateToken(ctx, "short", TokenRead, "admin", time.Hour); err != nil {
			t.Fatal(err)
		}
		now = now.Add(2 * time.Hour)
	}
	live, expired, err := p.ListTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0].ID != long.ID {
		t.Errorf("in effect: %+v", live)
	}
	if len(expired) != MaxExpiredListed {
		t.Fatalf("expired listed: %d", len(expired))
	}
	for i, x := range expired {
		if !x.Expired(now) || i > 0 && x.Expires.After(expired[i-1].Expires) {
			t.Errorf("expired %d: %+v", i, x)
		}
	}
}
