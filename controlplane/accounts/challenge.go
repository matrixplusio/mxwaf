package accounts

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ChallengeKey signs the proof-of-work challenges of sign-ins. It is the
// control plane's own, never the visitors' challenge key: a visitor's
// solved challenge is no sign-in's, and the reverse.
type ChallengeKey struct {
	ID     string
	Secret []byte
}

// Challenges is what a store offers for challenging sign-ins after
// failures (docs/design/ui-accounts.md, "Challenge after failures"). A store
// without it, the single account of file mode, challenges nobody.
type Challenges interface {
	// Reserve counts this try, before anything is checked, for the account
	// (when there is one) and for the source, atomically, and returns the
	// larger count, this try included. Counts end when the account signs
	// in. Tries at once each get their own number, so that no more than
	// the free ones go unchallenged however many arrive together.
	Reserve(ctx context.Context, name, source string) (int, error)
	// Release gives back a try that was turned away before its password
	// was looked at: not answered, or the store busy.
	Release(name, source string)
	// ChallengeKeys returns the signing keys, the current one first.
	ChallengeKeys(ctx context.Context) ([]ChallengeKey, error)
	// SpendChallenge records a solved challenge's id until it expires. It
	// says false when the id was spent before: a second use is a replay.
	SpendChallenge(ctx context.Context, id string, expires time.Time) (bool, error)
}

// ErrNoChallenges is a store, or a store not yet there, that cannot tell.
var ErrNoChallenges = errors.New("the store does not challenge sign-ins")

// Keys are made every keyEvery and the two newest kept: a challenge lives
// minutes, so the one before is only needed across the change.
const (
	keyEvery      = 24 * time.Hour
	keysKept      = 2
	keyCacheFor   = time.Minute
	loginKeyLock  = 0x6d78756963686b79
	challengeKids = 12
)

func newChallengeKey() (ChallengeKey, error) {
	var id [challengeKids * 3 / 4]byte
	var secret [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return ChallengeKey{}, err
	}
	if _, err := rand.Read(secret[:]); err != nil {
		return ChallengeKey{}, err
	}
	return ChallengeKey{ID: base64.RawURLEncoding.EncodeToString(id[:]), Secret: secret[:]}, nil
}

// saltCache keeps the name salt once read.
type saltCache struct {
	mu    sync.Mutex
	value []byte
}

// sweepClock is when this replica last dropped forgotten counts.
type sweepClock = atomic.Int64

// keyCache keeps the keys a replica read, so that a sign-in does not read
// them each time.
type keyCache struct {
	mu   sync.Mutex
	keys []ChallengeKey
	at   time.Time
}

// querier is a pool or a transaction.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// nameKey is what a name's count of tries is kept under: its HMAC with the
// database's own salt, made once. A name with no account is counted as one
// with, and neither is kept as typed: a name may be a password typed into
// the wrong box.
func (p *PG) nameKey(ctx context.Context, q querier, name string) ([]byte, error) {
	p.salt.mu.Lock()
	defer p.salt.mu.Unlock()
	if p.salt.value == nil {
		var fresh [32]byte
		if _, err := rand.Read(fresh[:]); err != nil {
			return nil, err
		}
		if _, err := q.Exec(ctx, "INSERT INTO login_salt (id, salt) VALUES (1, $1) ON CONFLICT (id) DO NOTHING", fresh[:]); err != nil {
			return nil, err
		}
		var salt []byte
		if err := q.QueryRow(ctx, "SELECT salt FROM login_salt WHERE id = 1").Scan(&salt); err != nil {
			return nil, err
		}
		if len(salt) != 32 {
			return nil, errors.New("the sign-in name salt is not 32 bytes")
		}
		p.salt.value = salt
	}
	m := hmac.New(sha256.New, p.salt.value)
	m.Write([]byte(name))
	return m.Sum(nil), nil
}

// forgetName ends a name's count of tries: it signed in, was unlocked or
// had its password reset.
func (p *PG) forgetName(ctx context.Context, q querier, name string) error {
	key, err := p.nameKey(ctx, q, name)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, "DELETE FROM login_names WHERE key = $1", key)
	return err
}

// sweepEvery bounds how often a replica drops forgotten counts. Between
// sweeps the tables grow by the tries let through, which the limits on
// sign-ins bound (all sources together, docs/design/ui-accounts.md).
const sweepEvery = time.Minute

// Reserve implements Challenges.
func (p *PG) Reserve(ctx context.Context, name, source string) (int, error) {
	now := p.now()
	key, err := p.nameKey(ctx, p.login, name)
	if err != nil {
		return 0, err
	}
	var byName, bySource int
	err = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		// Either count is forgotten failureMemory after its last try.
		err := tx.QueryRow(ctx, `INSERT INTO login_names AS n (key, tries, updated) VALUES ($1, 1, $2)
			ON CONFLICT (key) DO UPDATE SET
				tries = CASE WHEN n.updated < $3 THEN 1 ELSE n.tries + 1 END, updated = $2
			RETURNING tries`, key, now, now.Add(-failureMemory)).Scan(&byName)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO login_sources AS s (source, tries, updated) VALUES ($1, 1, $2)
			ON CONFLICT (source) DO UPDATE SET
				tries = CASE WHEN s.updated < $3 THEN 1 ELSE s.tries + 1 END, updated = $2
			RETURNING tries`, source, now, now.Add(-failureMemory)).Scan(&bySource)
	})
	if err != nil {
		return 0, err
	}
	p.sweep(now)
	return max(byName, bySource), nil
}

// sweep drops the counts forgotten anyway, at most once per sweepEvery.
func (p *PG) sweep(now time.Time) {
	last := p.swept.Load()
	if now.UnixNano()-last < int64(sweepEvery) || !p.swept.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	before := now.Add(-failureMemory)
	_, _ = p.login.Exec(ctx, "DELETE FROM login_names WHERE updated < $1", before)
	_, _ = p.login.Exec(ctx, "DELETE FROM login_sources WHERE updated < $1", before)
}

// Release implements Challenges. Its own time, as failed has: a release
// skipped because the request ended would leave the count high, not low.
func (p *PG) Release(name, source string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	key, err := p.nameKey(ctx, p.login, name)
	if err != nil {
		return
	}
	_ = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE login_names SET tries = tries - 1 WHERE key = $1 AND tries > 0", key); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE login_sources SET tries = tries - 1 WHERE source = $1 AND tries > 0", source)
		return err
	})
}

// ChallengeKeys implements Challenges. Keys live in the account database,
// which only the control plane reads: replicas share them, and whoever can
// write that table can already make accounts.
func (p *PG) ChallengeKeys(ctx context.Context) ([]ChallengeKey, error) {
	now := p.now()
	p.keys.mu.Lock()
	defer p.keys.mu.Unlock()
	if len(p.keys.keys) > 0 && now.Sub(p.keys.at) < keyCacheFor {
		return p.keys.keys, nil
	}
	var keys []ChallengeKey
	err := pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(loginKeyLock)); err != nil {
			return err
		}
		var newest time.Time
		var err error
		keys, newest, err = readChallengeKeys(ctx, tx)
		if err != nil {
			return err
		}
		if len(keys) > 0 && now.Sub(newest) < keyEvery {
			return nil
		}
		k, err := newChallengeKey()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO login_keys (kid, secret, created) VALUES ($1, $2, $3)", k.ID, k.Secret, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_keys WHERE kid NOT IN (SELECT kid FROM login_keys ORDER BY created DESC LIMIT $1)", keysKept); err != nil {
			return err
		}
		keys, _, err = readChallengeKeys(ctx, tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no sign-in challenge key")
	}
	p.keys.keys, p.keys.at = keys, now
	return keys, nil
}

func readChallengeKeys(ctx context.Context, tx pgx.Tx) ([]ChallengeKey, time.Time, error) {
	rows, err := tx.Query(ctx, "SELECT kid, secret, created FROM login_keys ORDER BY created DESC LIMIT $1", keysKept)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	var keys []ChallengeKey
	var newest time.Time
	for rows.Next() {
		var k ChallengeKey
		var created time.Time
		if err := rows.Scan(&k.ID, &k.Secret, &created); err != nil {
			return nil, time.Time{}, err
		}
		if len(k.Secret) != 32 {
			return nil, time.Time{}, errors.New("a sign-in challenge key is not 32 bytes")
		}
		if newest.IsZero() {
			newest = created
		}
		keys = append(keys, k)
	}
	return keys, newest, rows.Err()
}

// SpendChallenge implements Challenges. The table holds the ids of the
// challenges solved in the last minutes and no more: sign-ins are limited
// before a challenge is checked, and spent ids go once they expire.
func (p *PG) SpendChallenge(ctx context.Context, id string, expires time.Time) (bool, error) {
	if _, err := p.login.Exec(ctx, "DELETE FROM login_challenges_used WHERE expires < $1", p.now()); err != nil {
		return false, err
	}
	tag, err := p.login.Exec(ctx, "INSERT INTO login_challenges_used (id, expires) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING", id, expires)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (d *Deferred) challenges() (Challenges, error) {
	s, err := d.get()
	if err != nil {
		return nil, err
	}
	c, ok := s.(Challenges)
	if !ok {
		return nil, ErrNoChallenges
	}
	return c, nil
}

// Reserve implements Challenges.
func (d *Deferred) Reserve(ctx context.Context, name, source string) (int, error) {
	c, err := d.challenges()
	if err != nil {
		return 0, err
	}
	return c.Reserve(ctx, name, source)
}

// Release implements Challenges.
func (d *Deferred) Release(name, source string) {
	if c, err := d.challenges(); err == nil {
		c.Release(name, source)
	}
}

// ChallengeKeys implements Challenges.
func (d *Deferred) ChallengeKeys(ctx context.Context) ([]ChallengeKey, error) {
	c, err := d.challenges()
	if err != nil {
		return nil, err
	}
	return c.ChallengeKeys(ctx)
}

// SpendChallenge implements Challenges.
func (d *Deferred) SpendChallenge(ctx context.Context, id string, expires time.Time) (bool, error) {
	c, err := d.challenges()
	if err != nil {
		return false, err
	}
	return c.SpendChallenge(ctx, id, expires)
}
