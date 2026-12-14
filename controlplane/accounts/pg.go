package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PG keeps accounts in PostgreSQL, in the schema of the role it connects
// as (mxwaf_ui), which the event store's roles cannot read.
type PG struct {
	pool *pgxpool.Pool
	// login is sign-in's own pool: a flood of sign-ins waits for its
	// connections, never for those that sessions are checked with.
	login *pgxpool.Pool
	// audit is the audit log's queries', auditWrite its copy's writes and
	// deletes: neither waits for the sessions', and queries cannot take the
	// connection the writes need.
	audit, auditWrite *pgxpool.Pool
	now               func() time.Time
	keys              keyCache
	salt              saltCache
	swept             sweepClock
}

const schema = `
CREATE TABLE IF NOT EXISTS accounts (
	name           text PRIMARY KEY,
	password_hash  text NOT NULL,
	role           text NOT NULL CHECK (role IN ('admin', 'viewer')),
	all_namespaces boolean NOT NULL DEFAULT false,
	namespaces     text[] NOT NULL DEFAULT '{}',
	disabled       boolean NOT NULL DEFAULT false,
	must_change    boolean NOT NULL DEFAULT true,
	failures       integer NOT NULL DEFAULT 0,
	last_failure   timestamptz,
	created        timestamptz NOT NULL,
	updated        timestamptz NOT NULL
);
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS last_failure timestamptz;
CREATE TABLE IF NOT EXISTS sessions (
	id        bytea PRIMARY KEY,
	account   text NOT NULL REFERENCES accounts (name) ON DELETE CASCADE,
	created   timestamptz NOT NULL,
	last_seen timestamptz NOT NULL,
	expires   timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_account ON sessions (account, created);
-- Failures per account and source: a source that guesses locks itself out
-- of that account, never the account for everyone.
CREATE TABLE IF NOT EXISTS login_failures (
	account      text NOT NULL REFERENCES accounts (name) ON DELETE CASCADE,
	source       text NOT NULL,
	tries        integer NOT NULL,
	locked_until timestamptz,
	updated      timestamptz NOT NULL,
	PRIMARY KEY (account, source)
);
-- Tries counted before anything is checked, for the challenge after
-- failures: per source, whatever name it tries, and per name, keyed by its
-- HMAC under login_salt so that names with no account are counted alike
-- without being kept as typed. Both are forgotten failureMemory after
-- their last try.
CREATE TABLE IF NOT EXISTS login_sources (
	source  text PRIMARY KEY,
	tries   integer NOT NULL,
	updated timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS login_sources_updated ON login_sources (updated);
CREATE TABLE IF NOT EXISTS login_names (
	key     bytea PRIMARY KEY,
	tries   integer NOT NULL,
	updated timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS login_names_updated ON login_names (updated);
CREATE TABLE IF NOT EXISTS login_salt (
	id   integer PRIMARY KEY CHECK (id = 1),
	salt bytea NOT NULL
);
-- The keys sign-in challenges are signed with, and the ids of solved ones
-- until they expire, so that none is used twice on any replica.
CREATE TABLE IF NOT EXISTS login_keys (
	kid     text PRIMARY KEY,
	secret  bytea NOT NULL,
	created timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS login_challenges_used (
	id      text PRIMARY KEY,
	expires timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS login_challenges_used_expires ON login_challenges_used (expires);
-- The management API's audit records, as written to its standard output,
-- for the UI to read back (audit.go). Added after the first release.
CREATE TABLE IF NOT EXISTS audit_log (
	id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	time      timestamptz NOT NULL,
	event     text NOT NULL,
	actor     text NOT NULL DEFAULT '',
	target    text NOT NULL DEFAULT '',
	source    text NOT NULL DEFAULT '',
	operation text NOT NULL DEFAULT '',
	resource  text NOT NULL DEFAULT '',
	namespace text NOT NULL DEFAULT '',
	name      text NOT NULL DEFAULT '',
	result    text NOT NULL,
	status    integer,
	relaxes   boolean NOT NULL DEFAULT false,
	request   text NOT NULL DEFAULT '',
	record    text NOT NULL
);
-- Added after the table was first made: a table from before has none.
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS target text NOT NULL DEFAULT '';
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS class text NOT NULL DEFAULT 'normal';
CREATE INDEX IF NOT EXISTS audit_log_time ON audit_log (time DESC, id DESC);
CREATE INDEX IF NOT EXISTS audit_log_class ON audit_log (class, id);
`

// migrateLock is the advisory lock replicas take to create the tables, so
// that two starting at once do not race.
const migrateLock = 0x6d78756961636374

// Open connects with cfg, which must already be checked (sslmode
// verify-full), and creates the tables if missing.
func Open(ctx context.Context, cfg *pgxpool.Config) (*PG, error) {
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "5000"
	cfg.ConnConfig.RuntimeParams["search_path"] = "mxwaf_ui"
	loginCfg, auditCfg, auditWriteCfg := cfg.Copy(), cfg.Copy(), cfg.Copy()
	cfg.MaxConns, loginCfg.MaxConns, auditCfg.MaxConns, auditWriteCfg.MaxConns = 4, 2, 2, 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("connecting to the account database failed")
	}
	login, err := pgxpool.NewWithConfig(ctx, loginCfg)
	if err != nil {
		pool.Close()
		return nil, errors.New("connecting to the account database failed")
	}
	audit, err := pgxpool.NewWithConfig(ctx, auditCfg)
	if err != nil {
		pool.Close()
		login.Close()
		return nil, errors.New("connecting to the account database failed")
	}
	auditWrite, err := pgxpool.NewWithConfig(ctx, auditWriteCfg)
	if err != nil {
		pool.Close()
		login.Close()
		audit.Close()
		return nil, errors.New("connecting to the account database failed")
	}
	p := &PG{pool: pool, login: login, audit: audit, auditWrite: auditWrite, now: time.Now}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(migrateLock)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
	if err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Close ends the connections.
func (p *PG) Close() {
	p.pool.Close()
	p.login.Close()
	p.audit.Close()
	p.auditWrite.Close()
}

// ErrEmptied is an account table found empty after accounts had been made:
// someone emptied it, perhaps to have the first administrator made again
// with a password they know.
var ErrEmptied = errors.New("the account table is empty, but accounts were made before: the first administrator is not made again")

// Bootstrap creates the first administrator, named admin, with a password
// that must be changed at the first sign-in, when there is no account at
// all. initialised says accounts were made before, as recorded outside the
// database; then an empty table is ErrEmptied, not a first start. It says
// whether it made one.
func (p *PG) Bootstrap(ctx context.Context, password string, initialised bool) (bool, error) {
	if _, err := CheckFirstPassword(password); err != nil {
		return false, err
	}
	hash, err := hashPassword(ctx, password)
	if err != nil {
		return false, err
	}
	created := false
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(migrateLock)); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM accounts").Scan(&n); err != nil || n > 0 {
			return err
		}
		if initialised {
			return ErrEmptied
		}
		now := p.now()
		_, err := tx.Exec(ctx, `INSERT INTO accounts (name, password_hash, role, all_namespaces, must_change, created, updated)
			VALUES ('admin', $1, 'admin', true, true, $2, $2)`, hash, now)
		created = err == nil
		return err
	})
	return created, err
}

// HasAccounts says whether there is any account.
func (p *PG) HasAccounts(ctx context.Context) (bool, error) {
	var any bool
	err := p.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM accounts)").Scan(&any)
	return any, err
}

const accountColumns = `name, role, all_namespaces, namespaces, disabled, must_change, created, updated`

func scanAccount(row pgx.Row, extra ...any) (Account, error) {
	var a Account
	var role string
	err := row.Scan(append([]any{&a.Name, &role, &a.AllNamespaces, &a.Namespaces, &a.Disabled, &a.MustChangePassword, &a.Created, &a.Updated}, extra...)...)
	a.Role = Role(role)
	if a.Namespaces == nil {
		a.Namespaces = []string{}
	}
	return a, err
}

// accountDelay slows sign-ins to an account after failures in a row from
// anywhere: it never refuses, so nobody can lock an account for others,
// but guessing from many sources gets slower.
func accountDelay(failures int) time.Duration {
	if failures < 5 {
		return 0
	}
	return min(250*time.Millisecond<<min(failures-5, 10), maxAccountDelay)
}

const maxAccountDelay = 5 * time.Second

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// claim takes one try for the account from the source before the password
// is checked, so that tries running at once each count. It says whether
// the try may go on: false while that source is locked out of the account,
// or when this try is past the limit, which locks it.
func (p *PG) claim(ctx context.Context, name, source string, now time.Time) (bool, error) {
	var tries int
	err := p.login.QueryRow(ctx, `INSERT INTO login_failures AS f (account, source, tries, updated) VALUES ($1, $2, 1, $3)
		ON CONFLICT (account, source) DO UPDATE SET
			tries = CASE WHEN f.locked_until IS NOT NULL THEN 1 ELSE f.tries + 1 END,
			locked_until = NULL, updated = $3
		WHERE f.locked_until IS NULL OR f.locked_until <= $3
		RETURNING tries`, name, source, now).Scan(&tries)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if tries > maxFailures {
		return false, p.lock(ctx, name, source, now)
	}
	return true, nil
}

// beforeNewHash lets a test make the new password's hash wait.
var beforeNewHash = func() {}

// unclaim gives back a try that was turned away before its password was
// checked: being busy is not a failure.
func (p *PG) unclaim(name, source string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = p.login.Exec(ctx, "UPDATE login_failures SET tries = tries - 1 WHERE account = $1 AND source = $2 AND tries > 0 AND locked_until IS NULL", name, source)
}

func (p *PG) lock(ctx context.Context, name, source string, now time.Time) error {
	_, err := p.login.Exec(ctx, `UPDATE login_failures SET locked_until = $3, updated = $4
		WHERE account = $1 AND source = $2 AND (locked_until IS NULL OR locked_until <= $4)`, name, source, now.Add(lockFor), now)
	return err
}

// failed records a wrong password: the account's count in a row, for the
// delay, and the lock when this try was the source's last.
func (p *PG) failed(_ context.Context, name, source string, now time.Time) (bool, error) {
	// Its own time, not the request's: a failure is recorded even when the
	// caller is gone or out of time, or ending the request would undo it.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := p.login.Exec(ctx, "UPDATE accounts SET failures = failures + 1, last_failure = $2 WHERE name = $1", name, now); err != nil {
		return false, err
	}
	var tries int
	err := p.login.QueryRow(ctx, "SELECT tries FROM login_failures WHERE account = $1 AND source = $2", name, source).Scan(&tries)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if tries >= maxFailures {
		return true, p.lock(ctx, name, source, now)
	}
	return false, nil
}

// cleared ends a source's count for the account, after a right password,
// unless it was locked meanwhile; the lock is kept, and so is its count.
func (p *PG) cleared(ctx context.Context, tx pgx.Tx, name, source string, now time.Time) (bool, error) {
	var locked *time.Time
	err := tx.QueryRow(ctx, "SELECT locked_until FROM login_failures WHERE account = $1 AND source = $2 FOR UPDATE", name, source).Scan(&locked)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if locked != nil && now.Before(*locked) {
		return false, nil
	}
	if _, err := tx.Exec(ctx, "DELETE FROM login_failures WHERE account = $1 AND source = $2", name, source); err != nil {
		return false, err
	}
	// The name's count of tries ends. The source only gets this try back:
	// a success is no failure, but signing into an account of one's own
	// must not clear the way to guess another's.
	if err := p.forgetName(ctx, tx, name); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, "UPDATE login_sources SET tries = tries - 1 WHERE source = $1 AND tries > 0", source); err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, "UPDATE accounts SET failures = 0, last_failure = NULL WHERE name = $1", name)
	return true, err
}

// Login implements Store.
func (p *PG) Login(ctx context.Context, name, password, source string) (Account, string, error) {
	if !ValidName(name) || len(password) > MaxPassword {
		if _, err := verifyPassword(ctx, dummyHash, password); errors.Is(err, ErrBusy) {
			return Account{}, "", err
		}
		return Account{}, "", &Refused{Reason: "unknown"}
	}
	var hash string
	var failures int
	a, err := scanAccount(p.login.QueryRow(ctx, "SELECT "+accountColumns+", password_hash, failures FROM accounts WHERE name = $1", name),
		&hash, &failures)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := verifyPassword(ctx, dummyHash, password); errors.Is(err, ErrBusy) {
			return Account{}, "", err
		}
		return Account{}, "", &Refused{Reason: "unknown"}
	}
	if err != nil {
		return Account{}, "", err
	}
	if err := sleepCtx(ctx, accountDelay(failures)); err != nil {
		return Account{}, "", err
	}
	// To the database's precision, so that what is written compares.
	now := p.now().Truncate(time.Microsecond)
	ok, err := p.claim(ctx, name, source, now)
	if err != nil {
		return Account{}, "", err
	}
	if !ok {
		// Checked anyway: the time taken is the same, and a lock does not
		// say what the password is.
		if _, err := verifyPassword(ctx, hash, password); errors.Is(err, ErrBusy) {
			return Account{}, "", err
		}
		return Account{}, "", &Refused{Reason: "locked"}
	}
	right, err := verifyPassword(ctx, hash, password)
	if err != nil && !errors.Is(err, errBadHash) {
		p.unclaim(name, source)
		return Account{}, "", err
	}
	if !right {
		locked, err := p.failed(ctx, name, source, now)
		if err != nil {
			return Account{}, "", err
		}
		return Account{}, "", &Refused{Reason: "password", Locked: locked}
	}
	if a.Disabled {
		return Account{}, "", &Refused{Reason: "disabled"}
	}
	var id string
	err = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		ok, err := p.cleared(ctx, tx, name, source, now)
		if err != nil {
			return err
		}
		if !ok {
			return &Refused{Reason: "locked"}
		}
		id, err = p.newSession(ctx, tx, name, now)
		return err
	})
	var refused *Refused
	if err != nil && !errors.As(err, &refused) {
		// The password was right: running out of time is not a failure.
		p.unclaim(name, source)
	}
	if err != nil {
		return Account{}, "", err
	}
	return a, id, nil
}

// Unlock ends every source's lock on the account and its count in a row:
// the way back in when only the administrator was locked, run from outside
// the UI (mxwaf-controlplane accounts unlock).
func (p *PG) Unlock(ctx context.Context, name string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE accounts SET failures = 0, last_failure = NULL WHERE name = $1", name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if _, err = tx.Exec(ctx, "DELETE FROM login_failures WHERE account = $1", name); err != nil {
			return err
		}
		if err := p.forgetName(ctx, tx, name); err != nil {
			return err
		}
		// The way back in when challenges cannot be made: the sources'
		// counts go too, for there is no telling which the administrator
		// comes from.
		_, err = tx.Exec(ctx, "DELETE FROM login_sources")
		return err
	})
}

// newSession adds a session, dropping the account's oldest past the limit
// and everybody's expired ones.
func (p *PG) newSession(ctx context.Context, tx pgx.Tx, name string, now time.Time) (string, error) {
	id, sum, err := newSessionID()
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE expires <= $1 OR last_seen <= $2", now, now.Add(-IdleTimeout)); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM login_failures WHERE updated <= $1 AND (locked_until IS NULL OR locked_until <= $2)",
		now.Add(-failureMemory), now); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sessions (id, account, created, last_seen, expires) VALUES ($1, $2, $3, $3, $4)`,
		sum, name, now, now.Add(AbsoluteTimeout)); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE account = $1 AND id NOT IN
		(SELECT id FROM sessions WHERE account = $1 ORDER BY created DESC LIMIT $2)`, name, maxSessions)
	return id, err
}

// Session implements Store.
func (p *PG) Session(ctx context.Context, id string) (Account, error) {
	if len(id) != sessionIDLen {
		return Account{}, ErrNoSession
	}
	var lastSeen, expires time.Time
	a, err := scanAccount(p.pool.QueryRow(ctx, `SELECT a.name, a.role, a.all_namespaces, a.namespaces, a.disabled, a.must_change, a.created, a.updated,
			s.last_seen, s.expires FROM sessions s JOIN accounts a ON a.name = s.account WHERE s.id = $1`, digest(id)), &lastSeen, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNoSession
	}
	if err != nil {
		return Account{}, err
	}
	now := p.now()
	if !now.Before(expires) || now.Sub(lastSeen) >= IdleTimeout || a.Disabled {
		_, _ = p.pool.Exec(ctx, "DELETE FROM sessions WHERE id = $1", digest(id))
		return Account{}, ErrNoSession
	}
	if now.Sub(lastSeen) >= touchEvery {
		if _, err := p.pool.Exec(ctx, "UPDATE sessions SET last_seen = $2 WHERE id = $1", digest(id), now); err != nil {
			return Account{}, err
		}
	}
	return a, nil
}

// Logout implements Store.
func (p *PG) Logout(ctx context.Context, id string) error {
	_, err := p.pool.Exec(ctx, "DELETE FROM sessions WHERE id = $1", digest(id))
	return err
}

// ChangePassword implements Store. A wrong current password counts as a
// failed sign-in from the source, lock included: a stolen session must not
// be a way to guess the password.
func (p *PG) ChangePassword(ctx context.Context, id, current, next, source string) (string, error) {
	a, err := p.Session(ctx, id)
	if err != nil {
		return "", err
	}
	if err := CheckPassword(a.Name, next); err != nil {
		return "", err
	}
	if current == next {
		return "", ErrWeakPassword
	}
	var hash string
	if err := p.login.QueryRow(ctx, "SELECT password_hash FROM accounts WHERE name = $1", a.Name).Scan(&hash); err != nil {
		return "", err
	}
	now := p.now().Truncate(time.Microsecond)
	ok, err := p.claim(ctx, a.Name, source, now)
	if err != nil {
		return "", err
	}
	if !ok {
		if _, err := verifyPassword(ctx, hash, current); errors.Is(err, ErrBusy) {
			return "", err
		}
		return "", &Refused{Reason: "locked"}
	}
	if right, err := verifyPassword(ctx, hash, current); !right {
		if err != nil && !errors.Is(err, errBadHash) {
			p.unclaim(a.Name, source)
			return "", err
		}
		locked, err := p.failed(ctx, a.Name, source, now)
		if err != nil {
			return "", err
		}
		return "", &Refused{Reason: "password", Locked: locked}
	}
	// The current password was right: the try is cleared before the new
	// hash, so that being busy or out of time from here counts as nothing.
	err = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		ok, err := p.cleared(ctx, tx, a.Name, source, now)
		if err != nil {
			return err
		}
		if !ok {
			return &Refused{Reason: "locked"}
		}
		return nil
	})
	var refused *Refused
	if err != nil && !errors.As(err, &refused) {
		p.unclaim(a.Name, source)
	}
	if err != nil {
		return "", err
	}
	beforeNewHash()
	newHash, err := hashPassword(ctx, next)
	if err != nil {
		return "", err
	}
	var newID string
	err = pgx.BeginFunc(ctx, p.login, func(tx pgx.Tx) error {
		// Only over the hash checked: a change made meanwhile, elsewhere,
		// ended this session.
		tag, err := tx.Exec(ctx, "UPDATE accounts SET password_hash = $3, must_change = false, updated = $4 WHERE name = $1 AND password_hash = $2",
			a.Name, hash, newHash, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoSession
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1", a.Name); err != nil {
			return err
		}
		newID, err = p.newSession(ctx, tx, a.Name, now)
		return err
	})
	return newID, err
}

// List implements Store.
func (p *PG) List(ctx context.Context) ([]Account, error) {
	rows, err := p.pool.Query(ctx, "SELECT "+accountColumns+" FROM accounts ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// admins changes accounts under a table lock, and refuses the change when
// it leaves no enabled administrator of all namespaces.
func (p *PG) admins(ctx context.Context, f func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		if err := f(tx); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM accounts WHERE role = 'admin' AND all_namespaces AND NOT disabled").Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrLastAdmin
		}
		return nil
	})
}

// Create implements Store. The password must be changed at the first
// sign-in: whoever set it knows it.
func (p *PG) Create(ctx context.Context, a Account, password string) (Account, error) {
	normalise(&a)
	if err := validate(a); err != nil {
		return Account{}, err
	}
	if err := CheckPassword(a.Name, password); err != nil {
		return Account{}, err
	}
	hash, err := hashPassword(ctx, password)
	if err != nil {
		return Account{}, err
	}
	now := p.now()
	a.Disabled, a.MustChangePassword, a.Created, a.Updated = false, true, now, now
	_, err = p.pool.Exec(ctx, `INSERT INTO accounts (name, password_hash, role, all_namespaces, namespaces, must_change, created, updated)
		VALUES ($1, $2, $3, $4, $5, true, $6, $6)`, a.Name, hash, string(a.Role), a.AllNamespaces, a.Namespaces, now)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return Account{}, ErrExists
	}
	return a, err
}

// Update implements Store. A change of role, namespaces or state ends the
// account's sessions: they were opened with what it could do before.
func (p *PG) Update(ctx context.Context, name string, c Change) (Account, error) {
	var out Account
	err := p.admins(ctx, func(tx pgx.Tx) error {
		a, err := scanAccount(tx.QueryRow(ctx, "SELECT "+accountColumns+" FROM accounts WHERE name = $1 FOR UPDATE", name))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if c.Role != nil {
			a.Role = *c.Role
		}
		if c.AllNamespaces != nil {
			a.AllNamespaces = *c.AllNamespaces
		}
		if c.Namespaces != nil {
			a.Namespaces = *c.Namespaces
		}
		if c.Disabled != nil {
			a.Disabled = *c.Disabled
		}
		normalise(&a)
		if err := validate(a); err != nil {
			return err
		}
		a.Updated = p.now()
		if _, err := tx.Exec(ctx, `UPDATE accounts SET role = $2, all_namespaces = $3, namespaces = $4, disabled = $5, updated = $6 WHERE name = $1`,
			name, string(a.Role), a.AllNamespaces, a.Namespaces, a.Disabled, a.Updated); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1", name); err != nil {
			return err
		}
		out = a
		return nil
	})
	return out, err
}

// ResetPassword implements Store.
func (p *PG) ResetPassword(ctx context.Context, name, password string) error {
	if err := CheckPassword(name, password); err != nil {
		return err
	}
	hash, err := hashPassword(ctx, password)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE accounts SET password_hash = $2, must_change = true, failures = 0, last_failure = NULL, updated = $3
			WHERE name = $1`, name, hash, p.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM login_failures WHERE account = $1", name); err != nil {
			return err
		}
		if err := p.forgetName(ctx, tx, name); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM sessions WHERE account = $1", name)
		return err
	})
}

// Delete implements Store; the account's sessions go with it.
func (p *PG) Delete(ctx context.Context, name string) error {
	return p.admins(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM accounts WHERE name = $1", name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}
