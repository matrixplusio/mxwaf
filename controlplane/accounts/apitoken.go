package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// API tokens of a host (docs/design/host.md): made by administrator
// accounts for scripts, kept as their SHA-256 only (a token is 32 random
// bytes, so a fast hash is enough: there is nothing to guess), shown once.
// A token lasts while it is not expired, not revoked, and the account that
// made it is still an enabled administrator of all namespaces. Deleting,
// disabling or demoting that account deletes its tokens in the same
// transaction (review H-1, L-1): bound by the account's name, they would
// otherwise come back with an account made again under that name, or with
// the account enabled or promoted again.

// TokenPrefix starts every API token, so that a leaked one is recognised
// and that it is told apart from the static token file's.
const TokenPrefix = "mxwt_"

// Token access: read is what a viewer reads; write also changes the host's
// configuration file (sites, routes, lists), nothing else.
const (
	TokenRead  = "read"
	TokenWrite = "write"
)

// Bounds of tokens.
const (
	MinTokenLife     = time.Hour
	MaxTokenLife     = 366 * 24 * time.Hour
	DefaultTokenLife = 30 * 24 * time.Hour
	MaxTokens        = 50
	// tokenKeep is how long an expired token is still kept, MaxExpiredListed
	// how many of those are listed, the latest to expire first.
	tokenKeep        = 30 * 24 * time.Hour
	MaxExpiredListed = 20
	// tokenTouch bounds the writes a busy token makes to say it was used.
	tokenTouch = 5 * time.Minute
	tokenBytes = 32
)

// APIToken is a token as listed: never its secret or its hash.
type APIToken struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Hint      string     `json:"hint"`
	Access    string     `json:"access"`
	CreatedBy string     `json:"createdBy"`
	Created   time.Time  `json:"created"`
	Expires   time.Time  `json:"expires"`
	LastUsed  *time.Time `json:"lastUsed,omitempty"`
}

// Expired says the token no longer works.
func (t APIToken) Expired(now time.Time) bool { return !now.Before(t.Expires) }

// Tokens is what a store offers for API tokens: the account database's.
type Tokens interface {
	// CreateToken makes a token; the secret is returned this once.
	CreateToken(ctx context.Context, name, access, createdBy string, life time.Duration) (APIToken, string, error)
	// ListTokens gives every token in effect, and apart the latest to
	// have expired (at most MaxExpiredListed), so that expired ones never
	// push one that works out of sight (review M-2).
	ListTokens(ctx context.Context) (live, expired []APIToken, err error)
	// RevokeToken deletes a token; ErrNoToken when there is none.
	RevokeToken(ctx context.Context, id string) (APIToken, error)
	// TokenAuth gives the token a secret stands for, or ErrNoToken for
	// anything that is not a working token.
	TokenAuth(ctx context.Context, secret string) (APIToken, error)
}

var (
	// ErrNoToken is a secret or id that is not a working token.
	ErrNoToken = errors.New("no such API token")
	// ErrTooManyTokens is a creation past MaxTokens unexpired tokens.
	ErrTooManyTokens = errors.New("at most 50 API tokens may be in effect; revoke one first")
	// ErrTokenInvalid is a token request that does not pass the checks.
	ErrTokenInvalid = errors.New("a token needs a name of 1 to 63 lower-case letters, digits, '.', '_' or '-', access read or write, and a life of 1 hour to 366 days")
	// ErrNoTokens is a store without API tokens.
	ErrNoTokens = errors.New("API tokens need the account database")
)

// tokenMaker is the condition on the account that made a token, as SQL
// over accounts a.
const tokenMaker = "a.role = 'admin' AND a.all_namespaces AND NOT a.disabled"

var (
	tokenName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)
	tokenID     = regexp.MustCompile(`^[0-9a-f]{16}$`)
	tokenSecret = regexp.MustCompile(`^` + TokenPrefix + `[A-Za-z0-9_-]{43}$`)
)

// ValidTokenID says id is one a token could have, so that anything else is
// answered without a query.
func ValidTokenID(id string) bool { return tokenID.MatchString(id) }

// LooksLikeToken says secret has an API token's form.
func LooksLikeToken(secret string) bool { return tokenSecret.MatchString(secret) }

const tokenSchema = `
CREATE TABLE IF NOT EXISTS api_tokens (
	id         text PRIMARY KEY,
	name       text NOT NULL,
	hint       text NOT NULL,
	hash       bytea NOT NULL UNIQUE,
	access     text NOT NULL CHECK (access IN ('read', 'write')),
	created_by text NOT NULL,
	created    timestamptz NOT NULL,
	expires    timestamptz NOT NULL,
	last_used  timestamptz
);
CREATE INDEX IF NOT EXISTS api_tokens_created_by ON api_tokens (created_by);
-- Tokens whose maker is gone or no longer an enabled administrator of all
-- namespaces, left by a version that kept them: they must not come back.
DELETE FROM api_tokens t WHERE NOT EXISTS
	(SELECT 1 FROM accounts a WHERE a.name = t.created_by AND ` + tokenMaker + `);
`

// tokenLock serialises creations, so that two at once cannot pass
// MaxTokens together.
const tokenLock = 0x6d787774

func tokenHash(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// CreateToken implements Tokens.
func (p *PG) CreateToken(ctx context.Context, name, access, createdBy string, life time.Duration) (APIToken, string, error) {
	if !tokenName.MatchString(name) || (access != TokenRead && access != TokenWrite) || life < MinTokenLife || life > MaxTokenLife {
		return APIToken{}, "", ErrTokenInvalid
	}
	raw := make([]byte, tokenBytes)
	idRaw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return APIToken{}, "", err
	}
	if _, err := rand.Read(idRaw); err != nil {
		return APIToken{}, "", err
	}
	secret := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	now := p.now().UTC().Truncate(time.Second)
	t := APIToken{ID: hex.EncodeToString(idRaw), Name: name, Hint: secret[:len(TokenPrefix)+4], Access: access, CreatedBy: createdBy, Created: now, Expires: now.Add(life)}
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(tokenLock)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM api_tokens WHERE expires < $1", now.Add(-tokenKeep)); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM api_tokens WHERE expires > $1", now).Scan(&n); err != nil {
			return err
		}
		if n >= MaxTokens {
			return ErrTooManyTokens
		}
		// The maker must be an enabled administrator of all namespaces now,
		// in the same transaction: not one demoted since its session began.
		// Its row is held, so that a demotion or deletion under way either
		// is seen here or waits, then deletes this token with the others.
		var ok bool
		err := tx.QueryRow(ctx, "SELECT "+tokenMaker+" FROM accounts a WHERE a.name = $1 FOR SHARE", createdBy).Scan(&ok)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !ok {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO api_tokens (id, name, hint, hash, access, created_by, created, expires) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			t.ID, t.Name, t.Hint, tokenHash(secret), t.Access, t.CreatedBy, t.Created, t.Expires)
		return err
	})
	if err != nil {
		return APIToken{}, "", err
	}
	return t, secret, nil
}

const tokenColumns = "id, name, hint, access, created_by, created, expires, last_used"

func scanToken(row pgx.Row) (APIToken, error) {
	var t APIToken
	err := row.Scan(&t.ID, &t.Name, &t.Hint, &t.Access, &t.CreatedBy, &t.Created, &t.Expires, &t.LastUsed)
	return t, err
}

// ListTokens implements Tokens: those in effect newest first, all of them
// (CreateToken keeps them to MaxTokens), then the latest to expire.
func (p *PG) ListTokens(ctx context.Context) ([]APIToken, []APIToken, error) {
	now := p.now()
	live, err := p.tokens(ctx, "SELECT "+tokenColumns+" FROM api_tokens WHERE expires > $1 ORDER BY created DESC, id", now)
	if err != nil {
		return nil, nil, err
	}
	expired, err := p.tokens(ctx, "SELECT "+tokenColumns+" FROM api_tokens WHERE expires <= $1 AND expires >= $2 ORDER BY expires DESC, id LIMIT $3",
		now, now.Add(-tokenKeep), MaxExpiredListed)
	if err != nil {
		return nil, nil, err
	}
	return live, expired, nil
}

func (p *PG) tokens(ctx context.Context, query string, args ...any) ([]APIToken, error) {
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeToken implements Tokens.
func (p *PG) RevokeToken(ctx context.Context, id string) (APIToken, error) {
	if !ValidTokenID(id) {
		return APIToken{}, ErrNoToken
	}
	t, err := scanToken(p.pool.QueryRow(ctx, "DELETE FROM api_tokens WHERE id = $1 RETURNING "+tokenColumns, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return APIToken{}, ErrNoToken
	}
	return t, err
}

// TokenAuth implements Tokens. It is read on every request, with no cache,
// so that a revocation, an expiry or the maker's demotion holds at once.
// Whatever its access, a token works only while its maker is an enabled
// administrator of all namespaces: that is who may make one.
func (p *PG) TokenAuth(ctx context.Context, secret string) (APIToken, error) {
	if !LooksLikeToken(secret) {
		return APIToken{}, ErrNoToken
	}
	now := p.now()
	var role string
	var all, disabled bool
	var t APIToken
	err := p.pool.QueryRow(ctx, `SELECT t.id, t.name, t.hint, t.access, t.created_by, t.created, t.expires, t.last_used, a.role, a.all_namespaces, a.disabled
		FROM api_tokens t JOIN accounts a ON a.name = t.created_by WHERE t.hash = $1 AND t.expires > $2`, tokenHash(secret), now).
		Scan(&t.ID, &t.Name, &t.Hint, &t.Access, &t.CreatedBy, &t.Created, &t.Expires, &t.LastUsed, &role, &all, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIToken{}, ErrNoToken
	}
	if err != nil {
		return APIToken{}, err
	}
	if disabled || role != string(Admin) || !all {
		return APIToken{}, ErrNoToken
	}
	if t.LastUsed == nil || now.Sub(*t.LastUsed) > tokenTouch {
		// Best effort: saying when it was used must not refuse the request.
		_, _ = p.pool.Exec(ctx, "UPDATE api_tokens SET last_used = $2 WHERE id = $1", t.ID, now)
		t.LastUsed = &now
	}
	return t, nil
}

func (d *Deferred) tokens() (Tokens, error) {
	s, err := d.get()
	if err != nil {
		return nil, err
	}
	t, ok := s.(Tokens)
	if !ok {
		return nil, ErrNoTokens
	}
	return t, nil
}

// CreateToken implements Tokens.
func (d *Deferred) CreateToken(ctx context.Context, name, access, createdBy string, life time.Duration) (APIToken, string, error) {
	t, err := d.tokens()
	if err != nil {
		return APIToken{}, "", err
	}
	return t.CreateToken(ctx, name, access, createdBy, life)
}

// ListTokens implements Tokens.
func (d *Deferred) ListTokens(ctx context.Context) ([]APIToken, []APIToken, error) {
	t, err := d.tokens()
	if err != nil {
		return nil, nil, err
	}
	return t.ListTokens(ctx)
}

// RevokeToken implements Tokens.
func (d *Deferred) RevokeToken(ctx context.Context, id string) (APIToken, error) {
	t, err := d.tokens()
	if err != nil {
		return APIToken{}, err
	}
	return t.RevokeToken(ctx, id)
}

// TokenAuth implements Tokens.
func (d *Deferred) TokenAuth(ctx context.Context, secret string) (APIToken, error) {
	t, err := d.tokens()
	if err != nil {
		return APIToken{}, err
	}
	return t.TokenAuth(ctx, secret)
}
