package mgmtapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// keyedLimiter is a rate limit per key (a source address, a caller). The
// keys come from requests, so their number is bounded: past it, keys idle
// for a minute are dropped, and if none are, every new key shares one
// limit, which then runs out first.
type keyedLimiter struct {
	mu       sync.Mutex
	every    rate.Limit
	burst    int
	keys     map[string]*keyed
	overflow *rate.Limiter
	now      func() time.Time
}

type keyed struct {
	lim  *rate.Limiter
	seen time.Time
}

const maxLimiterKeys = 10_000

func newKeyedLimiter(perSecond float64, burst int) *keyedLimiter {
	return &keyedLimiter{every: rate.Limit(perSecond), burst: burst, keys: map[string]*keyed{},
		overflow: rate.NewLimiter(rate.Limit(perSecond), burst), now: time.Now}
}

// setRate changes the rate and burst of every key, as a rule in effect
// changes: what a key had used stays used.
func (k *keyedLimiter) setRate(perSecond float64, burst int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.every == rate.Limit(perSecond) && k.burst == burst {
		return
	}
	now := k.now()
	k.every, k.burst = rate.Limit(perSecond), burst
	for _, e := range k.keys {
		e.lim.SetLimitAt(now, k.every)
		e.lim.SetBurstAt(now, burst)
	}
	k.overflow.SetLimitAt(now, k.every)
	k.overflow.SetBurstAt(now, burst)
}

// exhausted says whether allow would refuse, without using anything up.
func (k *keyedLimiter) exhausted(key string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	if e, ok := k.keys[key]; ok {
		return e.lim.TokensAt(now) < 1
	}
	return len(k.keys) >= maxLimiterKeys && k.overflow.TokensAt(now) < 1
}

func (k *keyedLimiter) allow(key string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	e, ok := k.keys[key]
	if !ok {
		if len(k.keys) >= maxLimiterKeys {
			for name, old := range k.keys {
				if now.Sub(old.seen) > time.Minute {
					delete(k.keys, name)
				}
			}
		}
		if len(k.keys) >= maxLimiterKeys {
			return k.overflow.AllowN(now, 1)
		}
		e = &keyed{lim: rate.NewLimiter(k.every, k.burst)}
		k.keys[key] = e
	}
	e.seen = now
	return e.lim.AllowN(now, 1)
}

// pager signs the continue tokens of lists. A token names a position among
// the results the caller was shown, the caller and the query it belongs to,
// and when it expires; the key is made at start, so a restart invalidates
// every token.
type pager struct {
	key [32]byte
	now func() time.Time
}

const pageTTL = 10 * time.Minute

func newPager() *pager {
	p := &pager{now: time.Now}
	if _, err := rand.Read(p.key[:]); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return p
}

type page struct {
	Caller  string `json:"u"`
	Query   string `json:"q"`
	After   string `json:"a"`
	Expires int64  `json:"e"`
}

// callerID names a caller in a token without writing out who it is.
func callerID(u User) string {
	sum := sha256.Sum256([]byte(u.key()))
	return hex.EncodeToString(sum[:16])
}

func (p *pager) token(u User, query, after string) string {
	body, _ := json.Marshal(page{Caller: callerID(u), Query: query, After: after, Expires: p.now().Add(pageTTL).Unix()})
	m := hmac.New(sha256.New, p.key[:])
	m.Write(body)
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// after returns the position a token names, or false for a token that is
// forged, expired, someone else's or another query's.
func (p *pager) after(tok string, u User, query string) (string, bool) {
	if len(tok) > 1024 {
		return "", false
	}
	b64, sig64, ok := strings.Cut(tok, ".")
	if !ok {
		return "", false
	}
	body, err1 := base64.RawURLEncoding.DecodeString(b64)
	sig, err2 := base64.RawURLEncoding.DecodeString(sig64)
	if err1 != nil || err2 != nil {
		return "", false
	}
	m := hmac.New(sha256.New, p.key[:])
	m.Write(body)
	if !hmac.Equal(sig, m.Sum(nil)) {
		return "", false
	}
	var pg page
	if json.Unmarshal(body, &pg) != nil || pg.Caller != callerID(u) || pg.Query != query || p.now().Unix() >= pg.Expires {
		return "", false
	}
	return pg.After, true
}
