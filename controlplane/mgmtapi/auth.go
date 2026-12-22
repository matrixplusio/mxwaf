package mgmtapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
)

// User is the caller as TokenReview reported it, passed on to
// SubjectAccessReview unchanged.
type User struct {
	Name   string
	UID    string
	Groups []string
	Extra  map[string][]string
	// account is set for a web UI account's session; such a user is
	// authorised by its account, never by SubjectAccessReview.
	account *accounts.Account
	// token is set for a host's API token (hosttokens.go).
	token *accounts.APIToken
}

// key is the user written out in full, for cache keys: two users that
// differ in anything are two keys. JSON keeps every field apart, empty
// strings included; order inside groups and extra values does not count.
func (u User) key() string {
	groups := slices.Clone(u.Groups)
	slices.Sort(groups)
	extra := make([][]string, 0, len(u.Extra))
	for k, v := range u.Extra {
		values := slices.Clone(v)
		slices.Sort(values)
		extra = append(extra, append([]string{k}, values...))
	}
	slices.SortFunc(extra, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	b, _ := json.Marshal([]any{u.Name, u.UID, groups, extra})
	return string(b)
}

// ErrUnauthenticated means the token was not accepted.
var ErrUnauthenticated = errors.New("not authenticated")

// ErrBusy means too many reviews are under way; the caller is asked to
// come back rather than queued.
var ErrBusy = errors.New("too many reviews under way")

const (
	reviewTimeout = 5 * time.Second
	reviewsAtOnce = 16
)

// gate bounds the reviews in flight, so that a flood of requests cannot
// pile up goroutines waiting on a slow API server.
type gate chan struct{}

func (g gate) enter() bool {
	select {
	case g <- struct{}{}:
		return true
	default:
		return false
	}
}

func (g gate) leave() { <-g }

// Authenticator identifies the caller behind a bearer token.
type Authenticator interface {
	// Authenticate returns ErrUnauthenticated for a token that is not
	// accepted, and another error when it cannot be checked.
	Authenticate(ctx context.Context, token string) (User, error)
}

// Attributes are what a SubjectAccessReview asks about.
type Attributes struct {
	Group, Resource, Subresource, Verb, Namespace, Name string
}

// Authorizer decides whether a user may do something.
type Authorizer interface {
	// Allowed returns false with a nil error for a refusal, and an error
	// when the question cannot be answered; callers treat both as refusal.
	Allowed(ctx context.Context, u User, a Attributes) (bool, error)
}

const (
	authnTTL   = 60 * time.Second
	authzTTL   = 10 * time.Second
	maxEntries = 10_000
)

// cache keeps successes for a while. It is bounded: when full, expired
// entries are dropped, and if none are, nothing more is kept until some
// expire. Keys never hold a token itself.
type cache[V any] struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]cached[V]
	now     func() time.Time
}

type cached[V any] struct {
	value   V
	expires time.Time
}

func newCache[V any](ttl time.Duration) *cache[V] {
	return &cache[V]{ttl: ttl, entries: map[string]cached[V]{}, now: time.Now}
}

func (c *cache[V]) get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || !c.now().Before(e.expires) {
		var zero V
		return zero, false
	}
	return e.value, true
}

func (c *cache[V]) put(key string, v V) { c.putUntil(key, v, time.Time{}) }

// putUntil keeps v until the cache's lifetime ends or until, whichever is
// sooner; a zero until does not shorten it.
func (c *cache[V]) putUntil(key string, v V, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	expires := now.Add(c.ttl)
	if !until.IsZero() && until.Before(expires) {
		expires = until
	}
	if !now.Before(expires) {
		return
	}
	if len(c.entries) >= maxEntries {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxEntries {
			return
		}
	}
	c.entries[key] = cached[V]{value: v, expires: expires}
}

// KubeAuthenticator asks the API server with TokenReview. Its client must
// be one of its own, rate-limited and with a timeout, and must never be
// used to write: it acts as the control plane.
type KubeAuthenticator struct {
	Client kubernetes.Interface
	cache  *cache[User]
	gate   gate
	once   sync.Once
}

func (a *KubeAuthenticator) init() {
	a.once.Do(func() { a.cache, a.gate = newCache[User](authnTTL), make(gate, reviewsAtOnce) })
}

// Authenticate implements Authenticator. Only accepted tokens are cached,
// by their SHA-256, for at most a minute.
func (a *KubeAuthenticator) Authenticate(ctx context.Context, token string) (User, error) {
	a.init()
	sum := sha256.Sum256([]byte(token))
	key := string(sum[:])
	if u, ok := a.cache.get(key); ok {
		return u, nil
	}
	if !a.gate.enter() {
		return User{}, ErrBusy
	}
	defer a.gate.leave()
	ctx, cancel := context.WithTimeout(ctx, reviewTimeout)
	defer cancel()
	review, err := a.Client.AuthenticationV1().TokenReviews().Create(ctx,
		&authnv1.TokenReview{Spec: authnv1.TokenReviewSpec{Token: token}}, metav1.CreateOptions{})
	if err != nil {
		return User{}, err
	}
	if !review.Status.Authenticated || review.Status.User.Username == "" {
		return User{}, ErrUnauthenticated
	}
	ui := review.Status.User
	u := User{Name: ui.Username, UID: ui.UID, Groups: ui.Groups}
	if len(ui.Extra) > 0 {
		u.Extra = make(map[string][]string, len(ui.Extra))
		for k, v := range ui.Extra {
			u.Extra[k] = []string(v)
		}
	}
	a.cache.putUntil(key, u, jwtExpiry(token))
	return u, nil
}

// KubeAuthorizer asks the API server with SubjectAccessReview; its client
// is subject to what KubeAuthenticator's is.
type KubeAuthorizer struct {
	Client kubernetes.Interface
	cache  *cache[bool]
	gate   gate
	once   sync.Once
}

// Allowed implements Authorizer. Answers are cached for ten seconds by the
// whole user and every attribute.
func (a *KubeAuthorizer) Allowed(ctx context.Context, u User, at Attributes) (bool, error) {
	a.once.Do(func() { a.cache, a.gate = newCache[bool](authzTTL), make(gate, reviewsAtOnce) })
	key := u.key() + "\x00\x02" + strings.Join([]string{at.Group, at.Resource, at.Subresource, at.Verb, at.Namespace, at.Name}, "\x00\x01")
	if ok, hit := a.cache.get(key); hit {
		return ok, nil
	}
	extra := make(map[string]authzv1.ExtraValue, len(u.Extra))
	for k, v := range u.Extra {
		extra[k] = authzv1.ExtraValue(v)
	}
	if !a.gate.enter() {
		return false, ErrBusy
	}
	defer a.gate.leave()
	ctx, cancel := context.WithTimeout(ctx, reviewTimeout)
	defer cancel()
	review, err := a.Client.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{
		Spec: authzv1.SubjectAccessReviewSpec{
			User: u.Name, UID: u.UID, Groups: u.Groups, Extra: extra,
			ResourceAttributes: &authzv1.ResourceAttributes{
				Group: at.Group, Resource: at.Resource, Subresource: at.Subresource, Verb: at.Verb, Namespace: at.Namespace, Name: at.Name,
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	allowed := review.Status.Allowed && !review.Status.Denied
	a.cache.put(key, allowed)
	return allowed, nil
}

// jwtExpiry is the exp claim of a token that is a JWT, or the zero time.
// The signature is not checked: the API server has accepted the token, and
// this only keeps the cache from outliving it.
func jwtExpiry(token string) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp *json.Number `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == nil {
		return time.Time{}
	}
	exp, err := claims.Exp.Int64()
	if err != nil {
		// A claim that does not read as a time ends the caching at once.
		return time.Unix(0, 0)
	}
	return time.Unix(exp, 0)
}
