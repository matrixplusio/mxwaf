package challenge

import (
	"container/list"
	"embed"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// ClientAddressHeader carries the client's address as the gateway saw it,
// after its trusted-proxy handling. The control plane sets it on this
// service's routes and overwrites one a client sent, so it is the only
// address the service believes; it is reached through the gateway alone.
const ClientAddressHeader = "X-Mxwaf-Client-Address"

// Options are the service's settings.
type Options struct {
	// Keys returns the current keys, the one to issue with first.
	Keys       func() []Key
	Difficulty int
	PassTTL    time.Duration
	// ChallengeTTL bounds the time to solve a challenge.
	ChallengeTTL time.Duration
	// Appearance, when set, gives the installation's page settings (site
	// name, colour, footer line), checked; nil keeps the defaults.
	Appearance func() appearance.Settings
	Log        *slog.Logger
	now        func() time.Time
}

//go:embed page
var page embed.FS

// Handler serves /.mxwaf/challenge and below.
func Handler(o Options) http.Handler {
	if o.now == nil {
		o.now = time.Now
	}
	s := &service{o: o, used: map[string]bool{},
		newLimits: newLimiters(10, 40), verifyLimits: newLimiters(5, 20), addrLimits: newLimiters(2, 8)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.mxwaf/challenge", s.page)
	mux.HandleFunc("GET /.mxwaf/challenge/app.js", s.asset("page/app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /.mxwaf/challenge/worker.js", s.asset("page/worker.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /.mxwaf/challenge/style.css", s.style)
	mux.HandleFunc("GET /.mxwaf/challenge/new", s.issue)
	mux.HandleFunc("POST /.mxwaf/challenge/verify", s.verify)
	mux.HandleFunc("GET /.mxwaf/queue", s.queue)
	return headers(mux)
}

type service struct {
	o    Options
	mu   sync.Mutex
	used map[string]bool
	// order is used in the order recorded, which is the order of expiry:
	// every challenge lives ChallengeTTL.
	order []Solved
	// Limits per client network for each endpoint, and per address within
	// it: a client network is often a carrier NAT or an office, and one
	// client there must not use up its neighbours' share.
	newLimits, verifyLimits, addrLimits *limiters
}

const (
	maxUsed     = 100_000
	maxLimiters = 50_000
	maxBody     = 1 << 10
	maxReturn   = 2048
	// maxHost keeps the longest challenge and pass within what is accepted
	// back (512 bytes) with a kid of 32.
	maxHost = 200
)

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

// binding is the request's host and client network, or false when either
// is missing or malformed: the service then answers nothing useful.
func (s *service) binding(r *http.Request) (Binding, netip.Addr, bool) {
	host, ok := CanonicalHost(r.Host)
	if !ok || len(host) > maxHost {
		return Binding{}, netip.Addr{}, false
	}
	values := r.Header.Values(ClientAddressHeader)
	if len(values) != 1 {
		return Binding{}, netip.Addr{}, false
	}
	a, err := netip.ParseAddr(strings.TrimSpace(values[0]))
	if err != nil {
		return Binding{}, netip.Addr{}, false
	}
	return Binding{Host: host, Net: ClientNetwork(a)}, a.Unmap().WithZone(""), true
}

// limiters holds rate limiters by key, at most maxLimiters of them: when
// full the one used longest ago goes. Forgetting it only gives that key a
// fresh burst; refusing new keys instead would let whoever fills the table
// shut every new client out.
type limiters struct {
	mu           sync.Mutex
	every, burst int
	order        *list.List
	byKey        map[string]*list.Element
}

type limiterEntry struct {
	key string
	l   *rate.Limiter
}

func newLimiters(every, burst int) *limiters {
	return &limiters{every: every, burst: burst, order: list.New(), byKey: map[string]*list.Element{}}
}

func (ls *limiters) allow(key string) bool {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if e, ok := ls.byKey[key]; ok {
		ls.order.MoveToFront(e)
		return e.Value.(*limiterEntry).l.Allow()
	}
	if ls.order.Len() >= maxLimiters {
		oldest := ls.order.Back()
		ls.order.Remove(oldest)
		delete(ls.byKey, oldest.Value.(*limiterEntry).key)
	}
	l := rate.NewLimiter(rate.Limit(ls.every), ls.burst)
	ls.byKey[key] = ls.order.PushFront(&limiterEntry{key: key, l: l})
	return l.Allow()
}

// allow rate-limits per client network and per address. The figures are
// per replica.
func (s *service) allow(per *limiters, b Binding, addr netip.Addr) bool {
	// The address first: one refused there must not use up its network's
	// share.
	return s.addrLimits.allow(addr.String()) && per.allow(b.Net.String())
}

func (s *service) fail(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + strings.ToLower(strings.ReplaceAll(http.StatusText(status), " ", "-")) + `"}`))
}

// safeReturn accepts only a path on this host: one leading "/", no
// scheme, no "//" or "/\" (another host to a browser), no control
// characters, at most maxReturn bytes. Anything else returns to "/".
func safeReturn(r string) string {
	if r == "" || len(r) > maxReturn || r[0] != '/' || (len(r) > 1 && (r[1] == '/' || r[1] == '\\')) {
		return "/"
	}
	for _, c := range []byte(r) {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "/"
		}
	}
	return r
}

func (s *service) settings() appearance.Settings {
	if s.o.Appearance == nil {
		return appearance.Settings{}
	}
	a := s.o.Appearance()
	// Checked where it was read; once more here, as it goes into a page and
	// a style sheet.
	if len(a.Problems()) > 0 {
		return appearance.Settings{}
	}
	return a
}

// fill puts the installation's site name and footer line into a page, with
// the page's own values, in one pass: what one value holds is never read
// for another's placeholder. Every value is HTML-escaped or fixed markup.
func (s *service) fill(tmpl string, pairs ...string) string {
	a := s.settings()
	footer := ""
	if a.ShowPoweredBy() {
		f, err := page.ReadFile("page/footer.html")
		if err == nil {
			footer = string(f)
		}
	}
	all := append([]string{"{{BRAND}}", html.EscapeString(a.SiteName), "{{FOOTER}}", footer}, pairs...)
	return strings.NewReplacer(all...).Replace(tmpl)
}

func (s *service) page(w http.ResponseWriter, r *http.Request) {
	tmpl, err := page.ReadFile("page/index.html")
	if err != nil {
		s.fail(w, http.StatusInternalServerError)
		return
	}
	// The only value of the request put into the page, checked above and
	// HTML-encoded into an attribute the script reads.
	out := s.fill(string(tmpl), "{{RETURN}}", html.EscapeString(safeReturn(r.URL.Query().Get("r"))))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, out)
}

// style is the pages' one style sheet, with the installation's colour last:
// from this origin, so the pages' CSP needs no inline style. The colour is
// #RRGGBB, checked, and nothing else is added.
func (s *service) style(w http.ResponseWriter, r *http.Request) {
	b, err := page.ReadFile("page/style.css")
	if err != nil {
		s.fail(w, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(b)
	if c := s.settings().BrandColor; c != "" {
		_, _ = io.WriteString(w, "\n:root { --mx-brand: "+c+"; }\n")
	}
}

// queueRefresh is the address the waiting page goes back to, as a Refresh
// header takes it: only printable ASCII, and nothing that could end or
// quote the value.
func queueRefresh(r string) string {
	var b strings.Builder
	for _, c := range []byte(r) {
		if c > 0x20 && c < 0x7f && c != '"' && c != '\'' && c != ';' && c != ',' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// queue is the waiting room's page. It knows nothing of the room: the
// proxy sends a waiting browser here with how many are ahead, and the page
// goes back to where it came from every few seconds, where the proxy lets
// it in or sends it here again. No script: the Refresh header does it.
func (s *service) queue(w http.ResponseWriter, r *http.Request) {
	tmpl, err := page.ReadFile("page/waiting.html")
	if err != nil {
		s.fail(w, http.StatusInternalServerError)
		return
	}
	ahead := "—"
	if n, err := strconv.ParseUint(r.URL.Query().Get("n"), 10, 32); err == nil {
		ahead = strconv.FormatUint(n, 10)
	}
	back := safeReturn(r.URL.Query().Get("r"))
	out := s.fill(string(tmpl), "{{POSITION}}", ahead, "{{ESTIMATE}}", "—")
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Refresh", "5; url="+queueRefresh(back))
	h.Set("Retry-After", "5")
	_, _ = io.WriteString(w, out)
}

func (s *service) asset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := page.ReadFile(name)
		if err != nil {
			s.fail(w, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(b)
	}
}

func (s *service) issue(w http.ResponseWriter, r *http.Request) {
	b, addr, ok := s.binding(r)
	if !ok {
		s.fail(w, http.StatusBadRequest)
		return
	}
	if !s.allow(s.newLimits, b, addr) {
		w.Header().Set("Retry-After", "1")
		s.fail(w, http.StatusTooManyRequests)
		return
	}
	keys := s.o.Keys()
	if len(keys) == 0 {
		s.fail(w, http.StatusServiceUnavailable)
		return
	}
	now := s.o.now()
	ch, err := IssueChallenge(keys[0], b, s.o.Difficulty, now, s.o.ChallengeTTL)
	if err != nil {
		s.o.Log.Error("issuing a challenge", "error", err)
		s.fail(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"challenge": ch, "difficulty": s.o.Difficulty, "expires": now.Add(s.o.ChallengeTTL).Unix()})
}

// sameOrigin refuses a cross-site POST: Sec-Fetch-Site when the browser
// sends it, otherwise Origin when present. Native clients send neither.
func sameOrigin(r *http.Request, host string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin" || site == "none"
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		_, after, ok := strings.Cut(origin, "://")
		h, hok := CanonicalHost(after)
		return ok && hok && h == host
	}
	return true
}

func (s *service) verify(w http.ResponseWriter, r *http.Request) {
	b, addr, ok := s.binding(r)
	if !ok {
		s.fail(w, http.StatusBadRequest)
		return
	}
	if !sameOrigin(r, b.Host) {
		s.fail(w, http.StatusForbidden)
		return
	}
	if !s.allow(s.verifyLimits, b, addr) {
		w.Header().Set("Retry-After", "1")
		s.fail(w, http.StatusTooManyRequests)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		s.fail(w, http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		Challenge string `json:"challenge"`
		Nonce     string `json:"nonce"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.fail(w, http.StatusBadRequest)
		return
	}
	keys := s.o.Keys()
	now := s.o.now()
	solved, err := CheckAnswer(req.Challenge, req.Nonce, keys, b, now, s.o.Difficulty)
	if err != nil {
		s.o.Log.Info("challenge refused", "network", b.Net.String(), "reason", err.Error())
		s.fail(w, http.StatusForbidden)
		return
	}
	if !s.useOnce(solved, now) {
		s.o.Log.Info("challenge refused", "network", b.Net.String(), "reason", "used before")
		s.fail(w, http.StatusForbidden)
		return
	}
	pass, err := IssuePass(keys[0], b, now, s.o.PassTTL)
	if err != nil {
		s.o.Log.Error("issuing a pass", "error", err)
		s.fail(w, http.StatusServiceUnavailable)
		return
	}
	s.o.Log.Info("pass issued", "network", b.Net.String(), "kid", keys[0].ID)
	// The forwarded protocol is set by the gateway: __Host- cookies are
	// kept by browsers over HTTPS only.
	name, secure := "mxwaf-pass", false
	if r.Header.Get("X-Forwarded-Proto") == "https" {
		name, secure = "__Host-mxwaf-pass", true
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: pass, Path: "/", HttpOnly: true, Secure: secure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(s.o.PassTTL / time.Second)})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"pass": pass, "expires": now.Add(s.o.PassTTL).Unix()})
}

// useOnce records a solved challenge so that it is accepted once on this
// replica. Expired entries go first. When the record is still full the
// oldest goes: refusing instead would let someone who fills it lock every
// real client out, while forgetting the oldest only lets that one be used
// again until it expires, the same as on another replica (challenge.md,
// section 4).
func (s *service) useOnce(c Solved, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[c.ID] {
		return false
	}
	drop := 0
	for drop < len(s.order) && (now.After(s.order[drop].Expires) || len(s.order)-drop >= maxUsed) {
		delete(s.used, s.order[drop].ID)
		drop++
	}
	s.order = append(s.order[drop:], c)
	s.used[c.ID] = true
	return true
}
