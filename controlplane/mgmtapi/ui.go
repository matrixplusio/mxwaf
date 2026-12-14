package mgmtapi

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// uiCSP is the policy of every page. Nothing inline and nothing from
// elsewhere: a script that got in would act with the session. A build that
// needs more is fixed in the build, not here. img-src and manifest-src are
// for the build's own icons and web app manifest; no data: or other origin.
const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
	"img-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// The UI asks for none of these; a script that got in should not either.
const uiPermissions = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"

const (
	uiMaxFiles = 2048
	uiMaxBytes = 64 << 20
	uiMaxPath  = 1024
	uiIndex    = "index.html"
	uiLogin    = "login.html"
	// Per source, and generous: a page load is a few requests. The pages
	// need no token, so nothing else limits them.
	uiRate  = 50
	uiBurst = 200
)

// Only what a build of the UI produces. A source map or anything else in the
// directory stops the load rather than being served, or dropped unseen.
var uiTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".webmanifest": "application/manifest+json",
	".woff2":       "font/woff2",
}

var (
	// uiAssetRef is how a built page names its scripts, styles and the
	// modules they preload.
	uiAssetRef = regexp.MustCompile(`(?:src|href)="/(assets/[A-Za-z0-9._/-]+)"`)
	uiSegment  = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)
	uiHashed   = regexp.MustCompile(`^assets/[A-Za-z0-9._-]+-([A-Za-z0-9_-]{8})\.[a-z0-9]+$`)
	// uiLoginWorker is the challenge worker of the sign-in page, as the build
	// names it.
	uiLoginWorker = regexp.MustCompile(`assets/login-pow\.worker-[A-Za-z0-9_-]{8}\.js`)
)

// immutableName says whether a name changes with its content: under assets/,
// with the hash the build puts in it. A hash is mixed case or has digits,
// which keeps a name such as foo-logotype.png, which may be replaced, out of
// the long cache.
func immutableName(name string) bool {
	m := uiHashed.FindStringSubmatch(name)
	return m != nil && (strings.ToLower(m[1]) != m[1] || strings.ContainsAny(m[1], "0123456789"))
}

type uiFile struct {
	body        []byte
	contentType string
	etag        string
	immutable   bool
}

// UI is the built web UI, read once at start. Requests are answered from
// this table and never reach the file system, so no request path can name a
// file outside it, and a link or a file changed later has no effect.
type UI struct {
	files map[string]uiFile
	// public is what is served without a session: the sign-in page and the
	// files it names. The rest of the UI is for signed-in callers only.
	public map[string]bool
	// sources limits requests per source. It holds one entry per source and
	// never one per path.
	sources *keyedLimiter
}

// UIOptions are the checks that depend on who else can reach the directory.
type UIOptions struct {
	// CheckOwner requires the directory and everything in it to belong to
	// this user or root, and to be writable by nobody else. File mode runs on
	// a host where others may have accounts; an image's files are fixed.
	CheckOwner bool
}

// UnavailableUI is a UI that answers 503: the one to serve when the UI asked
// for could not be read. It is an optional part, and must not take the
// reconciler and xDS down with it.
func UnavailableUI() *UI {
	return &UI{sources: newKeyedLimiter(uiRate, uiBurst)}
}

func checkOwner(name string, info fs.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (int(st.Uid) != os.Getuid() && st.Uid != 0) {
		return fmt.Errorf("%q belongs to another user", name)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%q is writable by others", name)
	}
	return nil
}

// LoadUI reads the build in dir, which must hold a non-empty index.html.
// Anything that is not a plain file of a known type fails the load: half a
// UI is not served.
func LoadUI(dir string, opts UIOptions) (*UI, error) {
	if opts.CheckOwner {
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, fmt.Errorf("opening the UI directory: %w", err)
		}
		if !info.IsDir() {
			return nil, errors.New("reading the UI: the directory is not a directory (links are not followed)")
		}
		if err := checkOwner(".", info); err != nil {
			return nil, fmt.Errorf("reading the UI: %w", err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening the UI directory: %w", err)
	}
	defer root.Close()
	ui := UnavailableUI()
	ui.files = map[string]uiFile{}
	var total int64
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if opts.CheckOwner {
				info, err := d.Info()
				if err != nil {
					return err
				}
				return checkOwner(name, info)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%q is not a plain file", name)
		}
		contentType, ok := uiTypes[path.Ext(name)]
		if !ok {
			return fmt.Errorf("%q is not a type the UI serves", name)
		}
		for s := range strings.SplitSeq(name, "/") {
			if !uiSegment.MatchString(s) {
				return fmt.Errorf("%q is not a name the UI serves", name)
			}
		}
		if len(ui.files) >= uiMaxFiles {
			return errors.New("too many files")
		}
		// Non-blocking and checked on the open file: what is there now may
		// not be what the walk saw, and a FIFO must not hold the start.
		f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%q is not a plain file", name)
		}
		if opts.CheckOwner {
			if err := checkOwner(name, info); err != nil {
				return err
			}
		}
		// The limit is on what is read, not on what Stat said.
		body, err := io.ReadAll(io.LimitReader(f, uiMaxBytes-total+1))
		if err != nil {
			return err
		}
		if total += int64(len(body)); total > uiMaxBytes {
			return errors.New("the files are too large")
		}
		sum := sha256.Sum256(body)
		ui.files[name] = uiFile{body: body, contentType: contentType, immutable: immutableName(name),
			etag: `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading the UI: %w", err)
	}
	if f, ok := ui.files[uiIndex]; !ok || len(f.body) == 0 {
		return nil, errors.New("reading the UI: no index.html, or an empty one")
	}
	login, ok := ui.files[uiLogin]
	if !ok || len(login.body) == 0 {
		return nil, errors.New("reading the UI: no login.html, or an empty one")
	}
	ui.public = map[string]bool{uiLogin: true}
	for _, m := range uiAssetRef.FindAllSubmatch(login.body, -1) {
		name := string(m[1])
		if _, ok := ui.files[name]; !ok {
			return nil, fmt.Errorf("reading the UI: login.html names %q, which is not there", name)
		}
		ui.public[name] = true
	}
	// The sign-in page's scripts start a worker to solve a challenge after
	// failures. It is named in a script, not in the page, and is the one
	// other file served without a session: by its name, not by whatever a
	// script mentions.
	var workers []string
	for name := range ui.public {
		workers = append(workers, uiLoginWorker.FindAllString(string(ui.files[name].body), -1)...)
	}
	for _, m := range workers {
		if _, ok := ui.files[m]; !ok {
			return nil, fmt.Errorf("reading the UI: the sign-in page's scripts name %q, which is not there", m)
		}
		ui.public[m] = true
	}
	return ui, nil
}

// lookup finds the file for a decoded request path. A page of the single
// page application has no file of its own and gets the index; a path that
// looks like a file does not, so a missing asset is a 404 and not HTML.
// Without a session every page is the sign-in page, and only the files it
// names are found.
func (ui *UI) lookup(p string, signedIn bool) (uiFile, bool) {
	page := uiIndex
	if !signedIn {
		page = uiLogin
	}
	if p == "/" {
		return ui.files[page], true
	}
	name, ok := strings.CutPrefix(p, "/")
	if !ok || len(p) > uiMaxPath {
		return uiFile{}, false
	}
	if f, ok := ui.files[name]; ok {
		if !signedIn && !ui.public[name] {
			return uiFile{}, false
		}
		return f, true
	}
	// A slash, a dot segment or an escape decoded into one ends here.
	segments := strings.Split(strings.TrimSuffix(name, "/"), "/")
	for _, s := range segments {
		if !uiSegment.MatchString(s) {
			return uiFile{}, false
		}
	}
	// /API/v1/info is a client's mistake about the API, not a page.
	if strings.EqualFold(segments[0], "api") || segments[0] == "assets" || strings.Contains(segments[len(segments)-1], ".") {
		return uiFile{}, false
	}
	return ui.files[page], true
}

func etagMatches(header, etag string) bool {
	for v := range strings.SplitSeq(header, ",") {
		v = strings.TrimSpace(v)
		if v == "*" || strings.TrimPrefix(v, "W/") == etag {
			return true
		}
	}
	return false
}

// serve answers a page or file: the sign-in page and its files to anyone,
// the rest only when signedIn says so. Nothing here holds data; the API
// checks every call again.
func (ui *UI) serve(w http.ResponseWriter, r *http.Request, signedIn func(*http.Request) bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		problem(w, r, http.StatusMethodNotAllowed, "")
		return
	}
	h := w.Header()
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", uiPermissions)
	// Over plain HTTP, on the loopback address in file mode, it means nothing.
	if r.TLS == nil {
		h.Del("Strict-Transport-Security")
	}
	if !ui.sources.allow(sourceOf(r)) {
		h.Set("Retry-After", "1")
		problem(w, r, http.StatusTooManyRequests, "")
		return
	}
	if ui.files == nil {
		problem(w, r, http.StatusServiceUnavailable, "the web UI could not be loaded; the API is not affected")
		return
	}
	// Asked only past the limit per source: it reads the session store.
	f, ok := ui.lookup(r.URL.Path, signedIn(r))
	if !ok {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	h.Set("Content-Security-Policy", uiCSP)
	h.Set("ETag", f.etag)
	// What a path answers depends on the session, so shared caches keep
	// only the sign-in page's files; the rest stays in the browser.
	h.Set("Vary", "Cookie")
	switch {
	case f.immutable && ui.public[strings.TrimPrefix(r.URL.Path, "/")]:
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	case f.immutable:
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
	default:
		// Kept, but asked about every time: a new build shows at once.
		h.Set("Cache-Control", "private, no-cache")
	}
	if etagMatches(r.Header.Get("If-None-Match"), f.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", f.contentType)
	h.Set("Content-Length", strconv.Itoa(len(f.body)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(f.body)
	}
}

// withUI sends the API's paths to the API and everything else to the UI,
// telling it whether the request has a session.
func withUI(api http.Handler, ui *UI, signedIn func(*http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		ui.serve(w, r, signedIn)
	})
}
