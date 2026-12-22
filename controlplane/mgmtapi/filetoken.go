package mgmtapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/go-logr/logr"
)

const (
	// minStaticToken is the shortest token accepted, once a trailing
	// newline is removed.
	minStaticToken = 32
	// minDistinct refuses tokens like 32 times "a": not proof of a random
	// token, but a guard against obvious placeholders. Guessing is held off
	// by the token's entropy alone: the limit on failures in file mode
	// slows nobody's guesses (see authenticateFile).
	minDistinct = 10
)

// StaticToken authenticates file mode's one caller by a token read from a
// file. The file is read on every request, at most 8 KiB: a token replaced
// in place, whatever its size and times, is taken up at once, and the old
// one stops working at once. While the file is not usable every request
// is refused, never let through.
type StaticToken struct {
	path string
	log  logr.Logger

	mu sync.Mutex
	// last is what the previous read found, to log changes once.
	last     [sha256.Size]byte
	lastErr  string
	haveLast bool
}

// fileUser is who the static token stands for.
var fileUser = User{Name: "file-token"}

// NewStaticToken checks the token file, and fails when it is not usable:
// file mode must not start with an API nobody can get into, or one
// anybody can.
func NewStaticToken(path string, log logr.Logger) (*StaticToken, error) {
	t := &StaticToken{path: path, log: log}
	digest, err := readToken(path)
	if err != nil {
		return nil, err
	}
	t.last, t.haveLast = digest, true
	return t, nil
}

// readToken reads the token's digest. The file must be a regular file,
// not a link, of this user's, readable by nobody else, in a directory
// nobody else can write to (or the file could be swapped under the
// check), holding 32 bytes to 8 KiB without white space.
func readToken(path string) ([sha256.Size]byte, error) {
	var none [sha256.Size]byte
	linfo, err := os.Lstat(path)
	if err != nil {
		return none, err
	}
	if !linfo.Mode().IsRegular() {
		return none, errors.New("the token file is not a regular file (links are not followed)")
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return none, err
	}
	if dir.Mode().Perm()&0o022 != 0 && dir.Mode()&os.ModeSticky == 0 {
		return none, errors.New("the token file's directory is writable by others")
	}
	// Its owner could replace or remove the file: this user or root only.
	if ds, ok := dir.Sys().(*syscall.Stat_t); !ok || (int(ds.Uid) != os.Getuid() && ds.Uid != 0) {
		return none, errors.New("the token file's directory belongs to another user")
	}
	// Non-blocking, so that whatever is found there cannot hold the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return none, err
	}
	defer f.Close()
	// Checked on the open file, which must be the one looked at above.
	info, err := f.Stat()
	if err != nil {
		return none, err
	}
	if !os.SameFile(linfo, info) || !info.Mode().IsRegular() {
		return none, errors.New("the token file changed while it was read")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return none, errors.New("cannot read the token file's owner")
	}
	switch {
	case info.Mode().Perm()&0o077 != 0:
		return none, fmt.Errorf("the token file is readable by others (mode %04o); it must be 0600", info.Mode().Perm())
	case int(st.Uid) != os.Getuid():
		return none, errors.New("the token file belongs to another user")
	case info.Size() > maxToken+2:
		return none, errors.New("the token file is too long")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxToken+3))
	if err != nil {
		return none, err
	}
	token := bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	if len(token) < minStaticToken || len(token) > maxToken {
		return none, fmt.Errorf("the token must be %d to %d bytes", minStaticToken, maxToken)
	}
	// Visible ASCII only: anything else cannot be sent in a header, and
	// white space would be cut by some clients.
	for _, c := range token {
		if c < 0x21 || c > 0x7e {
			return none, errors.New("the token holds characters other than visible ASCII")
		}
	}
	seen := map[byte]bool{}
	for _, c := range token {
		seen[c] = true
	}
	if len(seen) < minDistinct {
		return none, fmt.Errorf("the token has fewer than %d different characters; make one with a random generator", minDistinct)
	}
	return sha256.Sum256(token), nil
}

// current reads the file and logs when what it finds changed.
func (t *StaticToken) current() ([sha256.Size]byte, bool) {
	digest, err := readToken(t.path)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		if msg := err.Error(); msg != t.lastErr {
			t.log.Error(err, "the API token file is not usable; every request is refused until it is fixed")
			t.lastErr = msg
		}
		return digest, false
	}
	if t.lastErr != "" || (t.haveLast && digest != t.last) {
		t.log.Info("the API token file was read again")
	}
	t.last, t.haveLast, t.lastErr = digest, true, ""
	return digest, true
}

// Authenticate compares digests in constant time, so that neither the
// content nor the length of the token shows in the timing.
func (t *StaticToken) Authenticate(_ context.Context, token string) (User, error) {
	want, ok := t.current()
	if !ok {
		return User{}, ErrUnauthenticated
	}
	got := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return User{}, ErrUnauthenticated
	}
	return fileUser, nil
}

// fileAuthz allows the static token's holder everything file mode serves:
// whoever can read the token file can read the configuration file too.
type fileAuthz struct{}

// Allowed lets the static token and, on a host, any account read the
// file's objects; writes are not decided here (see the /host paths).
func (fileAuthz) Allowed(_ context.Context, u User, a Attributes) (bool, error) {
	if u.token != nil {
		// Either kind is let read alone here, as a viewer account reads:
		// what asks more (the audit log, alerting) is an administrator's
		// (review M-1). A write token's one write, the configuration file,
		// is decided by hostConfigWriter, never here (review L-5).
		return readVerb(a.Verb), nil
	}
	return u.Name == fileUser.Name && len(u.Groups) == 0 || u.account != nil && !u.account.Disabled, nil
}
