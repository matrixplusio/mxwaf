package filemode

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
)

// ErrConflict is a write based on a file that changed since it was read.
var ErrConflict = errors.New("the configuration file changed since it was read")

// ErrNoHistory is a write asked of a runner that keeps no history.
var ErrNoHistory = errors.New("writing needs a history directory")

// ErrNotFound is a history entry that does not exist.
var ErrNotFound = errors.New("no such history entry")

// RefusedError is a configuration that would not be applied: the file is
// left as it was.
type RefusedError struct{ Err error }

func (e *RefusedError) Error() string { return "refused: " + e.Err.Error() }
func (e *RefusedError) Unwrap() error { return e.Err }

// Digest identifies a file's content for If-Match.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Read returns the file as it is now and its digest, which a write based on
// it must give back.
func (r *Runner) Read() ([]byte, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, err := r.readFile()
	if err != nil {
		return nil, "", err
	}
	return data, Digest(data), nil
}

// RelaxError refuses a write that loosens protection against the file in
// effect when the caller did not say it may.
type RelaxError struct{ Relaxations []fileconfig.Relaxation }

func (e *RelaxError) Error() string {
	return fmt.Sprintf("the file relaxes protection in %d ways", len(e.Relaxations))
}

// Written is what a write did.
type Written struct {
	// Digest is the new file's.
	Digest string
	// ApplyErr is a failure to deliver what was written, which the next poll
	// tries again.
	ApplyErr error
	// Relaxations are what the file loosens against the one in effect.
	Relaxations []fileconfig.Relaxation
	// Changes are where the file changed, for the audit record (Changes).
	Changes []string
	// Gateways are those this write changed: whether their proxies took it
	// is known only once they answer (a port taken by another program, say,
	// makes them refuse the update, applying what else it could).
	Gateways []string
}

// Write replaces the file with data, written against the file whose digest
// is base, and applies it at once. The file is replaced only if data passes
// every check Sync makes before delivering; the old file goes into the
// history first. A file that loosens protection against the one in effect
// is refused with a RelaxError unless relax is set; the comparison is made
// under the same lock as the write, so what was confirmed is what is
// written over.
func (r *Runner) Write(ctx context.Context, data []byte, base string, relax bool) (Written, error) {
	return r.write(ctx, data, base, relax, nil)
}

// CheckFile puts data through what a write would, without writing: the error is
// why a write would be refused, and the relaxations what it loosens.
func (r *Runner) CheckFile(ctx context.Context, data []byte) ([]fileconfig.Relaxation, error) {
	return r.check(ctx, data, nil)
}

// CheckRestore checks a kept file as Restore would write it: with the
// paths it names allowed, so the preview and the restore agree.
func (r *Runner) CheckRestore(ctx context.Context, id string) ([]fileconfig.Relaxation, error) {
	data, err := r.HistoryFile(id)
	if err != nil {
		return nil, err
	}
	paths, _ := fileconfig.Paths(data)
	return r.check(ctx, data, paths)
}

func (r *Runner) check(ctx context.Context, data []byte, alsoAllowed []string) ([]fileconfig.Relaxation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current, err := r.readFile()
	if err != nil {
		return nil, err
	}
	if err := r.allowedPaths(current, data, alsoAllowed); err != nil {
		return nil, &RefusedError{err}
	}
	if err := r.checkData(ctx, data); err != nil {
		return nil, &RefusedError{err}
	}
	if err := r.portsFree(current, data); err != nil {
		return nil, &RefusedError{err}
	}
	return r.relaxations(ctx, data), nil
}

// relaxations compares data, which parses, with the gateways in effect:
// what protects now, whether or not it is the file as it is on disk.
func (r *Runner) relaxations(ctx context.Context, data []byte) []fileconfig.Relaxation {
	next, err := fileconfig.Parse(data)
	if err != nil {
		return nil
	}
	// Compared as they would be in effect: CAs inline. One that cannot be
	// read stays a path, and so differs (found in acceptance: every write
	// listed an unchanged CA).
	for i := range next {
		_ = fileconfig.InlineCAs(&next[i])
		// Digests as in effect, worked out where the file gives none
		// (review7 M-1). r.mu is held: the cache is ours.
		fileconfig.ReadDefinitions(ctx, &next[i], &r.definitions, r.Preflight)
	}
	applied, _ := r.Effect()
	before := make([]fileconfig.Gateway, len(applied))
	for i, a := range applied {
		before[i] = a.Gateway
	}
	return fileconfig.Relaxations(before, next)
}

func (r *Runner) write(ctx context.Context, data []byte, base string, relax bool, alsoAllowed []string) (Written, error) {
	if r.HistoryDir == "" {
		return Written{}, ErrNoHistory
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	current, err := r.readFile()
	if err != nil {
		return Written{}, err
	}
	if Digest(current) != base {
		return Written{}, ErrConflict
	}
	if err := r.allowedPaths(current, data, alsoAllowed); err != nil {
		return Written{}, &RefusedError{err}
	}
	if err := r.checkData(ctx, data); err != nil {
		return Written{}, &RefusedError{err}
	}
	if err := r.portsFree(current, data); err != nil {
		return Written{}, &RefusedError{err}
	}
	w := Written{Digest: Digest(data), Relaxations: r.relaxations(ctx, data), Changes: Changes(current, data)}
	if len(w.Relaxations) > 0 && !relax {
		return Written{}, &RelaxError{w.Relaxations}
	}
	if w.Digest == base {
		return w, nil
	}
	if err := r.keep(current); err != nil {
		return Written{}, fmt.Errorf("keeping the old file: %w", err)
	}
	// Once more just before the rename: an edit by hand while the check ran
	// is not overwritten. What is left is the instant between the two.
	if now, err := r.readFile(); err != nil || Digest(now) != base {
		return Written{}, ErrConflict
	}
	if err := replace(r.Path, data); err != nil {
		return Written{}, err
	}
	before := map[string]string{}
	if applied, _ := r.Effect(); applied != nil {
		for _, a := range applied {
			before[a.Snapshot.Gateway] = a.Snapshot.Version
		}
	}
	err = r.syncLocked(ctx)
	if !errors.Is(err, ErrUnchanged) {
		w.ApplyErr = err
	}
	if err == nil {
		// Those whose configuration changed: a gateway the write did not
		// touch says nothing about it, and may have no proxy here at all.
		applied, _ := r.Effect()
		for _, a := range applied {
			if v, ok := before[a.Snapshot.Gateway]; !ok || v != a.Snapshot.Version {
				w.Gateways = append(w.Gateways, a.Snapshot.Gateway)
			}
		}
	}
	return w, nil
}

// allowedPaths refuses a file that names a path on the host the file in
// effect does not, outside UploadDir: through the API, the control plane
// must not become a way to read any file it can.
func (r *Runner) allowedPaths(current, next []byte, alsoAllowed []string) error {
	known := map[string]bool{}
	for _, p := range alsoAllowed {
		known[p] = true
	}
	// A current file that does not parse names nothing that can be kept.
	if paths, err := fileconfig.Paths(current); err == nil {
		for _, p := range paths {
			known[p] = true
		}
	}
	paths, err := fileconfig.Paths(next)
	if err != nil {
		return err
	}
	for _, p := range paths {
		if known[p] || r.uploaded(p) {
			continue
		}
		return fmt.Errorf("%q is neither in the file in effect nor an uploaded file", clipPath(p))
	}
	return nil
}

func (r *Runner) uploaded(p string) bool {
	if r.UploadDir == "" || path.Clean(p) != p {
		return false
	}
	dir := strings.TrimSuffix(r.UploadDir, "/")
	return strings.HasPrefix(p, dir+"/") && !strings.Contains(p[len(dir)+1:], "/")
}

func clipPath(p string) string {
	if len(p) > 128 {
		return p[:128]
	}
	return p
}

// replace writes data over the file at p by renaming a complete copy onto
// it, so that a reader sees the old file or the new one, never part of one.
func replace(p string, data []byte) error {
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	f, err := os.CreateTemp(dir, ".mxwaf-write-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(info.Mode().Perm()); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// HistoryEntry is one file Write replaced.
type HistoryEntry struct {
	ID     string
	Time   time.Time
	Digest string
	Size   int64
}

const defaultHistoryKeep = 50

// historyName is <unix nanoseconds>-<sha256 hex>.json.
var historyName = regexp.MustCompile(`^([0-9]{1,20})-([0-9a-f]{64})\.json$`)

// keep saves a file about to be replaced and drops the oldest beyond the
// limit.
func (r *Runner) keep(data []byte) error {
	if err := os.MkdirAll(r.HistoryDir, 0o700); err != nil {
		return err
	}
	name := strconv.FormatInt(time.Now().UnixNano(), 10) + "-" + Digest(data) + ".json"
	p := filepath.Join(r.HistoryDir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return err
	}
	f, err := os.Open(p)
	if err == nil {
		err = f.Sync()
		f.Close()
	}
	if err != nil {
		return err
	}
	entries, err := r.History()
	if err != nil {
		return err
	}
	limit := r.HistoryKeep
	if limit <= 0 {
		limit = defaultHistoryKeep
	}
	for _, e := range entries[min(limit, len(entries)):] {
		_ = os.Remove(filepath.Join(r.HistoryDir, e.ID+".json"))
	}
	return nil
}

// History lists the kept files, newest first. Files of other names in the
// directory are not ours and are left alone.
func (r *Runner) History() ([]HistoryEntry, error) {
	if r.HistoryDir == "" {
		return nil, nil
	}
	des, err := os.ReadDir(r.HistoryDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []HistoryEntry
	for _, de := range des {
		m := historyName.FindStringSubmatch(de.Name())
		if m == nil || !de.Type().IsRegular() {
			continue
		}
		ns, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		out = append(out, HistoryEntry{ID: strings.TrimSuffix(de.Name(), ".json"), Time: time.Unix(0, ns), Digest: m[2], Size: info.Size()})
	}
	slices.SortFunc(out, func(a, b HistoryEntry) int { return b.Time.Compare(a.Time) })
	return out, nil
}

// HistoryFile is the content of one kept file.
// ValidHistoryID says whether id has the form History gives.
func ValidHistoryID(id string) bool { return historyName.MatchString(id + ".json") }

func (r *Runner) HistoryFile(id string) ([]byte, error) {
	// The id must be one History gives: nothing else reaches the file
	// system, no "..", no other directory.
	if r.HistoryDir == "" || !historyName.MatchString(id+".json") {
		return nil, ErrNotFound
	}
	f, err := os.Open(filepath.Join(r.HistoryDir, id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, ErrNotFound
	}
	data, err := io.ReadAll(io.LimitReader(f, fileconfig.MaxSize+1))
	if err != nil {
		return nil, err
	}
	if Digest(data) != historyName.FindStringSubmatch(id + ".json")[2] {
		return nil, fmt.Errorf("history entry %s does not have its digest", id)
	}
	return data, nil
}

// Restore writes a kept file back, checked like any other write. The paths
// it names were once in effect, so they are allowed again.
func (r *Runner) Restore(ctx context.Context, id, base string, relax bool) (Written, error) {
	data, err := r.HistoryFile(id)
	if err != nil {
		return Written{}, err
	}
	paths, _ := fileconfig.Paths(data)
	return r.write(ctx, data, base, relax, paths)
}
