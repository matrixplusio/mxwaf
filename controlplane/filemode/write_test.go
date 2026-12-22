package filemode

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writer(t *testing.T) (*Runner, *recorder, string) {
	t.Helper()
	r, rec, path := newRunner(t)
	r.HistoryDir = filepath.Join(t.TempDir(), "history")
	r.UploadDir = "/etc/mxwaf/certs"
	write(t, path, file(gateway("edge", "Observe")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r, rec, path
}

func TestWriteAppliesAndKeepsTheOldFile(t *testing.T) {
	ctx := context.Background()
	r, rec, path := writer(t)
	old, base, err := r.Read()
	if err != nil {
		t.Fatal(err)
	}
	before := rec.published["edge"]
	next := []byte(file(gateway("edge", "Block")))
	w, err := r.Write(ctx, next, base, true)
	digest := w.Digest
	if err != nil || w.ApplyErr != nil || digest != Digest(next) {
		t.Fatalf("%v %v %s", err, w.ApplyErr, digest)
	}
	if got, _ := os.ReadFile(path); string(got) != string(next) {
		t.Errorf("file %s", got)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	// Applied at once, not at the next poll.
	if rec.published["edge"] == before {
		t.Error("not delivered")
	}
	h, err := r.History()
	if err != nil || len(h) != 1 || h[0].Digest != Digest(old) {
		t.Fatalf("history %+v %v", h, err)
	}
	if got, err := r.HistoryFile(h[0].ID); err != nil || string(got) != string(old) {
		t.Errorf("history file %v", err)
	}
	// No temporary file left beside it.
	if des, _ := os.ReadDir(filepath.Dir(path)); len(des) != 1 {
		t.Errorf("directory has %d entries", len(des))
	}

	// Restoring is a write like the others.
	if _, err := r.Restore(ctx, h[0].ID, base, true); !errors.Is(err, ErrConflict) {
		t.Errorf("restore on a stale base: %v", err)
	}
	if _, err := r.Restore(ctx, h[0].ID, digest, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(old) {
		t.Error("not restored")
	}
}

func TestWriteRefusesWithoutTouchingTheFile(t *testing.T) {
	ctx := context.Background()
	r, _, path := writer(t)
	old, base, _ := r.Read()
	for name, c := range map[string]struct {
		data   string
		base   string
		expect error
	}{
		// Someone edited the file by hand since the console read it.
		"stale":   {file(gateway("edge", "Block")), Digest([]byte("other")), ErrConflict},
		"invalid": {file(gateway("edge", "Sometimes")), base, &RefusedError{}},
		"no json": {"{", base, &RefusedError{}},
		// A path the console was never given: it would read any file the
		// control plane can.
		"path": {`{"gateways":[{"name":"edge","listeners":[{"name":"https","port":8443,"tls":{"certificates":[
			{"certFile":"/etc/mxwaf/certs/a.crt","keyFile":"/root/.ssh/id_rsa"}]},"routes":[
			{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`, base, &RefusedError{}},
		"escape": {`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,"routes":[
			{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":443}],
			"tls":{"serverName":"web","caFile":"/etc/mxwaf/certs/../../shadow"}}}]}]}]}`, base, &RefusedError{}},
		"nested": {`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,"routes":[
			{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":443}],
			"tls":{"serverName":"web","caFile":"/etc/mxwaf/certs/sub/ca.pem"}}}]}]}]}`, base, &RefusedError{}},
	} {
		_, err := r.Write(ctx, []byte(c.data), c.base, true)
		var refused *RefusedError
		switch c.expect.(type) {
		case *RefusedError:
			if !errors.As(err, &refused) {
				t.Errorf("%s: %v", name, err)
			}
		default:
			if !errors.Is(err, c.expect) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	if got, _ := os.ReadFile(path); string(got) != string(old) {
		t.Error("file changed")
	}
	if h, _ := r.History(); len(h) != 0 {
		t.Errorf("history %v", h)
	}
}

// Uploaded files and paths the file already names are allowed; the check
// itself then reads them.
func TestWritePathsAllowed(t *testing.T) {
	ctx := context.Background()
	r, _, path := writer(t)
	dir := t.TempDir()
	r.UploadDir = dir
	writePair(t, dir)
	doc := func(ca string) string {
		return `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":443}],
		"tls":{"serverName":"web","caFile":"` + ca + `"}}}]}]}]}`
	}
	_, base, _ := r.Read()
	// Uploaded, but not there: refused before Envoy would refuse the
	// gateway's whole update over it.
	var refused *RefusedError
	if _, err := r.Write(ctx, []byte(doc(dir+"/absent.pem")), base, true); !errors.As(err, &refused) {
		t.Errorf("missing CA: %v", err)
	}
	if _, err := r.Write(ctx, []byte(doc(dir+"/tls.key")), base, true); !errors.As(err, &refused) {
		t.Errorf("a key as CA: %v", err)
	}
	w, err := r.Write(ctx, []byte(doc(dir+"/tls.crt")), base, true)
	digest := w.Digest
	if err != nil {
		t.Fatal(err)
	}
	// Moved out of the upload directory by hand: still fine to keep.
	elsewhere := t.TempDir()
	writePair(t, elsewhere)
	byHand := doc(elsewhere + "/tls.crt")
	write(t, path, byHand)
	_, base, _ = r.Read()
	if base == digest {
		t.Fatal("not changed")
	}
	if _, err := r.Write(ctx, []byte(strings.Replace(byHand, `"port":443`, `"port":8443`, 1)), base, true); err != nil {
		t.Errorf("kept path refused: %v", err)
	}
	// But not a new one next to it.
	_, base, _ = r.Read()
	if _, err := r.Write(ctx, []byte(doc(elsewhere+"/tls.key")), base, true); !errors.As(err, &refused) || !strings.Contains(err.Error(), "uploaded") {
		t.Errorf("new path outside uploads: %v", err)
	}
	// Once no longer named, a kept file naming it is refused by a plain
	// check but passes as a restore, as Restore would write it.
	if _, err := r.Write(ctx, []byte(doc(dir+"/tls.crt")), base, true); err != nil {
		t.Fatal(err)
	}
	h, _ := r.History()
	var kept string
	var keptData []byte
	for _, e := range h {
		if b, _ := r.HistoryFile(e.ID); strings.Contains(string(b), elsewhere) {
			kept, keptData = e.ID, b
			break
		}
	}
	if kept == "" {
		t.Fatal("no kept file names the hand-made path")
	}
	if _, err := r.CheckFile(ctx, keptData); !errors.As(err, &refused) {
		t.Errorf("plain check: %v", err)
	}
	if _, err := r.CheckRestore(ctx, kept); err != nil {
		t.Errorf("restore check: %v", err)
	}
	if _, err := r.CheckRestore(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

func TestHistoryIsBounded(t *testing.T) {
	ctx := context.Background()
	r, _, _ := writer(t)
	r.HistoryKeep = 3
	modes := []string{"Block", "Observe"}
	for i := range 6 {
		_, base, _ := r.Read()
		if _, err := r.Write(ctx, []byte(file(gateway("edge", modes[i%2]))), base, true); err != nil {
			t.Fatal(err)
		}
	}
	h, _ := r.History()
	if len(h) != 3 {
		t.Errorf("%d kept", len(h))
	}
	for _, id := range []string{"../x", "1-abc", h[0].ID + "/..", ""} {
		if _, err := r.HistoryFile(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	// A kept file altered on disk is not restored.
	if err := os.WriteFile(filepath.Join(r.HistoryDir, h[1].ID+".json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.HistoryFile(h[1].ID); err == nil {
		t.Error("altered entry read")
	}
}

func TestWriteNeedsHistory(t *testing.T) {
	r, _, _ := writer(t)
	r.HistoryDir = ""
	_, base, _ := r.Read()
	if _, err := r.Write(context.Background(), []byte(file(gateway("edge", "Block"))), base, true); !errors.Is(err, ErrNoHistory) {
		t.Error(err)
	}
}

// A backend's CA is sent inline, so a renewed CA file is a change to
// deliver though the configuration file is the same.
func TestCARenewalIsDelivered(t *testing.T) {
	ctx := context.Background()
	r, rec, path := newRunner(t)
	dir := t.TempDir()
	writePair(t, dir)
	write(t, path, `{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":443}],
		"tls":{"serverName":"web","caFile":"`+dir+`/tls.crt"}}}]}]}]}`)
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	first := rec.published["edge"]
	if err := r.Sync(ctx); !errors.Is(err, ErrUnchanged) {
		t.Fatalf("unchanged: %v", err)
	}
	writePair(t, dir)
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if rec.published["edge"] == first {
		t.Error("renewed CA not delivered")
	}
}

func TestWriteRelaxNeedsConfirming(t *testing.T) {
	ctx := context.Background()
	r, _, _ := writer(t)
	_, base, _ := r.Read()
	if _, err := r.Write(ctx, []byte(file(gateway("edge", "Block"))), base, true); err != nil {
		t.Fatal(err)
	}
	_, base, _ = r.Read()
	weaker := []byte(file(gateway("edge", "Observe")))
	rs, err := r.CheckFile(ctx, weaker)
	if err != nil || len(rs) == 0 {
		t.Fatalf("check: %v %v", rs, err)
	}
	var relax *RelaxError
	if _, err := r.Write(ctx, weaker, base, false); !errors.As(err, &relax) || len(relax.Relaxations) == 0 {
		t.Fatalf("unconfirmed: %v", err)
	}
	if _, now, _ := r.Read(); now != base {
		t.Fatal("refused write changed the file")
	}
	w, err := r.Write(ctx, weaker, base, true)
	if err != nil || len(w.Relaxations) == 0 {
		t.Fatalf("confirmed: %+v %v", w, err)
	}
	// Back to Block relaxes nothing.
	_, base, _ = r.Read()
	if w, err := r.Write(ctx, []byte(file(gateway("edge", "Block"))), base, false); err != nil || len(w.Relaxations) != 0 {
		t.Fatalf("stricter: %+v %v", w, err)
	}
}
