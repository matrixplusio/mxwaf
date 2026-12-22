package filemode

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review7 M-1: a definition the file gives no digest for is not listed as
// changed on every write: the new file's digest is worked out as the one
// in effect was.
func TestRelaxationsUnpinnedDefinition(t *testing.T) {
	r, _ := uploader(t)
	p := filepath.Join(r.UploadDir, "api.json")
	if err := os.WriteFile(p, []byte(`{"openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := `{"gateways":[{"name":"edge","waf":{"mode":"Block","context":{"mode":"Record","definition":{"path":"` + p + `"}}},"listeners":[{"name":"http","port":8080,"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
	writeDoc(t, r, doc)
	rs, err := r.CheckFile(context.Background(), []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 0 {
		t.Errorf("unchanged save listed: %+v", rs)
	}
	// The file changing is still a change.
	if err := os.WriteFile(p, []byte(`{"openapi":"3.0.0","info":{"title":"y","version":"2"},"paths":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err = r.CheckFile(context.Background(), []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 {
		t.Error("changed definition not listed")
	}
}

// Review8 H-1: a digest the file pins wrongly is listed, not hidden by the
// one worked out from the file.
func TestRelaxationsWronglyPinnedDefinition(t *testing.T) {
	r, _ := uploader(t)
	p := filepath.Join(r.UploadDir, "api.json")
	if err := os.WriteFile(p, []byte(`{"openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := func(pin string) string {
		return `{"gateways":[{"name":"edge","waf":{"mode":"Block","context":{"mode":"Record","definition":{"path":"` + p + `"` + pin + `}}},"listeners":[{"name":"http","port":8080,"routes":[{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}]}`
	}
	writeDoc(t, r, doc(""))
	wrong := doc(`,"sha256":"` + strings.Repeat("ab", 32) + `"`)
	rs, err := r.CheckFile(context.Background(), []byte(wrong))
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) == 0 || !strings.Contains(rs[0].What, "will not be used") {
		t.Errorf("wrong pin: %+v", rs)
	}
	if _, err := r.Write(context.Background(), []byte(wrong), currentDigest(t, r), false); err == nil {
		t.Error("written without a reason")
	}
}

func currentDigest(t *testing.T, r *Runner) string {
	t.Helper()
	_, base, _ := r.Read()
	return base
}
