package fileconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func contextFile(path, sum, otherSum string) string {
	return `{"gateways":[{"name":"edge","waf":{"context":{"mode":"Block","definition":{"path":"` + path + `","sha256":"` + sum + `","base":"/api"},"unknownParameters":"Block"}},
	 "listeners":[{"name":"http","port":8080,"routes":[
	 {"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]},
	  "waf":{"context":{"definition":{"path":"` + path + `","sha256":"` + otherSum + `"}}}}]}]}]}`
}

func TestContextInFile(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	gws, err := Parse([]byte(contextFile("/etc/mxwaf/openapi/shop.json", sum, sum)))
	if err != nil {
		t.Fatal(err)
	}
	g := gws[0]
	sys := g.Policies[0].Spec
	if sys.Context != policy.ContextBlock || sys.UnknownParameters != policy.UnknownBlock || sys.Definition.Ref != "/etc/mxwaf/openapi/shop.json" || sys.Definition.Base != "/api" {
		t.Errorf("%+v", sys)
	}
	if d, err := g.Definitions.Resolve("/etc/mxwaf/openapi/shop.json"); err != nil || d.SHA256 != sum || d.Path != "/etc/mxwaf/openapi/shop.json" {
		t.Errorf("%+v %v", d, err)
	}
	if _, err := g.Definitions.Resolve("/other.json"); err == nil {
		t.Error("a path the file does not name resolved")
	}
	for name, content := range map[string]string{
		"two digests":   contextFile("/etc/mxwaf/openapi/shop.json", sum, strings.Repeat("cd", 32)),
		"relative path": contextFile("openapi/shop.json", "", ""),
		"bad digest":    contextFile("/etc/x.json", "ABC", "ABC"),
	} {
		if _, err := Parse([]byte(content)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A definition readable here gets its digest when the file gives none, and
// one the module would refuse closes its routes; one not readable here is
// reported as not pinned.
func TestReadDefinitions(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", `{"openapi":"3.0.3","paths":{"/items":{}}}`)
	plain := write("plain.json", `{}`)
	sum := sha256.Sum256([]byte(`{"openapi":"3.0.3","paths":{"/items":{}}}`))
	g := Gateway{Definitions: Definitions{
		good:                      {},
		plain:                     {},
		write("other.json", "{}"): {SHA256: strings.Repeat("ab", 32)},
		"/nowhere/shop.json":      {},
		"/nowhere/pinned.json":    {SHA256: strings.Repeat("cd", 32)},
	}}
	unpinned := ReadDefinitions(context.Background(), &g, nil, nil)
	if len(unpinned) != 1 || unpinned[0] != "/nowhere/shop.json" {
		t.Errorf("unpinned %v", unpinned)
	}
	if d, err := g.Definitions.Resolve(good); err != nil || d.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("good: %+v %v", d, err)
	}
	if _, err := g.Definitions.Resolve(plain); err == nil || !strings.Contains(err.Error(), "openapi") {
		t.Errorf("plain: %v", err)
	}
	if _, err := g.Definitions.Resolve(filepath.Join(dir, "other.json")); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Errorf("other digest: %v", err)
	}
	if d, err := g.Definitions.Resolve("/nowhere/pinned.json"); err != nil || d.SHA256 != strings.Repeat("cd", 32) {
		t.Errorf("pinned: %+v %v", d, err)
	}
}

// Unchanged files are not read again, a changed one is, and a FIFO does not
// hold up the poll.
func TestDefinitionCacheAndFIFO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(path, []byte(`{"openapi":"3.0.3","paths":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var c DefinitionCache
	first, problem, err := c.read(context.Background(), path, nil)
	if err != nil || problem != "" {
		t.Fatalf("read: %q %v", problem, err)
	}
	c.files[path] = cachedDefinition{info: c.files[path].info, sha256: "from the cache"}
	if got, _, _ := c.read(context.Background(), path, nil); got != "from the cache" {
		t.Errorf("read again: %q", got)
	}
	if err := os.WriteFile(path, []byte(`{"openapi":"2.0","paths":{}, "x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, problem, err := c.read(context.Background(), path, nil)
	if err != nil || got == first || got == "from the cache" || problem == "" {
		t.Errorf("after a change: %q %q %v", got, problem, err)
	}

	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readRegular(fifo, 10); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on a FIFO")
	}
}
