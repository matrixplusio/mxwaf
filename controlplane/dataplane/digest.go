package dataplane

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// RulesDigest computes the digest the WAF module checks a rule path
// against, by the module's rule (docs/design/envoy-module.md, section 5): for
// a file, the SHA-256 of its content; for a directory, the SHA-256 of one line
// per entry directly in it whose name does not start with a dot and ends in a
// lower-case .conf or .data, sorted by name as bytes, each line being the
// name, a NUL byte, the SHA-256 of the file in lower-case hex, and a newline.
// Links are followed; an entry taken must be a regular file, and its name
// valid UTF-8. Entries not taken are not checked either.
func RulesDigest(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return fileDigest(path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		// Hidden entries are not rules. This keeps out the "..data" and
		// "..<timestamp>" entries of a Kubernetes ConfigMap volume, whose
		// visible names are links into them.
		if strings.HasPrefix(name, ".") {
			continue
		}
		if ext := extension(name); ext != "conf" && ext != "data" {
			continue
		}
		// The module reads the names as text; one that is not valid UTF-8
		// would be hashed differently on the two sides.
		if !utf8.ValidString(name) {
			return "", fmt.Errorf("%s: file name is not valid UTF-8", filepath.Join(path, clipText(name)))
		}
		// Links are followed, as the module follows them: a Kubernetes
		// volume made from a ConfigMap is all links. What a counted name
		// resolves to must be a regular file.
		info, err := os.Stat(filepath.Join(path, name))
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a regular file", filepath.Join(path, name))
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		// The module refuses a rule directory with nothing to load.
		return "", fmt.Errorf("%s: no .conf or .data files", path)
	}
	// Byte order, as the module sorts.
	slices.SortFunc(names, func(a, b string) int { return bytes.Compare([]byte(a), []byte(b)) })
	var lines strings.Builder
	for _, name := range names {
		d, err := fileDigest(filepath.Join(path, name))
		if err != nil {
			return "", err
		}
		lines.WriteString(name + "\x00" + d + "\n")
	}
	sum := sha256.Sum256([]byte(lines.String()))
	return hex.EncodeToString(sum[:]), nil
}

// extension mirrors how the module reads a file's extension: the text after
// the last dot, unless the name has no dot after its first character, so that
// ".conf" has none.
func extension(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i <= 0 {
		return ""
	}
	return name[i+1:]
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
