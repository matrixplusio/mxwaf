package filemode

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// maxChanges bounds the summary a write's audit record keeps, and
// maxChangeLen each line of it: the names in a path are the file's own.
const (
	maxChanges   = 30
	maxChangeLen = 256
)

// Changes says, by where in the file, what a write changed: a path such as
// gateways[main].ipGroups[office] with added, removed or changed. Entries of
// a list are named by their name field when every one has a distinct one,
// by position otherwise. It never says what a value was or became: the file
// holds certificate and key paths, and the audit keeps only where.
func Changes(before, after []byte) []string {
	var b, a any
	if json.Unmarshal(before, &b) != nil {
		b = nil
	}
	if json.Unmarshal(after, &a) != nil {
		return nil
	}
	var out []string
	diff("", b, a, &out)
	for i, c := range out {
		if len(c) > maxChangeLen {
			out[i] = strings.ToValidUTF8(c[:maxChangeLen], "") + "…"
		}
	}
	if len(out) > maxChanges {
		n := len(out) - maxChanges
		out = append(out[:maxChanges], fmt.Sprintf("… %d more", n))
	}
	return out
}

func diff(path string, b, a any, out *[]string) {
	switch {
	case b == nil && a == nil:
		return
	case b == nil:
		*out = append(*out, at(path)+": added")
		return
	case a == nil:
		*out = append(*out, at(path)+": removed")
		return
	}
	bm, bok := b.(map[string]any)
	am, aok := a.(map[string]any)
	if bok && aok {
		keys := map[string]bool{}
		for k := range bm {
			keys[k] = true
		}
		for k := range am {
			keys[k] = true
		}
		for _, k := range sorted(keys) {
			diff(join(path, k), bm[k], am[k], out)
		}
		return
	}
	bl, bok := b.([]any)
	al, aok := a.([]any)
	if bok && aok {
		bn, bnamed := byName(bl)
		an, anamed := byName(al)
		if bnamed && anamed {
			keys := map[string]bool{}
			for k := range bn {
				keys[k] = true
			}
			for k := range an {
				keys[k] = true
			}
			for _, k := range sorted(keys) {
				diff(path+"["+k+"]", bn[k], an[k], out)
			}
			// Order can matter: routes equally specific are tried in the
			// file's order (review L-2).
			if !sameOrder(bl, al, bn, an) {
				*out = append(*out, at(path)+": reordered")
			}
			return
		}
		if !same(b, a) {
			*out = append(*out, at(path)+": changed")
		}
		return
	}
	if !same(b, a) {
		*out = append(*out, at(path)+": changed")
	}
}

// byName keys a list by its entries' name fields, when every entry has a
// distinct one.
func byName(l []any) (map[string]any, bool) {
	m := make(map[string]any, len(l))
	for _, e := range l {
		o, ok := e.(map[string]any)
		if !ok {
			return nil, false
		}
		n, ok := o["name"].(string)
		if !ok || n == "" {
			return nil, false
		}
		if _, dup := m[n]; dup {
			return nil, false
		}
		m[n] = o
	}
	return m, true
}

// sameOrder says whether the entries both lists have come in the same
// order in each.
func sameOrder(bl, al []any, bn, an map[string]any) bool {
	common := func(l []any, other map[string]any) []string {
		var names []string
		for _, e := range l {
			n := e.(map[string]any)["name"].(string)
			if _, ok := other[n]; ok {
				names = append(names, n)
			}
		}
		return names
	}
	x, y := common(bl, an), common(al, bn)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func same(b, a any) bool {
	x, err1 := json.Marshal(b)
	y, err2 := json.Marshal(a)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func at(path string) string {
	if path == "" {
		return "(file)"
	}
	return path
}

func sorted(keys map[string]bool) []string {
	out := make([]string, 0, len(keys))
	for k := range keys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
