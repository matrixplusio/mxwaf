package fileconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Paths lists every path on the host a configuration file names: the
// certificates and keys of its listeners, the CA files of its backends and
// the interface definitions of its policies. The control plane reads them,
// so a file written through the management API may only name paths the
// operator allowed (see filemode.Runner.Write); the file itself is checked
// by Parse, which this does not replace.
func Paths(data []byte) ([]string, error) {
	uses, err := PathUses(data)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(uses))
	for i, u := range uses {
		out[i] = u.Path
	}
	return out, nil
}

// PathUse is one place a configuration file names a path.
type PathUse struct {
	Path string
	// Where is "gateway/listener" for a certificate or key,
	// "gateway/route/backend" (the listener for a TCP route) for a CA file,
	// and "gateway" or "gateway/route" for an interface definition.
	Where string
}

// PathUses is Paths with where each one is named, in file order.
func PathUses(data []byte) ([]PathUse, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxSize)
	}
	var root fileRoot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, clip(err.Error()))
	}
	var out []PathUse
	add := func(p, where string) {
		if p != "" {
			out = append(out, PathUse{Path: p, Where: where})
		}
	}
	backend := func(where string, b *fileBackend) {
		if b != nil && b.TLS != nil {
			add(b.TLS.CAFile, where+"/"+b.Name)
		}
	}
	waf := func(where string, w *fileWAF) {
		if w != nil && w.Context != nil && w.Context.Definition != nil {
			add(w.Context.Definition.Path, where)
		}
	}
	for _, g := range root.Gateways {
		waf(g.Name, g.WAF)
		for _, l := range g.Listeners {
			lw := g.Name + "/" + l.Name
			if l.TLS != nil {
				for _, c := range l.TLS.Certificates {
					add(c.CertFile, lw)
					add(c.KeyFile, lw)
				}
			}
			if t := l.TCP; t != nil {
				backend(lw, t.Backend)
				for i := range t.Backends {
					backend(lw, &t.Backends[i].fileBackend)
				}
			}
			for _, r := range l.Routes {
				rw := g.Name + "/" + r.Name
				waf(rw, r.WAF)
				backend(rw, r.Backend)
				for i := range r.Backends {
					backend(rw, &r.Backends[i].fileBackend)
				}
			}
		}
	}
	return out, nil
}
