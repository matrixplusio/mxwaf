package mgmtapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The raw request body is checked before anything decodes it. Go's JSON
// decoding ignores case in field names, takes the last of repeated keys and
// reads null and an absent field alike; in a policy, absent means "inherit
// from the layer above", so any of these would change what a policy says.

const maxDepth = 32

// strictParse reads one JSON value, refusing repeated keys, null, nesting
// deeper than maxDepth and anything after the value.
func strictParse(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := strictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON value")
	}
	return v, nil
}

func strictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("not valid JSON")
	}
	switch t := tok.(type) {
	case nil:
		return nil, errors.New("null is not accepted; leave the field out instead")
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, errors.New("not valid JSON")
				}
				k, _ := kt.(string)
				if _, dup := obj[k]; dup {
					return nil, fmt.Errorf("key %s is given twice", quoteKey(k))
				}
				v, err := strictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, errors.New("not valid JSON")
			}
			return obj, nil
		case '[':
			list := []any{}
			for dec.More() {
				v, err := strictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, errors.New("not valid JSON")
			}
			return list, nil
		}
	}
	return tok, nil
}

// checkFields refuses keys that are not, exactly, the JSON names of t's
// fields, at every level. Values are checked by decoding afterwards.
func checkFields(v any, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch val := v.(type) {
	case map[string]any:
		if t.Kind() != reflect.Struct {
			return fmt.Errorf("%s: an object is not expected here", path)
		}
		fields := jsonFields(t)
		for k, sub := range val {
			ft, ok := fields[k]
			if !ok {
				return fmt.Errorf("%s: unknown field %s (field names are case-sensitive)", path, quoteKey(k))
			}
			if err := checkFields(sub, ft, path+"."+k); err != nil {
				return err
			}
		}
	case []any:
		if t.Kind() != reflect.Slice {
			return fmt.Errorf("%s: a list is not expected here", path)
		}
		for i, sub := range val {
			if err := checkFields(sub, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// jsonFields maps the JSON names of a struct's fields to their types.
func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" || !f.IsExported() {
			continue
		}
		out[name] = f.Type
	}
	return out
}

func quoteKey(k string) string {
	if len(k) > 64 {
		k = k[:64]
	}
	return fmt.Sprintf("%q", k)
}

// body is a create or replace request, checked: metadata reduced to what
// the contract allows and equal to the path, and the spec as sent.
type body struct {
	Name            string
	ResourceVersion string
	Spec            json.RawMessage
	Audit           auditNote
}

// auditNote is what the caller asks the audit record to carry: why, and
// the event that prompted the write. Both are the caller's word, kept as
// given and never checked against the event store, so the record names
// them as such.
type auditNote struct {
	Reason string
	Event  string
}

const maxAuditReason = 500

// eventRef is a request id as events carry it.
var eventRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// readableReason accepts what reads the same wherever records are shown:
// letters, digits, punctuation, symbols and the plain space, a few marks
// on each letter. Everything else could break a line, hide text or pass
// for blank: controls, format characters, other separators, private and
// unassigned code points, fillers that look like nothing, stacked or
// enclosing marks. At least one letter or digit says something.
func readableReason(text string) bool {
	if utf8.RuneCountInString(text) > maxAuditReason || !utf8.ValidString(text) {
		return false
	}
	seen, base, marks := false, false, 0
	for _, r := range text {
		switch {
		case r == ' ':
			base = false
			continue
		case unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Me, r) || r == 0x034F || r == 0x17B4 || r == 0x17B5:
			// Marks that show nothing.
			return false
		case unicode.Is(unicode.M, r):
			marks++
			if !base || marks > 3 {
				return false
			}
			continue
		case blankLooking[r] || !unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S):
			return false
		}
		seen, base, marks = seen || unicode.In(r, unicode.L, unicode.N), true, 0
	}
	return seen
}

// blankLooking are letters and symbols that render as nothing.
var blankLooking = map[rune]bool{0x115F: true, 0x1160: true, 0x3164: true, 0xFFA0: true, 0x2800: true, 0xFFFC: true, 0x13441: true, 0x13442: true, 0x1D159: true}

func parseAuditNote(v any) (auditNote, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return auditNote{}, errors.New("audit is an object")
	}
	var out auditNote
	for k, val := range m {
		text, ok := val.(string)
		if !ok {
			return auditNote{}, fmt.Errorf("audit: %s is not a string", quoteKey(k))
		}
		switch k {
		case "reason":
			// Printed wherever records are read: no line breaks or other
			// controls that could pass for a second record.
			if !readableReason(text) {
				return auditNote{}, fmt.Errorf("audit: reason is 1 to %d characters of letters, digits, punctuation, symbols and spaces, not blank", maxAuditReason)
			}
			out.Reason = text
		case "event":
			if !eventRef.MatchString(text) {
				return auditNote{}, errors.New("audit: event is not a request id")
			}
			out.Event = text
		default:
			return auditNote{}, fmt.Errorf("audit: %s is not accepted", quoteKey(k))
		}
	}
	return out, nil
}

// parseBody checks a request body for kind at namespace/name. replace says
// whether metadata must carry the resourceVersion last read.
func parseBody(data []byte, specType reflect.Type, namespace, name string, replace bool) (body, error) {
	v, err := strictParse(data)
	if err != nil {
		return body{}, err
	}
	top, ok := v.(map[string]any)
	if !ok {
		return body{}, errors.New("the body is not an object")
	}
	for k := range top {
		if k != "metadata" && k != "spec" && k != "audit" {
			return body{}, fmt.Errorf("unknown field %s; only metadata, spec and audit are accepted", quoteKey(k))
		}
	}
	meta, ok := top["metadata"].(map[string]any)
	if !ok {
		return body{}, errors.New("metadata is required and is an object")
	}
	allowed := map[string]bool{"namespace": true, "name": true, "resourceVersion": replace}
	for k, val := range meta {
		if !allowed[k] {
			return body{}, fmt.Errorf("metadata: %s is not accepted", quoteKey(k))
		}
		if _, ok := val.(string); !ok {
			return body{}, fmt.Errorf("metadata: %s is not a string", quoteKey(k))
		}
	}
	// The path decides which object is meant; a body that says otherwise
	// is a mistake, not a second way to name it. A create has no name in
	// its path, so the body's is taken, if it is a valid name.
	metaName, _ := meta["name"].(string)
	if meta["namespace"] != namespace || (name != "" && metaName != name) {
		return body{}, errors.New("metadata.namespace and metadata.name must equal the path")
	}
	if len(metaName) > 253 || !objectName.MatchString(metaName) {
		return body{}, errors.New("metadata.name is not a valid name")
	}
	out := body{Name: metaName}
	if replace {
		rv, _ := meta["resourceVersion"].(string)
		if rv == "" || len(rv) > 64 {
			return body{}, errors.New("metadata.resourceVersion, as last read, is required")
		}
		out.ResourceVersion = rv
	}
	spec, ok := top["spec"].(map[string]any)
	if !ok {
		return body{}, errors.New("spec is required and is an object")
	}
	if err := checkFields(spec, specType, "spec"); err != nil {
		return body{}, err
	}
	// The spec as sent goes on to the API server; it was checked above, so
	// what Go's decoder would read loosely cannot be in it.
	var raw struct {
		Spec json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return body{}, errors.New("not valid JSON")
	}
	out.Spec = raw.Spec
	if a, ok := top["audit"]; ok {
		if out.Audit, err = parseAuditNote(a); err != nil {
			return body{}, err
		}
	}
	return out, nil
}
