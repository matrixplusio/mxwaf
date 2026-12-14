package mgmtapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"sync"
	"time"
)

// Auditor receives audit records. It is not a log: a record must not be
// lost to a log level or a missing sink, so writes are not served without
// one (see Handler).
type Auditor interface {
	Record(fields map[string]any)
}

// JSONLines writes each record as one JSON line, in one write, so that
// records of concurrent requests do not mix.
type JSONLines struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// NewJSONLines writes records to w.
func NewJSONLines(w io.Writer) *JSONLines { return &JSONLines{w: w, now: time.Now} }

// Record implements Auditor.
func (j *JSONLines) Record(fields map[string]any) {
	if b, _, ok := j.encode(fields); ok {
		j.write(b)
	}
}

// encode stamps the record and gives the one line written for it, with the
// time it was stamped with.
func (j *JSONLines) encode(fields map[string]any) ([]byte, time.Time, bool) {
	now := j.now().UTC()
	fields["audit"] = "mxwaf-management-api"
	fields["time"] = now.Format(time.RFC3339Nano)
	b, err := json.Marshal(fields)
	if err != nil {
		return nil, now, false
	}
	// The line as a whole must stay under what container runtimes split
	// at: the specs, escaped inside it, give way to their digests.
	// The caller's note gives way before the specs, the record of what
	// changed; when the specs give way anyway, it is kept.
	if len(b) > maxAuditLine {
		note := map[string]any{}
		for _, key := range []string{"callerReason", "callerEvent"} {
			if v, ok := fields[key]; ok {
				note[key] = v
				delete(fields, key)
			}
		}
		if b, err = json.Marshal(fields); err != nil {
			return nil, now, false
		}
		if len(b) > maxAuditLine {
			for _, key := range []string{"before", "after"} {
				if v, ok := fields[key].(string); ok {
					delete(fields, key)
					sum := sha256.Sum256([]byte(v))
					fields[key+"Bytes"] = len(v)
					fields[key+"SHA256"] = hex.EncodeToString(sum[:])
				}
			}
			maps.Copy(fields, note)
		} else {
			for key := range note {
				fields[key+"Dropped"] = true
			}
		}
		if b, err = json.Marshal(fields); err != nil {
			return nil, now, false
		}
	}
	return b, now, true
}

func (j *JSONLines) write(b []byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, _ = j.w.Write(append(b, '\n'))
}

// maxAuditSpec bounds a spec written whole into a record: container
// runtimes split longer lines, and a split record is a lost one. A longer
// spec is recorded by its length and digest.
const maxAuditSpec = 16 << 10

// maxAuditLine leaves room under the 16 KiB at which runtimes split lines
// for the prefix they add.
const maxAuditLine = 15 << 10

func auditSpec(fields map[string]any, key string, spec []byte) {
	if len(spec) <= maxAuditSpec {
		fields[key] = string(spec)
		return
	}
	sum := sha256.Sum256(spec)
	fields[key+"Bytes"] = len(spec)
	fields[key+"SHA256"] = hex.EncodeToString(sum[:])
}
