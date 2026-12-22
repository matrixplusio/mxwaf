// Package retention is how long a host keeps its events, its audit
// records' copy and its access log, as set through the management API (docs/design/host.md):
// one file of the control plane's own, which the event store and the control
// plane read again at each round of deletion, so that a change needs no
// restart and no service is given the right to restart another.
//
// Unset fields leave the services' own flags. A file that cannot be read
// deletes nothing: falling back to a shorter flag would delete for good
// what a longer setting was keeping.
package retention

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// Key is the key the settings are kept under in the file's one object.
const Key = "retention.json"

// The bounds, those of the services' flags.
const (
	MinEventsHours = 1
	MaxEventsHours = 8760
	MinAuditHours  = 24
	MaxAuditHours  = 87600
	maxFile        = 1 << 20
	maxStored      = 4 << 10
)

// The access log's bounds and defaults: the control plane keeps it on the
// host by age, the size bound protecting the disk; whichever is reached
// first deletes the oldest files.
const (
	MinAccessLogHours     = 1
	MaxAccessLogHours     = 8760
	DefaultAccessLogHours = 168
	MinAccessLogMiB       = 64
	MaxAccessLogMiB       = 102400
	DefaultAccessLogMiB   = 4096
)

// Settings are what may be set, in whole hours (the access log's size in
// MiB); zero is unset.
type Settings struct {
	EventsHours int64 `json:"eventsHours,omitempty"`
	AuditHours  int64 `json:"auditHours,omitempty"`
	// AccessLogHours and AccessLogMaxMiB bound the access log; unset, the
	// defaults. AccessLogOff stops writing it: what is kept stays until
	// its age or the size bound removes it.
	AccessLogHours  int64 `json:"accessLogHours,omitempty"`
	AccessLogMaxMiB int64 `json:"accessLogMaxMiB,omitempty"`
	AccessLogOff    bool  `json:"accessLogOff,omitempty"`
}

// AccessLog is the access log's settings in effect, defaults filled in.
type AccessLog struct {
	On       bool
	Age      time.Duration
	MaxBytes int64
}

// AccessLog gives the access log's settings in effect.
func (s Settings) AccessLog() AccessLog {
	h, m := s.AccessLogHours, s.AccessLogMaxMiB
	if h == 0 {
		h = DefaultAccessLogHours
	}
	if m == 0 {
		m = DefaultAccessLogMiB
	}
	return AccessLog{On: !s.AccessLogOff, Age: time.Duration(h) * time.Hour, MaxBytes: m << 20}
}

// IsZero says nothing is set.
func (s Settings) IsZero() bool { return s == Settings{} }

// Problems lists what is wrong; nil when valid.
func (s Settings) Problems() []string {
	var out []string
	if h := s.EventsHours; h != 0 && (h < MinEventsHours || h > MaxEventsHours) {
		out = append(out, fmt.Sprintf("eventsHours must be from %d to %d", MinEventsHours, MaxEventsHours))
	}
	if h := s.AuditHours; h != 0 && (h < MinAuditHours || h > MaxAuditHours) {
		out = append(out, fmt.Sprintf("auditHours must be from %d to %d", MinAuditHours, MaxAuditHours))
	}
	if h := s.AccessLogHours; h != 0 && (h < MinAccessLogHours || h > MaxAccessLogHours) {
		out = append(out, fmt.Sprintf("accessLogHours must be from %d to %d", MinAccessLogHours, MaxAccessLogHours))
	}
	if m := s.AccessLogMaxMiB; m != 0 && (m < MinAccessLogMiB || m > MaxAccessLogMiB) {
		out = append(out, fmt.Sprintf("accessLogMaxMiB must be from %d to %d", MinAccessLogMiB, MaxAccessLogMiB))
	}
	return out
}

// Events and Audit give the durations set, false when unset.
func (s Settings) Events() (time.Duration, bool) {
	return time.Duration(s.EventsHours) * time.Hour, s.EventsHours != 0
}
func (s Settings) Audit() (time.Duration, bool) {
	return time.Duration(s.AuditHours) * time.Hour, s.AuditHours != 0
}

// Parse reads stored settings, strictly: an unknown field or a value out of
// bounds is an error, never read as unset.
func Parse(b []byte) (Settings, error) {
	var s Settings
	if len(b) > maxStored {
		return s, errors.New("the retention settings are too long")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("the retention settings: %w", err)
	}
	// One value only: a second one would be read by no one (review L-4).
	if _, err := dec.Token(); err != io.EOF {
		return Settings{}, errors.New("the retention settings: more than one JSON value")
	}
	if p := s.Problems(); len(p) > 0 {
		return Settings{}, fmt.Errorf("the retention settings: %s", p[0])
	}
	return s, nil
}

// Encode is the stored form; nil for unset settings.
func Encode(s Settings) []byte {
	if s.IsZero() {
		return nil
	}
	b, _ := json.Marshal(s)
	return b
}

// ErrNotThere is a file not made yet: nothing was ever set.
var ErrNotThere = errors.New("no retention settings file")

// ReadFile reads the settings from the control plane's file (the format of
// alerting.FileObjects: one object's data under "configMap"), refusing a
// file anyone but its owner, this service's user, may read or change.
func ReadFile(path string) (Settings, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return Settings{}, ErrNotThere
	}
	if err != nil {
		return Settings{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Settings{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return Settings{}, fmt.Errorf("%s must be a regular file of mode 0600", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return Settings{}, fmt.Errorf("%s must belong to this service's user", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return Settings{}, err
	}
	if len(b) > maxFile {
		return Settings{}, fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	var doc struct {
		ConfigMap struct {
			Data map[string]string `json:"data"`
		} `json:"configMap"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Settings{}, fmt.Errorf("%s: %w", path, err)
	}
	raw := doc.ConfigMap.Data[Key]
	if raw == "" {
		return Settings{}, nil
	}
	return Parse([]byte(raw))
}

// Source reads the file at each call, for a service's rounds of deletion.
type Source struct {
	Path string
	// Warn is told of a failure, once per distinct failure.
	Warn func(error)

	mu   sync.Mutex
	last string
}

// Read gives the settings, and false when the file cannot be read: the
// caller then deletes nothing this round.
func (s *Source) Read() (Settings, bool) {
	set, err := ReadFile(s.Path)
	if errors.Is(err, ErrNotThere) {
		set, err = Settings{}, nil
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if msg != s.last {
		if msg != "" && s.Warn != nil {
			s.Warn(err)
		}
		s.last = msg
	}
	return set, err == nil
}
