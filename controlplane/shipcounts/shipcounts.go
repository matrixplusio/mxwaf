// Package shipcounts is how a gateway's events sidecar tells the event store
// what became of the events it was given: its counters since it started,
// carried in one header of every batch it sends (docs/design/events.md).
// The header is optional both ways: a store from before it ignores it, and
// a sidecar from before it sends none. Who sends is never taken from it:
// the store files a report under the gateway its client certificate proves,
// and the report's instance only tells that gateway's pods apart.
package shipcounts

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Header carries the report.
const Header = "Mxwaf-Ship-Counts"

// MaxBytes bounds the header: a dozen numbers.
const MaxBytes = 1024

// MaxCount bounds a counter: the largest integer a JSON number holds
// exactly. No sidecar counts that far.
const MaxCount = 1 << 53

// Counters are the only counters a report may hold, by name: what the
// sidecar received from the WAF module and could not read, and for each of
// its outputs what was delivered and dropped, by reason.
var Counters = []string{
	"received", "invalid",
	"store_delivered", "store_buffer_full", "store_failed", "store_skipped",
	"kafka_delivered", "kafka_buffer_full", "kafka_failed",
}

// Report is one sidecar's report.
type Report struct {
	// Instance tells the gateway's pods apart: the sidecar's host name,
	// which is the pod's. Its own word, trusted within its gateway alone.
	Instance string
	// Started is when the sidecar started: its counters count from then.
	Started time.Time
	// Kafka says it also writes to Kafka.
	Kafka  bool
	Counts map[string]uint64
}

var instance = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$`)

// Instance makes a host name a valid instance, or "" when nothing is left.
func Instance(host string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(host) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' {
			b.WriteRune(c)
		}
	}
	s := strings.Trim(b.String(), "-.")
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-.")
	}
	if !instance.MatchString(s) {
		return ""
	}
	return s
}

// Format writes a report as the header's value, counters in a fixed order.
func Format(r Report) string {
	parts := []string{"v=1", "instance=" + r.Instance, "started=" + strconv.FormatInt(r.Started.Unix(), 10)}
	if r.Kafka {
		parts = append(parts, "kafka=1")
	}
	for _, k := range Counters {
		if v, ok := r.Counts[k]; ok {
			parts = append(parts, k+"="+strconv.FormatUint(v, 10))
		}
	}
	return strings.Join(parts, ";")
}

// ErrInvalid is a report that does not read whole.
var ErrInvalid = errors.New("the counts header is not valid")

// startedSlack and startedOldest bound when a sidecar may say it started: a
// clock somewhat ahead, and no further back than a year.
const (
	startedSlack  = 5 * time.Minute
	startedOldest = 366 * 24 * time.Hour
)

// Parse reads a header's value strictly: anything unknown, repeated, out of
// range or malformed refuses the whole report, never takes part of it.
func Parse(v string, now time.Time) (Report, error) {
	r := Report{Counts: map[string]uint64{}}
	if len(v) == 0 || len(v) > MaxBytes {
		return Report{}, ErrInvalid
	}
	parts := strings.Split(v, ";")
	if len(parts) > 3+1+len(Counters) {
		return Report{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, p := range parts {
		k, val, ok := strings.Cut(p, "=")
		if !ok || seen[k] {
			return Report{}, ErrInvalid
		}
		seen[k] = true
		switch {
		case k == "v":
			if val != "1" {
				return Report{}, ErrInvalid
			}
		case k == "instance":
			if !instance.MatchString(val) {
				return Report{}, ErrInvalid
			}
			r.Instance = val
		case k == "started":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n <= 0 {
				return Report{}, ErrInvalid
			}
			t := time.Unix(n, 0)
			if t.After(now.Add(startedSlack)) || t.Before(now.Add(-startedOldest)) {
				return Report{}, ErrInvalid
			}
			r.Started = t
		case k == "kafka":
			if val != "1" {
				return Report{}, ErrInvalid
			}
			r.Kafka = true
		case slices.Contains(Counters, k):
			// Digits only: no sign, no space, no leading +.
			if val == "" || strings.TrimLeft(val, "0123456789") != "" || len(val) > 16 {
				return Report{}, ErrInvalid
			}
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil || n > MaxCount {
				return Report{}, ErrInvalid
			}
			r.Counts[k] = n
		default:
			return Report{}, ErrInvalid
		}
	}
	if !seen["v"] || r.Instance == "" || r.Started.IsZero() {
		return Report{}, ErrInvalid
	}
	return r, nil
}

// Regressed says whether next, of the same sidecar run as prev, counts less
// than prev anywhere: counters only grow, and one that went back is not
// believed. A counter prev had and next lacks went back too.
func Regressed(prev, next Report) bool {
	for k, v := range prev.Counts {
		if n, ok := next.Counts[k]; !ok || n < v {
			return true
		}
	}
	return false
}
