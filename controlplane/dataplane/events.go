package dataplane

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Events is where the WAF module writes its decision events (see
// docs/design/events.md). The zero value writes none.
type Events struct {
	// Log is "", "stdout", an absolute path the module appends to (a path
	// it cannot open makes it refuse the whole configuration), or "unix:"
	// and the absolute path of a datagram socket a receiver listens on,
	// sent to on a best-effort basis (docs/design/events.md).
	Log string
	// Detail is "ids" (the module's default) or "full". "full" quotes
	// request content into the events, credentials included.
	Detail string
	// Clean also writes decisions with nothing to say, and what the route or the
	// protocol leaves uninspected; these are otherwise counts only.
	Clean bool
	// Traffic, when set, has the module keep traffic statistics, sent with the
	// events (docs/design/traffic-stats.md).
	Traffic *Traffic
}

// DefaultEventLog is where events go unless told otherwise: every pass of what
// could not be judged is to leave a trace, and the module's writer drops rather
// than holds up a request.
const DefaultEventLog = "stdout"

const maxSocketPath = 107

func cleanAbs(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && plain(p)
}

// ErrBadEvents is returned for event settings that cannot be written.
var ErrBadEvents = errors.New("invalid event settings")

// Validate reports what is wrong with the settings.
func (e Events) Validate() error {
	switch sock, isSock := strings.CutPrefix(e.Log, "unix:"); {
	case e.Log == "" || e.Log == "stdout":
	case isSock:
		// A socket address holds 108 bytes on Linux, the terminating NUL
		// included; the module refuses a longer path, and with it the
		// whole configuration.
		if !cleanAbs(sock) || sock == "/" || len(sock) > maxSocketPath {
			return fmt.Errorf("%w: unix: takes a clean absolute path without blanks of at most %d bytes", ErrBadEvents, maxSocketPath)
		}
	case !cleanAbs(e.Log) || len(e.Log) > 4096:
		return fmt.Errorf("%w: the event log is stdout, unix: and a socket path, or a clean absolute path without blanks", ErrBadEvents)
	}
	switch e.Detail {
	case "", "ids", "full":
	default:
		return fmt.Errorf("%w: event detail is ids or full", ErrBadEvents)
	}
	if e.Log == "" && e.Detail != "" {
		return fmt.Errorf("%w: event detail without an event log", ErrBadEvents)
	}
	if e.Traffic != nil {
		if e.Log == "" {
			return fmt.Errorf("%w: traffic statistics without an event log", ErrBadEvents)
		}
		if err := e.Traffic.Validate(); err != nil {
			return err
		}
	}
	if e.Log == "" && e.Clean {
		return fmt.Errorf("%w: clean events without an event log", ErrBadEvents)
	}
	return nil
}

// lines are the settings as lines of the global configuration, or nothing
// when no events are written: a module that writes none needs no line.
func (e Events) lines() (string, error) {
	if err := e.Validate(); err != nil {
		return "", err
	}
	if e.Log == "" {
		return "", nil
	}
	s := "event_log " + e.Log + "\n"
	if e.Detail != "" {
		s += "event_detail " + e.Detail + "\n"
	}
	if e.Clean {
		s += "event_clean on\n"
	}
	t, err := e.Traffic.lines()
	if err != nil {
		return "", err
	}
	return s + t, nil
}
