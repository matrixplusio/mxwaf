package alerting

import (
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Results of a delivery.
const (
	ResultSent     = "sent"
	ResultFailed   = "failed"
	ResultRetrying = "retrying"
	ResultDropped  = "dropped"
)

// HistorySize bounds the deliveries kept; they are in memory, and gone at
// a restart.
const HistorySize = 200

// Delivery is one try at sending a message, as the settings page shows it.
// It never holds a URL, key or password: Detail is the error's text, which
// the senders keep free of them.
type Delivery struct {
	Time     time.Time `json:"time"`
	Channel  string    `json:"channel"`
	Type     string    `json:"type"`
	Category string    `json:"category"`
	// Alerts the message carried, those a digest left out included.
	Alerts  int    `json:"alerts"`
	Test    bool   `json:"test,omitempty"`
	Digest  bool   `json:"digest,omitempty"`
	Attempt int    `json:"attempt"`
	Result  string `json:"result"`
	// Code is the platform's error code, when it gave one.
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type history struct {
	mu    sync.Mutex
	items []Delivery
}

func (h *history) add(d Delivery) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.items = append(h.items, d)
	if len(h.items) > HistorySize {
		h.items = h.items[len(h.items)-HistorySize:]
	}
}

func (h *history) list() []Delivery {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Delivery, len(h.items))
	for i, d := range h.items {
		out[len(h.items)-1-i] = d
	}
	return out
}

// record keeps a delivery and counts it.
func (n *Notifier) record(now time.Time, c Channel, m Message, err error, attempt int, retrying bool) {
	d := Delivery{Time: now, Channel: c.ID, Type: c.Type, Category: m.Category, Alerts: len(m.Firing) + len(m.Resolved) + m.Omitted,
		Test: m.Test, Digest: m.Digest, Attempt: attempt, Result: ResultSent}
	switch {
	case err == nil:
	case retrying:
		d.Result = ResultRetrying
	default:
		d.Result = ResultFailed
	}
	if err != nil {
		d.Detail = clean(err.Error(), 300)
		var se *sendError
		if errors.As(err, &se) {
			d.Code = clean(se.code, 32)
		}
	}
	sentTotal.WithLabelValues(c.Type, d.Result).Inc()
	n.history.add(d)
}

// clean keeps printable text, at most max bytes, whole characters.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	return truncateUTF8(s, max)
}

// truncateUTF8 cuts s to at most max bytes without splitting a character.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
