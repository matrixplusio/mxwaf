// Package eventkind says which of the module's events are kept in the event
// store. The gateway's sidecar asks it to save the bandwidth; the store asks it
// again, as it does not trust the sender. It is apart from both so that the
// sidecar need not carry the database driver.
package eventkind

import "strings"

// Fields are the parts of an event the answer depends on.
type Fields struct {
	Type    string
	Outcome string
	// Reason and Status are an uninspected event's: Status if it answered.
	Reason string
	Status bool
	// Signals are the ids of a decision's signals.
	Signals []string
	LeftOut int32
	Shorter bool
}

// OrdinaryReasons are what the configuration says is not inspected, on every
// request of that shape: no doubt about any request, and with response bodies
// off by default, an event for each. TestOrdinaryReasonsAreTheModules holds
// them to the module's source. Any other reason counts as let through unjudged.
// `tunnel` is not ordinary: what follows an upgrade (WebSocket) goes on
// uninspected for the life of the connection, so each one opened is kept.
var OrdinaryReasons = map[string]bool{
	"response-body-off": true, "response-body-type": true, "default-route-policy": true,
	"route-off": true, "no-route": true,
}

// reporting is a rule of the rule set's correlation file, RESPONSE-980: it
// reports the scores at the end of every transaction and has found nothing.
func reporting(id string) bool {
	return len(id) == 6 && strings.HasPrefix(id, "980")
}

// Security says the event is worth keeping: a request blocked or flagged, one
// with anything found about it, even if only recorded, or one let through
// unjudged. What is not known to be ordinary is kept: signals cut to fit the
// event may have been the ones that mattered, and an unknown outcome or reason is
// no reason to lose it. An unknown type says the same, as far as this goes: the
// sidecar sends it on, and the store, which cannot make a row of it, counts it as
// invalid, so that it is seen.
func (f Fields) Security() bool {
	switch f.Type {
	case "decision":
	case "uninspected":
		return f.Status || !OrdinaryReasons[f.Reason]
	default:
		return true
	}
	if f.Outcome != "allowed" || f.LeftOut > 0 || f.Shorter {
		return true
	}
	for _, id := range f.Signals {
		if !reporting(id) {
			return true
		}
	}
	return false
}
