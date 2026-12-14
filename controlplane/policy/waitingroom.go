package policy

import (
	"fmt"
	"time"
)

// WaitingRoom limits how many people are on a route at once; the others
// wait in turn (docs/design/waiting-room.md). It manages load, not attacks.
type WaitingRoom struct {
	// ActiveUsers is the route's number across all its proxies; 0 is off.
	ActiveUsers int64
	// IdleTimeout is how long without a request before someone counts as
	// gone; 0 is the default.
	IdleTimeout time.Duration
}

const (
	MaxWaitingRoomUsers    = 1_000_000
	MinWaitingRoomIdle     = time.Minute
	MaxWaitingRoomIdle     = time.Hour
	DefaultWaitingRoomIdle = 5 * time.Minute
)

// On reports whether the room lets people in by number.
func (w *WaitingRoom) On() bool { return w != nil && w.ActiveUsers > 0 }

func (w *WaitingRoom) withDefaults() *WaitingRoom {
	if w == nil {
		return nil
	}
	c := *w
	if c.IdleTimeout == 0 {
		c.IdleTimeout = DefaultWaitingRoomIdle
	}
	return &c
}

func (w *WaitingRoom) problems() []string {
	if w == nil {
		return nil
	}
	var out []string
	if w.ActiveUsers < 0 || w.ActiveUsers > MaxWaitingRoomUsers {
		out = append(out, fmt.Sprintf("waiting room: activeUsers is 0 (off) to %d", MaxWaitingRoomUsers))
	}
	if w.IdleTimeout != 0 && (w.IdleTimeout < MinWaitingRoomIdle || w.IdleTimeout > MaxWaitingRoomIdle) {
		out = append(out, fmt.Sprintf("waiting room: idleTimeout is %s to %s", MinWaitingRoomIdle, MaxWaitingRoomIdle))
	}
	if w.IdleTimeout%time.Second != 0 {
		out = append(out, "waiting room: idleTimeout is whole seconds")
	}
	return out
}
