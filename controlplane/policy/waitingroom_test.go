package policy

import (
	"strings"
	"testing"
	"time"
)

func TestWaitingRoomProblems(t *testing.T) {
	for _, c := range []struct {
		w    WaitingRoom
		want string
	}{
		{WaitingRoom{ActiveUsers: 100}, ""},
		{WaitingRoom{ActiveUsers: 0}, ""},
		{WaitingRoom{ActiveUsers: 100, IdleTimeout: time.Minute}, ""},
		{WaitingRoom{ActiveUsers: 100, IdleTimeout: time.Hour}, ""},
		{WaitingRoom{ActiveUsers: -1}, "activeUsers"},
		{WaitingRoom{ActiveUsers: MaxWaitingRoomUsers + 1}, "activeUsers"},
		{WaitingRoom{ActiveUsers: 1, IdleTimeout: 59 * time.Second}, "idleTimeout"},
		{WaitingRoom{ActiveUsers: 1, IdleTimeout: time.Hour + time.Second}, "idleTimeout"},
		{WaitingRoom{ActiveUsers: 1, IdleTimeout: 90*time.Second + time.Millisecond}, "whole seconds"},
	} {
		got := strings.Join(c.w.problems(), "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.w, got, c.want)
		}
	}
}

func TestWaitingRoomInheritsWhole(t *testing.T) {
	parent := WAFSpec{WaitingRoom: &WaitingRoom{ActiveUsers: 100, IdleTimeout: 2 * time.Minute}}
	if got := (WAFSpec{}).Inherit(parent).WithDefaults().WaitingRoom; got == nil || got.ActiveUsers != 100 || got.IdleTimeout != 2*time.Minute {
		t.Errorf("inherited: %+v", got)
	}
	off := WAFSpec{WaitingRoom: &WaitingRoom{}}.Inherit(parent).WithDefaults().WaitingRoom
	if off.On() {
		t.Errorf("a route's 0 turns it off: %+v", off)
	}
	if got := (WAFSpec{WaitingRoom: &WaitingRoom{ActiveUsers: 5}}).WithDefaults().WaitingRoom; got.IdleTimeout != DefaultWaitingRoomIdle {
		t.Errorf("default idle: %v", got.IdleTimeout)
	}
}
