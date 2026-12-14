package dataplane

import (
	"strings"
	"testing"
)

func TestRouteTextWaitingRoom(t *testing.T) {
	off := &RouteWAF{RouteNamespace: "shop", RouteName: "web", WaitingRoom: &WaitingRoom{ActiveUsers: 100, Share: 34, IdleSeconds: 300}}
	text, err := RouteText(off)
	if err != nil || !strings.Contains(text, "\nmode off\n") || !strings.Contains(text, "\nwaiting_room 34 300\n") {
		t.Errorf("off route: %q %v", text, err)
	}
	// Not written before the share is known, as for any module that lacks the key.
	off.WaitingRoom.Share = 0
	if text, _ := RouteText(off); strings.Contains(text, "waiting_room") {
		t.Errorf("written without a share: %q", text)
	}
	for _, bad := range []WaitingRoom{{Share: 1, IdleSeconds: 59}, {Share: 1, IdleSeconds: 3601}, {Share: 1_000_001, IdleSeconds: 300}} {
		if _, err := RouteText(&RouteWAF{WaitingRoom: &bad}); err == nil {
			t.Errorf("%+v written", bad)
		}
	}
}
