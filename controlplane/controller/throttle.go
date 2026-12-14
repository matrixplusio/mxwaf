package controller

import (
	"sync"
	"time"
)

// rejectionRecheck is how often a gateway is looked at again over what its
// proxies answer.
const rejectionRecheck = 10 * time.Second

// gatewayThrottle passes a signal on at most once per period per gateway. A
// signal inside the period is held, not dropped: the last change must still
// reach the status.
type gatewayThrottle struct {
	every time.Duration
	emit  func(string)

	mu      sync.Mutex
	last    map[string]time.Time
	waiting map[string]bool
}

func newGatewayThrottle(every time.Duration, emit func(string)) *gatewayThrottle {
	return &gatewayThrottle{every: every, emit: emit, last: map[string]time.Time{}, waiting: map[string]bool{}}
}

// forget drops what is kept of a gateway that is gone; a signal still
// waiting goes out and is answered by a Gateway that no longer exists.
func (t *gatewayThrottle) forget(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.waiting[key] {
		delete(t.last, key)
	}
}

// has reports whether anything is kept of key.
func (t *gatewayThrottle) has(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.last[key]
	return ok || t.waiting[key]
}

func (t *gatewayThrottle) signal(key string) {
	t.mu.Lock()
	if t.waiting[key] {
		t.mu.Unlock()
		return
	}
	wait := t.every - time.Since(t.last[key])
	if wait <= 0 {
		t.last[key] = time.Now()
		t.mu.Unlock()
		// Aside: emit may wait for a busy reconciler, and that must not keep
		// other gateways' signals from being taken.
		go t.emit(key)
		return
	}
	t.waiting[key] = true
	t.mu.Unlock()
	time.AfterFunc(wait, func() {
		t.mu.Lock()
		delete(t.waiting, key)
		t.last[key] = time.Now()
		t.mu.Unlock()
		t.emit(key)
	})
}
