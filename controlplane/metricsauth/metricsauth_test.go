package metricsauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestGuard(t *testing.T) {
	reached := 0
	h := Guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }))
	do := func(auth ...string) int {
		r := httptest.NewRequest("GET", "/metrics", nil)
		for _, a := range auth {
			r.Header.Add("Authorization", a)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := do("Bearer " + strings.Repeat("a", maxAuthorization)); c != http.StatusUnauthorized || reached != 0 {
		t.Errorf("oversized: %d, reached %d", c, reached)
	}
	if c := do("Bearer a", "Bearer b"); c != http.StatusUnauthorized || reached != 0 {
		t.Errorf("two headers: %d", c)
	}
	// The burst passes, then the rate limit answers.
	codes := map[int]int{}
	for range burst + 10 {
		codes[do("Bearer x")]++
	}
	if codes[http.StatusOK] != burst || codes[http.StatusTooManyRequests] != 10 {
		t.Errorf("%v", codes)
	}
}

func TestGuardBoundsInFlight(t *testing.T) {
	release := make(chan struct{})
	var started sync.WaitGroup
	started.Add(maxInFlight)
	h := Guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started.Done()
		<-release
	}))
	var done sync.WaitGroup
	for range maxInFlight {
		done.Add(1)
		go func() {
			defer done.Done()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/metrics", nil))
		}()
	}
	started.Wait()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("over the bound: %d", w.Code)
	}
	close(release)
	done.Wait()
}
