package controller

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

func TestResolver(t *testing.T) {
	answer := map[string][]netip.Addr{"api.example.com": {netip.MustParseAddr("::ffff:203.0.113.8"), netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8")}}
	var asked []string
	r := NewResolver(logr.Discard())
	r.Resolve = func(_ context.Context, h string) ([]netip.Addr, error) {
		asked = append(asked, h)
		if a, ok := answer[h]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	ctx := context.Background()
	if _, _, ok := r.Lookup("api.example.com"); ok {
		t.Fatal("resolved before a round")
	}
	r.round(ctx)
	got, problem, ok := r.Lookup("api.example.com")
	if !ok || problem != "" || len(got) != 2 || got[0].String() != "203.0.113.7" || got[1].String() != "203.0.113.8" {
		t.Fatalf("%v %q %v", got, problem, ok)
	}
	select {
	case <-r.Changed():
	default:
		t.Error("no change told")
	}
	// Answered just now: not asked again in the next round.
	r.round(ctx)
	if len(asked) != 1 {
		t.Errorf("asked %v", asked)
	}
	// Failing: the last answer is kept for a while, then dropped.
	delete(answer, "api.example.com")
	r.entries["api.example.com"].good = time.Now().Add(-time.Minute)
	r.round(ctx)
	if got, problem, _ := r.Lookup("api.example.com"); len(got) != 2 || !strings.Contains(problem, "last had") {
		t.Errorf("stale kept: %v %q", got, problem)
	}
	r.entries["api.example.com"].good = time.Now().Add(-resolveStale)
	r.round(ctx)
	if got, problem, ok := r.Lookup("api.example.com"); len(got) != 0 || problem != "the name could not be resolved" || !ok {
		t.Errorf("stale dropped: %v %q", got, problem)
	}
	// Names nobody asks for are forgotten; there is a bound on them.
	r.entries["api.example.com"].asked = time.Now().Add(-2 * resolveForget)
	r.round(ctx)
	if len(r.entries) != 0 {
		t.Errorf("kept %v", r.entries)
	}
	for i := range MaxResolvedHosts {
		r.Lookup("h" + strconv.Itoa(i) + ".example.com")
	}
	if _, problem, ok := r.Lookup("one-more.example.com"); !ok || !strings.Contains(problem, "more than") {
		t.Errorf("over the bound: %q %v", problem, ok)
	}
}
