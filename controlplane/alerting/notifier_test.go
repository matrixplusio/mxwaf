package alerting

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

type fakeConfig struct {
	s   Settings
	sec Secrets
	err error
}

func (f *fakeConfig) Load(context.Context) (Settings, Secrets, error) { return f.s, f.sec, f.err }

type fakeSource struct {
	cat   string
	conds []Condition
	err   error
}

func (f *fakeSource) Category() string { return f.cat }
func (f *fakeSource) Check(context.Context, time.Time, Rules) ([]Condition, error) {
	return f.conds, f.err
}

// sink collects what the channels are sent.
type sink struct {
	mu   sync.Mutex
	got  []Message
	fail error
	ch   chan Message
}

func newSink() *sink { return &sink{ch: make(chan Message, 100)} }

func (s *sink) send(_ context.Context, _ Channel, _ Secrets, m Message) error {
	s.mu.Lock()
	err := s.fail
	s.mu.Unlock()
	if err == nil {
		s.ch <- m
	}
	return err
}

// next waits for the next message, or fails after a moment.
func (s *sink) next(t *testing.T) Message {
	t.Helper()
	select {
	case m := <-s.ch:
		return m
	case <-time.After(2 * time.Second):
		t.Fatal("nothing was sent")
		return Message{}
	}
}

func (s *sink) none(t *testing.T) {
	t.Helper()
	select {
	case m := <-s.ch:
		t.Fatalf("sent %+v", m)
	case <-time.After(50 * time.Millisecond):
	}
}

func testNotifier(src ...Source) (*Notifier, *sink, *fakeConfig) {
	cfg := &fakeConfig{s: Settings{Channels: []Channel{{ID: "ops", Type: TypeWebhook, Enabled: true}}}}
	out := newSink()
	n := &Notifier{Config: cfg, Sources: src, Log: logr.Discard(), PerMinute: 60000, Backoff: []time.Duration{time.Millisecond}}
	n.senders = senders{TypeWebhook: out.send, TypeEmail: out.send}
	return n, out, cfg
}

func cond(scope, severity string, d time.Duration) Condition {
	return Condition{Category: CategoryGateway, Scope: scope, Severity: severity, Summary: "s " + scope, For: d}
}

// A condition is sent once it has held its time and the group's wait has
// passed; its recovery after the group's interval; the two never together.
func TestNotifierFiresWaitsAndResolves(t *testing.T) {
	src := &fakeSource{cat: CategoryGateway, conds: []Condition{cond("infra/edge", SeverityCritical, 5*time.Minute)}}
	n, out, _ := testNotifier(src)
	ctx := context.Background()
	t0 := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	n.Step(ctx, t0)
	n.Step(ctx, t0.Add(4*time.Minute))
	n.Step(ctx, t0.Add(5*time.Minute))
	out.none(t)
	n.Step(ctx, t0.Add(5*time.Minute+29*time.Second))
	out.none(t)
	n.Step(ctx, t0.Add(5*time.Minute+30*time.Second))
	m := out.next(t)
	if len(m.Firing) != 1 || m.Firing[0].Scope != "infra/edge" || !m.Firing[0].Since.Equal(t0) {
		t.Fatalf("%+v", m)
	}
	// Recovered: told once, after the group's interval.
	src.conds = nil
	n.Step(ctx, t0.Add(6*time.Minute))
	n.Step(ctx, t0.Add(10*time.Minute))
	out.none(t)
	n.Step(ctx, t0.Add(10*time.Minute+30*time.Second))
	m = out.next(t)
	if len(m.Firing) != 0 || len(m.Resolved) != 1 || m.Resolved[0].ResolvedAt == nil {
		t.Fatalf("%+v", m)
	}
	n.Step(ctx, t0.Add(20*time.Minute))
	out.none(t)
	// A condition that comes and goes before its time is never sent.
	src.conds = []Condition{cond("infra/edge", SeverityCritical, 5*time.Minute)}
	n.Step(ctx, t0.Add(21*time.Minute))
	src.conds = nil
	n.Step(ctx, t0.Add(23*time.Minute))
	n.Step(ctx, t0.Add(40*time.Minute))
	out.none(t)
}

// What could not be looked at has not recovered; a rule turned off is
// dropped without a word.
func TestNotifierSourceErrorsAndRulesOff(t *testing.T) {
	src := &fakeSource{cat: CategoryGateway, conds: []Condition{cond("infra/edge", SeverityCritical, 0)}}
	n, out, cfg := testNotifier(src)
	ctx := context.Background()
	t0 := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	n.Step(ctx, t0)
	n.Step(ctx, t0.Add(time.Minute))
	out.next(t)
	src.conds, src.err = nil, errors.New("the API server is away")
	n.Step(ctx, t0.Add(10*time.Minute))
	n.Step(ctx, t0.Add(20*time.Minute))
	out.none(t)
	cfg.s.Rules.Gateway.Disabled = true
	src.err = nil
	n.Step(ctx, t0.Add(30*time.Minute))
	n.Step(ctx, t0.Add(40*time.Minute))
	out.none(t)
	// The settings unreadable: the last ones read stay.
	cfg.s.Rules.Gateway.Disabled = false
	src.conds = []Condition{cond("infra/other", SeverityWarning, 0)}
	n.Step(ctx, t0.Add(50*time.Minute))
	cfg.err = errors.New("unreadable")
	n.Step(ctx, t0.Add(51*time.Minute))
	if m := out.next(t); len(m.Firing) != 1 || m.Firing[0].Scope != "infra/other" {
		t.Errorf("%+v", m)
	}
}

// Many at once (review M-1): 21 tenants' gateways long broken, then the
// platform's own and its xDS certificate: the platform's are listed first,
// the tenants' folded into one line, nothing of the platform's left out.
func TestNotifierDigest(t *testing.T) {
	src := &fakeSource{cat: CategoryGateway}
	for i := range 21 {
		src.conds = append(src.conds, Condition{Category: CategoryGateway, Scope: fmt.Sprintf("tenant/gw-%02d (programmed)", i), Severity: SeverityCritical, Summary: "x", Kind: KindProgrammed})
	}
	n, out, _ := testNotifier(src)
	ctx := context.Background()
	t0 := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	n.Step(ctx, t0)
	n.Step(ctx, t0.Add(time.Minute))
	m := out.next(t)
	if !m.Digest || len(m.Firing) != 1 || m.Firing[0].Count != 21 || !strings.Contains(Render(m), "21 个租户网关未就绪 / 21 tenant gateways not Programmed") || !strings.Contains(Render(m), "告警 21 / firing 21") {
		t.Fatalf("tenants: %s", Render(m))
	}
	src.conds = append(src.conds,
		Condition{Category: CategoryGateway, Scope: "infra/edge (programmed)", Severity: SeverityCritical, Summary: "platform", Platform: true, Kind: KindProgrammed},
		Condition{Category: CategoryGateway, Scope: "infra/edge (uninspected_routes)", Severity: SeverityWarning, Summary: "platform", Platform: true, Kind: KindUninspected})
	n.Step(ctx, t0.Add(time.Hour))
	n.Step(ctx, t0.Add(time.Hour+time.Minute))
	m = out.next(t)
	if len(m.Firing) != 3 || m.Firing[0].Scope != "infra/edge (programmed)" || m.Firing[1].Scope != "infra/edge (uninspected_routes)" || m.Firing[2].Count != 21 || m.Omitted != 0 {
		t.Errorf("with the platform's: %s", Render(m))
	}
	out.none(t)
}

// Still firing: told again after the repeat; a channel taking critical
// alerts only is not told of warnings.
func TestNotifierRepeatAndSeverity(t *testing.T) {
	src := &fakeSource{cat: CategoryGateway, conds: []Condition{cond("gw/a", SeverityWarning, 0)}}
	n, out, cfg := testNotifier(src)
	cfg.s.Channels = append(cfg.s.Channels, Channel{ID: "pager", Type: TypeEmail, Enabled: true, MinSeverity: SeverityCritical, Categories: []string{CategoryGateway}})
	ctx := context.Background()
	t0 := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	n.Step(ctx, t0)
	n.Step(ctx, t0.Add(time.Minute))
	out.next(t)
	out.none(t)
	n.Step(ctx, t0.Add(3*time.Hour))
	out.none(t)
	n.Step(ctx, t0.Add(time.Minute+RepeatEvery))
	if m := out.next(t); len(m.Firing) != 1 {
		t.Errorf("%+v", m)
	}
	// Turns critical: both channels hear of it.
	src.conds = []Condition{cond("gw/a", SeverityCritical, 0)}
	n.Step(ctx, t0.Add(5*time.Hour))
	n.Step(ctx, t0.Add(5*time.Hour+time.Minute))
	out.next(t)
	out.next(t)
}

// Failures that may pass are tried again; others are recorded, once.
func TestNotifierRetries(t *testing.T) {
	src := &fakeSource{cat: CategoryGateway, conds: []Condition{cond("gw/a", SeverityWarning, 0)}}
	n, out, _ := testNotifier(src)
	out.fail = &sendError{msg: "503", retry: true}
	ctx := context.Background()
	t0 := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	n.Step(ctx, t0)
	n.Step(ctx, t0.Add(time.Minute))
	deadline := time.Now().Add(2 * time.Second)
	for {
		h := n.History()
		if len(h) >= 2 || time.Now().After(deadline) {
			if len(h) != 2 || h[0].Result != ResultFailed || h[1].Result != ResultRetrying || h[0].Attempt != 2 {
				t.Fatalf("%+v", h)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	n.stopWorkers()
}

// A test message goes to the channel given, now, and is recorded.
func TestNotifierTest(t *testing.T) {
	n, out, cfg := testNotifier()
	if err := n.Test(context.Background(), cfg.s, nil, "ops"); err != nil {
		t.Fatal(err)
	}
	if m := out.next(t); !m.Test || !strings.Contains(Render(m), "Test message") {
		t.Errorf("%+v", m)
	}
	if h := n.History(); len(h) != 1 || !h[0].Test || h[0].Result != ResultSent {
		t.Errorf("%+v", h)
	}
	if err := n.Test(context.Background(), cfg.s, nil, "nope"); err == nil {
		t.Error("a channel not set is sent to")
	}
}
