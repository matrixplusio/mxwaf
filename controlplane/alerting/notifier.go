package alerting

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/go-logr/logr"
)

// Condition is something a source finds wrong now. The same Category and
// Scope are the same alert from one look to the next.
type Condition struct {
	Category string
	// Scope is what it is about: a gateway, a namespace, a certificate.
	Scope    string
	Severity string
	// Summary says what is wrong, for people; Metric names what an
	// installation watching with Prometheus would see it by.
	Summary string
	Metric  string
	// For is how long it must hold before it is sent.
	For time.Duration
	// Platform: about the installation itself (the control plane, its
	// certificates, its namespace's gateways, the event store), listed
	// before any tenant's (review M-1).
	Platform bool
	// Kind is what sort of thing is wrong, by which a digest folds tenants'
	// alerts into one line.
	Kind string
}

func (c Condition) key() string { return c.Category + "\x00" + c.Scope }

// Source looks at one category. An error leaves that category's alerts as
// they were: what could not be looked at has not recovered.
type Source interface {
	Category() string
	Check(ctx context.Context, now time.Time, r Rules) ([]Condition, error)
}

// ConfigReader gives the settings and the Secret's data.
type ConfigReader interface {
	Load(ctx context.Context) (Settings, Secrets, error)
}

// Alert is a condition that held long enough, as sent.
type Alert struct {
	Category   string     `json:"category"`
	Scope      string     `json:"scope"`
	Severity   string     `json:"severity"`
	Status     string     `json:"status"`
	Summary    string     `json:"summary"`
	Metric     string     `json:"metric,omitempty"`
	Since      time.Time  `json:"since"`
	ResolvedAt *time.Time `json:"resolvedAt,omitempty"`
	Platform   bool       `json:"platform,omitempty"`
	Kind       string     `json:"kind,omitempty"`
	// Count, in a digest, is how many tenants' alerts of this kind the line
	// stands for.
	Count int `json:"count,omitempty"`
}

// Statuses of an alert and of a message.
const (
	StatusFiring   = "firing"
	StatusResolved = "resolved"
)

// Message is what one channel is sent at once: one category's alerts.
type Message struct {
	Category string
	Firing   []Alert
	Resolved []Alert
	// Omitted are alerts left out of a digest.
	Omitted int
	Digest  bool
	Test    bool
	At      time.Time
	Console string
}

// Timing, as Alertmanager's group_wait, group_interval, repeat_interval.
const (
	GroupWait     = 30 * time.Second
	GroupInterval = 5 * time.Minute
	RepeatEvery   = 4 * time.Hour
	// DigestOver alerts in one message make it a digest of DigestTop.
	DigestOver = 20
	DigestTop  = 10
)

type tracked struct {
	cond     Condition
	since    time.Time
	firing   bool
	resolved *time.Time
}

type group struct {
	dirtySince time.Time
	lastFlush  time.Time
}

// Notifier looks at the sources every Every, and sends what changed to the
// channels. Only the control plane's leader runs it.
type Notifier struct {
	Config  ConfigReader
	Sources []Source
	Guard   *Guard
	// Console, if set, is the console's address, linked from messages.
	Console string
	Every   time.Duration
	Log     logr.Logger
	// Backoff are the waits before each retry.
	Backoff []time.Duration
	// PerMinute is each channel's rate.
	PerMinute int
	// QueueSize bounds each channel's waiting messages.
	QueueSize int

	mu       sync.Mutex
	settings Settings
	secrets  Secrets
	loaded   bool
	state    map[string]*tracked
	groups   map[string]*group
	workers  map[string]*worker
	history  history
	ctx      context.Context
	senders  senders
}

// Defaults of a Notifier's settings.
var defaultBackoff = []time.Duration{10 * time.Second, time.Minute, 5 * time.Minute}

const (
	defaultEvery     = 15 * time.Second
	defaultPerMinute = 10
	defaultQueue     = 100
)

func (n *Notifier) init() {
	if n.state != nil {
		return
	}
	n.state = map[string]*tracked{}
	n.groups = map[string]*group{}
	n.workers = map[string]*worker{}
	if n.Every == 0 {
		n.Every = defaultEvery
	}
	if n.Backoff == nil {
		n.Backoff = defaultBackoff
	}
	if n.PerMinute == 0 {
		n.PerMinute = defaultPerMinute
	}
	if n.QueueSize == 0 {
		n.QueueSize = defaultQueue
	}
	if n.senders == nil {
		n.senders = defaultSenders(n.Guard)
	}
}

// Start runs the notifier until ctx ends (a manager.Runnable, which runs on
// the leader alone).
func (n *Notifier) Start(ctx context.Context) error {
	n.mu.Lock()
	n.init()
	n.ctx = ctx
	n.mu.Unlock()
	t := time.NewTicker(n.Every)
	defer t.Stop()
	for {
		n.Step(ctx, time.Now())
		select {
		case <-ctx.Done():
			n.stopWorkers()
			return nil
		case <-t.C:
		}
	}
}

// Step looks once, and sends what is due. Exported for tests, which give
// the time.
func (n *Notifier) Step(ctx context.Context, now time.Time) {
	n.mu.Lock()
	n.init()
	n.mu.Unlock()
	s, sec, err := n.Config.Load(ctx)
	if err != nil {
		configErrors.Inc()
		n.Log.Error(err, "reading the alerting settings; the last ones read stay")
		n.mu.Lock()
		ok := n.loaded
		s, sec = n.settings, n.secrets
		n.mu.Unlock()
		if !ok {
			return
		}
	}
	rules := s.Rules.WithDefaults()
	type result struct {
		conds []Condition
		ok    bool
	}
	seen := map[string]result{}
	for _, src := range n.Sources {
		cat := src.Category()
		if ruleOff(rules, cat) {
			seen[cat] = result{}
			continue
		}
		conds, err := src.Check(ctx, now, rules)
		if err != nil {
			sourceErrors.WithLabelValues(cat).Inc()
			n.Log.Error(err, "looking for alerts; this category's alerts stay as they were", "category", cat)
			continue
		}
		seen[cat] = result{conds: conds, ok: true}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	n.settings, n.secrets, n.loaded = s, sec, true
	present := map[string]bool{}
	for cat, r := range seen {
		if !r.ok {
			// Turned off: dropped without a word.
			for k, t := range n.state {
				if t.cond.Category == cat {
					delete(n.state, k)
				}
			}
			continue
		}
		for _, c := range r.conds {
			k := c.key()
			present[k] = true
			t, ok := n.state[k]
			if !ok || t.resolved != nil {
				t = &tracked{cond: c, since: now}
				n.state[k] = t
			}
			if t.firing && t.cond.Severity != c.Severity {
				n.dirty(c.Category, now)
			}
			t.cond = c
			if !t.firing && now.Sub(t.since) >= c.For {
				t.firing = true
				n.dirty(c.Category, now)
			}
		}
	}
	for k, t := range n.state {
		r, looked := seen[t.cond.Category]
		if present[k] || !looked || !r.ok || t.resolved != nil {
			continue
		}
		if !t.firing {
			delete(n.state, k)
			continue
		}
		at := now
		t.resolved = &at
		n.dirty(t.cond.Category, now)
	}
	n.flush(now)
	n.syncWorkers()
	firing := map[string]int{}
	for _, t := range n.state {
		if t.firing && t.resolved == nil {
			firing[t.cond.Category]++
		}
	}
	for _, c := range Categories {
		firingGauge.WithLabelValues(c).Set(float64(firing[c]))
	}
}

func ruleOff(r Rules, cat string) bool {
	switch cat {
	case CategoryAttack:
		return r.Attack.Disabled
	case CategoryGateway:
		return r.Gateway.Disabled
	case CategoryCertificate:
		return r.Certificate.Disabled
	case CategoryEvents:
		return r.Events.Disabled
	}
	return true
}

func (n *Notifier) dirty(cat string, now time.Time) {
	g := n.groups[cat]
	if g == nil {
		g = &group{}
		n.groups[cat] = g
	}
	if g.dirtySince.IsZero() {
		g.dirtySince = now
	}
}

// flush sends each category that is due: changed and past its wait, or
// still firing and past the repeat.
func (n *Notifier) flush(now time.Time) {
	for _, cat := range Categories {
		g := n.groups[cat]
		if g == nil {
			continue
		}
		var firing, resolved []Alert
		for _, t := range n.state {
			if t.cond.Category != cat || !t.firing {
				continue
			}
			a := Alert{Category: cat, Scope: t.cond.Scope, Severity: t.cond.Severity, Status: StatusFiring,
				Summary: t.cond.Summary, Metric: t.cond.Metric, Since: t.since, Platform: t.cond.Platform, Kind: t.cond.Kind}
			if t.resolved != nil {
				a.Status, a.ResolvedAt = StatusResolved, t.resolved
				resolved = append(resolved, a)
			} else {
				firing = append(firing, a)
			}
		}
		due := false
		switch {
		case !g.dirtySince.IsZero() && g.lastFlush.IsZero():
			due = now.Sub(g.dirtySince) >= GroupWait
		case !g.dirtySince.IsZero():
			due = now.Sub(g.dirtySince) >= GroupWait && now.Sub(g.lastFlush) >= GroupInterval
		case len(firing) > 0:
			due = now.Sub(g.lastFlush) >= RepeatEvery
		}
		if !due {
			continue
		}
		if len(firing) == 0 && len(resolved) == 0 {
			g.dirtySince = time.Time{}
			continue
		}
		sortAlerts(firing)
		sortAlerts(resolved)
		n.route(Message{Category: cat, Firing: firing, Resolved: resolved, At: now, Console: n.Console})
		for k, t := range n.state {
			if t.cond.Category == cat && t.resolved != nil {
				delete(n.state, k)
			}
		}
		g.dirtySince, g.lastFlush = time.Time{}, now
		if len(firing) == 0 {
			delete(n.groups, cat)
		}
	}
}

// sortAlerts puts the platform's first, then the most severe, then the
// newest: what has just gone wrong is not buried under what has long been
// (review M-1).
func sortAlerts(a []Alert) {
	sort.SliceStable(a, func(i, j int) bool {
		if a[i].Platform != a[j].Platform {
			return a[i].Platform
		}
		if a[i].Severity != a[j].Severity {
			return a[i].Severity == SeverityCritical
		}
		if !a[i].Since.Equal(a[j].Since) {
			return a[i].Since.After(a[j].Since)
		}
		return a[i].Scope < a[j].Scope
	})
}

// route queues the message for each channel that takes it.
func (n *Notifier) route(m Message) {
	for _, c := range n.settings.Channels {
		if !c.Enabled || len(c.Categories) > 0 && !slices.Contains(c.Categories, m.Category) {
			continue
		}
		cm := m
		if c.MinSeverity == SeverityCritical {
			cm.Firing = critical(m.Firing)
			cm.Resolved = critical(m.Resolved)
		}
		if len(cm.Firing)+len(cm.Resolved) == 0 {
			continue
		}
		cm = digest(cm)
		w := n.workers[c.ID]
		if w != nil && w.typ != c.Type {
			w.stop()
			w = nil
		}
		if w == nil {
			w = n.startWorker(c.ID, c.Type)
		}
		w.enqueue(job{msg: cm})
	}
}

func critical(a []Alert) []Alert {
	var out []Alert
	for _, x := range a {
		if x.Severity == SeverityCritical {
			out = append(out, x)
		}
	}
	return out
}

// digest cuts a message of more than DigestOver alerts down: the
// platform's listed one by one, the DigestTop first; the tenants' folded
// into one line a kind ("12 tenant gateways not Programmed"), so that no
// number of tenants' alerts can push the platform's out (review M-1).
// Omitted counts the platform's past DigestTop.
func digest(m Message) Message {
	total := len(m.Firing) + len(m.Resolved)
	if total <= DigestOver {
		return m
	}
	m.Digest = true
	left := DigestTop
	var omitted int
	m.Firing, left, omitted = fold(m.Firing, left)
	var more int
	m.Resolved, _, more = fold(m.Resolved, left)
	m.Omitted = omitted + more
	return m
}

// fold keeps at most room of the platform's alerts and folds the tenants'
// by kind, giving what is left of room and how many were left out.
func fold(list []Alert, room int) ([]Alert, int, int) {
	var out []Alert
	omitted := 0
	byKind := map[string]*Alert{}
	var kinds []string
	for _, a := range list {
		if a.Platform {
			if room > 0 {
				out = append(out, a)
				room--
			} else {
				omitted++
			}
			continue
		}
		k := a.Category + "/" + a.Kind
		f := byKind[k]
		if f == nil {
			f = &Alert{Category: a.Category, Kind: a.Kind, Severity: a.Severity, Status: a.Status, Since: a.Since, ResolvedAt: a.ResolvedAt}
			byKind[k] = f
			kinds = append(kinds, k)
		}
		f.Count++
		if a.Severity == SeverityCritical {
			f.Severity = SeverityCritical
		}
		if a.Since.Before(f.Since) {
			f.Since = a.Since
		}
	}
	for _, k := range kinds {
		f := byKind[k]
		f.Scope = fmt.Sprintf("%d 个租户对象 / %d tenant objects", f.Count, f.Count)
		f.Summary = fmt.Sprintf("%d 个租户%s / %d tenant %s", f.Count, kindName(f.Kind, true), f.Count, kindName(f.Kind, false))
		out = append(out, *f)
	}
	return out, room, omitted
}

// kindNames word the kinds tenants' alerts fold into.
var kindNames = map[string][2]string{
	KindProgrammed:   {"网关未就绪", "gateways not Programmed"},
	KindUninspected:  {"网关有路由不检查放行", "gateways with routes served uninspected"},
	KindDegraded:     {"网关有路由少了策略要求的设置", "gateways with routes on less than their policies ask"},
	KindRefused:      {"网关有路由按设置回 503", "gateways with routes answering 503 as set"},
	KindRejected:     {"网关的代理拒收配置", "gateways whose proxies refused the configuration"},
	KindBuild:        {"网关配置构建失败", "gateways whose configuration failed to build"},
	KindCertificate:  {"证书将到期或已过期", "certificates expiring or expired"},
	KindAttack:       {"命名空间攻击突增", "namespaces with attacks rising"},
	KindEventDropped: {"网关边车丢了事件", "gateway sidecars that dropped events"},
}

// Kinds of alert.
const (
	KindProgrammed   = "programmed"
	KindUninspected  = "uninspected_routes"
	KindDegraded     = "degraded_routes"
	KindRefused      = "rejected_routes"
	KindRejected     = "xds_rejected"
	KindBuild        = "config_refused"
	KindCertificate  = "certificate"
	KindAttack       = "attack"
	KindEventDropped = "ship-dropped"
)

func kindName(k string, zh bool) string {
	n, ok := kindNames[k]
	switch {
	case !ok && k == "" && zh:
		return "告警"
	case !ok && k == "":
		return "alerts"
	case !ok:
		return k
	case zh:
		return n[0]
	}
	return n[1]
}

// channel gives a channel's settings and the Secret as last read.
func (n *Notifier) channel(id string) (Channel, Secrets, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.settings.Channels {
		if c.ID == id {
			return c, n.secrets, c.Enabled
		}
	}
	return Channel{}, nil, false
}

// syncWorkers stops the workers of channels no longer set or enabled.
func (n *Notifier) syncWorkers() {
	for id, w := range n.workers {
		keep := false
		for _, c := range n.settings.Channels {
			if c.ID == id && c.Enabled {
				keep = true
			}
		}
		if !keep {
			w.stop()
			delete(n.workers, id)
		}
	}
}

func (n *Notifier) stopWorkers() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, w := range n.workers {
		w.stop()
		delete(n.workers, id)
	}
}

// Test sends a test message to one channel of the settings given, now and
// once, and records it.
func (n *Notifier) Test(ctx context.Context, s Settings, sec Secrets, id string) error {
	n.mu.Lock()
	n.init()
	n.mu.Unlock()
	var c *Channel
	for i := range s.Channels {
		if s.Channels[i].ID == id {
			c = &s.Channels[i]
		}
	}
	if c == nil {
		return errors.New("no such channel")
	}
	now := time.Now()
	m := Message{Category: "test", Test: true, At: now, Console: n.Console}
	err := n.senders.send(ctx, *c, sec, m)
	n.record(now, *c, m, err, 1, false)
	return err
}

// History gives the deliveries recorded, the latest first.
func (n *Notifier) History() []Delivery { return n.history.list() }
