package mgmtapi

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/retention"
)

func hostRetentionServer(t *testing.T, status EventStatus) (string, func(method, body string, session string) (int, string), *[]string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "retention.json")
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "retention", Secret: "retention"}
	store := &KubeRetention{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "retention"}
	h, _, audit := hostServerWith(t, func(c *Config, _ *filemode.Runner) {
		c.Retention = store
		c.EventStatus = status
		c.AuditLog = NewAuditLog(NewJSONLines(&strings.Builder{}), 180*24*time.Hour, DefaultAuditLimits, logr.Discard())
	})
	do := func(method, body, session string) (int, string) {
		w := hostAsk(h, method, "/api/v1/settings/retention", session, body)
		return w.Code, w.Body.String()
	}
	return path, do, audit
}

// On a host, global administrator accounts change the retentions; a change
// that may delete records for good is refused until confirmed with a
// reason, and every write is audited.
func TestHostRetention(t *testing.T) {
	limits := &eventstore.StoreLimits{RetentionSeconds: 168 * 3600, MaxBytes: 1 << 30}
	// A tenth of the bound in use: a longer retention fits.
	rows := []eventstore.ReplicaStatus{{Replica: "r", Updated: time.Now(), Counts: eventstore.StoreCounts{Connected: true, Measured: float64(time.Now().Unix()), Bytes: 1 << 30 / 10, Limits: limits}}}
	path, do, audit := hostRetentionServer(t, fakeEventStatus{rows: rows})

	code, body := do("GET", "", testSession)
	var v retentionView
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil || v.Host == nil || v.Host.ResourceVersion != "0" || !v.Host.Settings.IsZero() || v.Host.Flags.AuditHours != 180*24 {
		t.Fatalf("get: %d %s", code, body)
	}
	// A reader of the platform who may not read the audit log sees none of
	// the host's settings, the audit log's retention among them.
	if code, body := do("GET", "", viewerSession); code != 200 || strings.Contains(body, `"host"`) || strings.Contains(body, "auditHours") {
		t.Errorf("viewer get: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"eventsHours":720},"resourceVersion":"0"}`, viewerSession); code != 403 {
		t.Errorf("viewer: %d %s", code, body)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a refused write made the file")
	}
	if code, body := do("PUT", `{"settings":{"eventsHours":9000},"resourceVersion":"0"}`, testSession); code != 422 {
		t.Errorf("out of bounds: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"eventsHours":720},"resourceVersion":"3"}`, testSession); code != 409 {
		t.Errorf("stale: %d %s", code, body)
	}
	// Longer than what the event store keeps now, on a store with a size
	// bound: confirmed too, the new events may be dropped once it fills.
	if code, body := do("PUT", `{"settings":{"eventsHours":720},"resourceVersion":"0"}`, testSession); code != 409 || !strings.Contains(body, `"fills":true`) {
		t.Fatalf("lengthen unconfirmed: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"eventsHours":720},"resourceVersion":"0","confirmShorten":true,"reason":"排查需要"}`, testSession); code != 200 {
		t.Fatalf("lengthen: %d %s", code, body)
	}
	if s, err := retention.ReadFile(path); err != nil || s.EventsHours != 720 {
		t.Fatalf("stored, as the event store reads it: %+v %v", s, err)
	}
	// Shorter: refused without a confirmation and a reason, saying which.
	code, body = do("PUT", `{"settings":{"eventsHours":24},"resourceVersion":"1"}`, testSession)
	if code != 409 || !strings.Contains(body, problemShortens) || !strings.Contains(body, `"field":"eventsHours"`) || !strings.Contains(body, `"fromHours":720`) {
		t.Fatalf("shorten unconfirmed: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"eventsHours":24},"resourceVersion":"1","confirmShorten":true}`, testSession); code != 409 {
		t.Errorf("no reason: %d %s", code, body)
	}
	// The audit copy: below the flag is shortening too.
	if code, body := do("PUT", `{"settings":{"eventsHours":720,"auditHours":48},"resourceVersion":"1"}`, testSession); code != 409 || !strings.Contains(body, `"field":"auditHours"`) {
		t.Errorf("audit shorter than its flag: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"eventsHours":24},"resourceVersion":"1","confirmShorten":true,"reason":"磁盘不够"}`, testSession); code != 200 {
		t.Fatalf("shorten confirmed: %d %s", code, body)
	}
	// Unsetting falls back to a flag not known here: confirmed too.
	if code, body := do("PUT", `{"settings":{},"resourceVersion":"2"}`, testSession); code != 409 {
		t.Errorf("unset: %d %s", code, body)
	}
	var relaxed, applied int
	for _, line := range *audit {
		if !strings.Contains(line, `"resource":"`+retentionResource+`"`) || !strings.Contains(line, `"outcome":"applied"`) {
			continue
		}
		applied++
		if strings.Contains(line, "磁盘不够") {
			relaxed++
		}
	}
	if applied != 2 || relaxed != 1 {
		t.Errorf("audit: %d applied, %d with the reason: %v", applied, relaxed, *audit)
	}
}

// Without the event store's report the effect of a change is not known:
// confirmed like a shortening.
func TestHostRetentionUnknownNeedsConfirming(t *testing.T) {
	_, do, _ := hostRetentionServer(t, nil)
	if code, body := do("PUT", `{"settings":{"eventsHours":8000},"resourceVersion":"0"}`, testSession); code != 409 || !strings.Contains(body, `"fromHours":null`) {
		t.Errorf("unknown now: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"auditHours":8000},"resourceVersion":"0"}`, testSession); code != 200 {
		t.Errorf("audit longer than its flag: %d %s", code, body)
	}
}

// A stored setting that does not read: shown, and any write confirmed.
func TestHostRetentionUnreadable(t *testing.T) {
	path, do, _ := hostRetentionServer(t, nil)
	doc := `{"configMap":{"version":4,"data":{"retention.json":"{\"eventsHours\":0.5}"}},"secret":{"version":4}}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	code, body := do("GET", "", testSession)
	var v retentionView
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil || v.Host == nil || v.Host.Problem != "unreadable" {
		t.Fatalf("get: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"auditHours":8000},"resourceVersion":"`+v.Host.ResourceVersion+`"}`, testSession); code != 409 {
		t.Errorf("over unreadable: %d %s", code, body)
	}
	if code, body := do("PUT", `{"settings":{"auditHours":8000},"resourceVersion":"`+v.Host.ResourceVersion+`","confirmShorten":true,"reason":"修复"}`, testSession); code != 200 {
		t.Errorf("confirmed: %d %s", code, body)
	}
}

// Elsewhere there is no host part, and the retentions stay read only.
func TestRetentionNotWritableInACluster(t *testing.T) {
	var audit []string
	h := settingsServer(t, &audit, func(c *Config) { c.EventStatus = fakeEventStatus{} })
	w := ask(h, "GET", "/api/v1/settings/retention", asked{session: testSession})
	if w.Code != 200 || strings.Contains(w.Body.String(), `"host"`) {
		t.Errorf("get: %d %s", w.Code, w.Body)
	}
	w = ask(h, "PUT", "/api/v1/settings/retention", asked{session: testSession, csrf: accounts.CSRFToken(testSession), origin: "https://cp.test", body: `{"settings":{"eventsHours":24},"resourceVersion":"0"}`})
	if w.Code != 405 {
		t.Errorf("put: %d %s", w.Code, w.Body)
	}
}

// The audit copy follows the file at each round; one that cannot be read
// deletes nothing by age.
func TestAuditLogRetentionSource(t *testing.T) {
	a := NewAuditLog(NewJSONLines(&strings.Builder{}), 180*24*time.Hour, DefaultAuditLimits, logr.Discard())
	if d, ok := a.keep(); !ok || d != 180*24*time.Hour {
		t.Fatalf("flag: %v %v", d, ok)
	}
	next := func() (time.Duration, bool) { return 30 * 24 * time.Hour, true }
	a.SetRetentionSource(func() (time.Duration, bool) { return next() })
	if d, ok := a.keep(); !ok || d != 30*24*time.Hour {
		t.Errorf("set: %v %v", d, ok)
	}
	next = func() (time.Duration, bool) { return 0, false }
	if d, ok := a.keep(); !ok || d != 180*24*time.Hour {
		t.Errorf("unset: %v %v", d, ok)
	}
	next = func() (time.Duration, bool) { return -1, false }
	if _, ok := a.keep(); ok {
		t.Error("unreadable deletes")
	}
	db := &countingPurge{}
	a.purge(db)
	if db.purged != 0 {
		t.Errorf("purged by age while unreadable: %d", db.purged)
	}
}

type countingPurge struct{ purged int }

func (*countingPurge) AppendAudit(context.Context, []accounts.AuditRow) error { return nil }
func (*countingPurge) ListAudit(context.Context, accounts.AuditQuery) ([]accounts.AuditRow, error) {
	return nil, nil
}
func (*countingPurge) AuditDaily(context.Context, time.Time, time.Time, int) ([]accounts.AuditDayCount, error) {
	return nil, nil
}
func (c *countingPurge) PurgeAudit(context.Context, time.Time) (int64, error) {
	c.purged++
	return 0, nil
}
func (*countingPurge) TrimAudit(context.Context, string, int64) (int64, error) { return 0, nil }

// Shortening is judged to the minute: a flag of 36h30m set to 36h deletes
// half an hour, and asks to be confirmed.
func TestHostRetentionShortensToTheMinute(t *testing.T) {
	s := &server{cfg: Config{AuditLog: NewAuditLog(NewJSONLines(&strings.Builder{}), 36*time.Hour+30*time.Minute, DefaultAuditLimits, logr.Discard())}}
	got := s.shortenings(context.Background(), retention.Settings{}, retention.Settings{AuditHours: 36}, false)
	if len(got) != 1 || got[0].Field != "auditHours" {
		t.Errorf("36h30m to 36h: %+v", got)
	}
	if got := s.shortenings(context.Background(), retention.Settings{}, retention.Settings{AuditHours: 37}, false); len(got) != 0 {
		t.Errorf("36h30m to 37h: %+v", got)
	}
}

// A reason that is not plain text is refused, and the refusal recorded.
func TestHostRetentionBadReasonAudited(t *testing.T) {
	_, do, audit := hostRetentionServer(t, nil)
	if code, body := do("PUT", `{"settings":{"eventsHours":12},"resourceVersion":"0","confirmShorten":true,"reason":"a\u202eb"}`, testSession); code != 422 {
		t.Errorf("bad reason: %d %s", code, body)
	}
	if len(*audit) != 1 || !strings.Contains((*audit)[0], `"write refused"`) || !strings.Contains((*audit)[0], `"status":422`) {
		t.Errorf("bad reason not audited: %v", *audit)
	}
}

// Lengthening the events' retention loses the new events if the store
// fills before age frees room. Whether it will is not estimated: on a store
// with a size bound, or one whose report is missing, every lengthening is
// confirmed, saying the store's use, bound and passes-stop share (review
// H-1). Only a store with no size bound takes it unconfirmed.
func TestHostRetentionLengthenConfirmed(t *testing.T) {
	now := float64(time.Now().Unix())
	status := func(c eventstore.StoreCounts) fakeEventStatus {
		c.Connected = true
		if c.Limits == nil {
			c.Limits = &eventstore.StoreLimits{RetentionSeconds: 168 * 3600, MaxBytes: 1 << 30, PassesStopAt: 0.9}
		}
		return fakeEventStatus{rows: []eventstore.ReplicaStatus{{Replica: "r", Updated: time.Now(), Counts: c}}}
	}
	for name, tc := range map[string]struct {
		st      EventStatus
		confirm bool
		want    []string
	}{
		"full":           {status(eventstore.StoreCounts{Measured: now, Bytes: 1 << 30, Full: true}), true, []string{`"usedBytes":1073741824`, `"maxBytes":1073741824`, `"passesStopAt":0.9`}},
		"passes stopped": {status(eventstore.StoreCounts{Measured: now, Bytes: 1 << 27, PassesStopped: true}), true, []string{`"usedBytes":134217728`}},
		// A tenth in use: an estimate would let it through, but a young store
		// or a rate given to it fills all the same.
		"tenth":         {status(eventstore.StoreCounts{Measured: now, Bytes: 1 << 30 / 10}), true, []string{`"usedBytes":107374182`, `"defaultBytesPerSecond":`}},
		"empty":         {status(eventstore.StoreCounts{Measured: now}), true, []string{`"maxBytes":1073741824`}},
		"use unknown":   {status(eventstore.StoreCounts{}), true, []string{`"maxBytes":1073741824`}},
		"no report":     {nil, true, []string{`"fromHours":null`}},
		"no size bound": {status(eventstore.StoreCounts{Measured: now, Limits: &eventstore.StoreLimits{RetentionSeconds: 168 * 3600}}), false, nil},
	} {
		_, do, _ := hostRetentionServer(t, tc.st)
		code, body := do("PUT", `{"settings":{"eventsHours":720},"resourceVersion":"0"}`, testSession)
		if !tc.confirm {
			if code != 200 {
				t.Errorf("%s: %d %s", name, code, body)
			}
			continue
		}
		if code != 409 || !strings.Contains(body, problemShortens) || strings.Contains(body, "lostHours") {
			t.Errorf("%s: %d %s", name, code, body)
		}
		if tc.st != nil && !strings.Contains(body, `"fills":true`) {
			t.Errorf("%s: not said to fill: %s", name, body)
		}
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: %s missing from %s", name, w, body)
			}
		}
		if name == "use unknown" && strings.Contains(body, "usedBytes") {
			t.Errorf("%s: a use given though not known: %s", name, body)
		}
		if code, body := do("PUT", `{"settings":{"eventsHours":720},"resourceVersion":"0","confirmShorten":true,"reason":"排查需要"}`, testSession); code != 200 {
			t.Errorf("%s confirmed: %d %s", name, code, body)
		}
	}
}

// Lengthening in steps, each small enough that an estimate would let it
// through, is confirmed at every step (review H-1).
func TestHostRetentionLengthenInSteps(t *testing.T) {
	now := float64(time.Now().Unix())
	rows := func(keep int64) []eventstore.ReplicaStatus {
		return []eventstore.ReplicaStatus{{Replica: "r", Updated: time.Now(), Counts: eventstore.StoreCounts{Connected: true, Measured: now, Bytes: 1 << 29,
			Limits: &eventstore.StoreLimits{RetentionSeconds: keep * 3600, MaxBytes: 1 << 30, PassesStopAt: 0.9}}}}
	}
	st := &stepStatus{fakeEventStatus{rows: rows(168)}}
	_, do, _ := hostRetentionServer(t, st)
	version := 0
	for _, h := range []int64{200, 260, 340} {
		body := fmt.Sprintf(`{"settings":{"eventsHours":%d},"resourceVersion":"%d"}`, h, version)
		if code, got := do("PUT", body, testSession); code != 409 || !strings.Contains(got, `"fills":true`) {
			t.Fatalf("to %dh unconfirmed: %d %s", h, code, got)
		}
		body = fmt.Sprintf(`{"settings":{"eventsHours":%d},"resourceVersion":"%d","confirmShorten":true,"reason":"排查需要"}`, h, version)
		if code, got := do("PUT", body, testSession); code != 200 {
			t.Fatalf("to %dh: %d %s", h, code, got)
		}
		version++
		st.rows = rows(h)
	}
}

// stepStatus is an event store report the test moves along.
type stepStatus struct{ fakeEventStatus }

func (s *stepStatus) StoreStatus(context.Context) ([]eventstore.ReplicaStatus, error) {
	return s.rows, nil
}

// A shorter retention says the default write rate it brings (review L-C).
func TestHostRetentionShortenShowsRate(t *testing.T) {
	limits := &eventstore.StoreLimits{RetentionSeconds: 168 * 3600, MaxBytes: 1 << 30}
	rows := []eventstore.ReplicaStatus{{Replica: "r", Updated: time.Now(), Counts: eventstore.StoreCounts{Connected: true, Limits: limits}}}
	_, do, _ := hostRetentionServer(t, fakeEventStatus{rows: rows})
	want := fmt.Sprintf(`"defaultBytesPerSecond":%v`, eventstore.DefaultRate(1<<30, time.Hour))
	if code, body := do("PUT", `{"settings":{"eventsHours":1},"resourceVersion":"0"}`, testSession); code != 409 || !strings.Contains(body, want) {
		t.Errorf("%d %s, want %s", code, body, want)
	}
}
