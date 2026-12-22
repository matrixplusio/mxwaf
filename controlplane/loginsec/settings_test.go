package loginsec

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
)

func TestBounds(t *testing.T) {
	if p := (Settings{}).Problems(); p != nil {
		t.Errorf("unset: %v", p)
	}
	if p := BuiltIn().Problems(); p != nil {
		t.Errorf("built-in: %v", p)
	}
	if BuiltIn().Limits() != accounts.DefaultLimits {
		t.Errorf("built-in limits %+v", BuiltIn().Limits())
	}
	for _, c := range []struct {
		s     Settings
		field string
	}{
		{Settings{IdleTimeoutSeconds: 299}, "idleTimeoutSeconds must be from 300 to 28800"},
		{Settings{IdleTimeoutSeconds: 28801}, "idleTimeoutSeconds"},
		{Settings{IdleTimeoutSeconds: -1}, "idleTimeoutSeconds"},
		{Settings{AbsoluteTimeoutSeconds: 3599}, "absoluteTimeoutSeconds must be from 3600 to 604800"},
		{Settings{AbsoluteTimeoutSeconds: 604801}, "absoluteTimeoutSeconds"},
		{Settings{MaxSessions: 51}, "maxSessions must be from 1 to 50"},
		{Settings{MaxFailures: 2}, "maxFailures must be from 3 to 20"},
		{Settings{MaxFailures: 21}, "maxFailures"},
		{Settings{LockSeconds: 59}, "lockSeconds must be from 60 to 86400"},
		{Settings{LockSeconds: 86401}, "lockSeconds"},
		{Settings{SourceSignInsPerMinute: 2}, "sourceSignInsPerMinute must be from 3 to 60"},
		{Settings{SourceSignInsPerMinute: 61}, "sourceSignInsPerMinute"},
		{Settings{MinPasswordLength: 9}, "minPasswordLength must be from 10 to 64"},
		{Settings{MinPasswordLength: 65}, "minPasswordLength"},
		{Settings{ReauthSeconds: 299}, "reauthSeconds must be from 300 to 28800"},
		{Settings{ReauthSeconds: 28801}, "reauthSeconds"},
		// Each within bounds, the absolute limit under the idle one.
		{Settings{IdleTimeoutSeconds: 8 * 3600, AbsoluteTimeoutSeconds: 3600}, "absoluteTimeoutSeconds (3600) must be at least idleTimeoutSeconds (28800)"},
	} {
		p := c.s.Problems()
		if len(p) != 1 || !strings.Contains(p[0], c.field) {
			t.Errorf("%+v: %v", c.s, p)
		}
	}
	// The edges pass.
	edges := Settings{IdleTimeoutSeconds: 300, AbsoluteTimeoutSeconds: 3600, MaxSessions: 1, MaxFailures: 3, LockSeconds: 86400, SourceSignInsPerMinute: 3, MinPasswordLength: 64, RequireTOTP: true, ReauthSeconds: 8 * 3600}
	if p := edges.Problems(); p != nil {
		t.Errorf("edges: %v", p)
	}
	l := edges.Limits()
	if l.IdleTimeout != 5*time.Minute || l.AbsoluteTimeout != time.Hour || l.MaxSessions != 1 || l.MaxFailures != 3 || l.LockFor != 24*time.Hour ||
		l.SourceSignInsPerMinute != 3 || l.MinPassword != 64 || !l.RequireTOTP || l.ReauthFor != 8*time.Hour {
		t.Errorf("%+v", l)
	}
	if Of(l) != edges {
		t.Errorf("Of: %+v", Of(l))
	}
	if p := (Settings{IdleTimeoutSeconds: 8 * 3600, AbsoluteTimeoutSeconds: 8 * 3600}).Problems(); p != nil {
		t.Errorf("absolute equal to idle: %v", p)
	}
}

func TestRelaxations(t *testing.T) {
	d := accounts.DefaultLimits
	if r := Relaxations(d, d); len(r) != 0 {
		t.Errorf("same: %v", r)
	}
	on := d
	on.RequireTOTP = true
	for _, c := range []struct {
		field  string
		looser func(*accounts.Limits)
		harder func(*accounts.Limits)
	}{
		{"idleTimeoutSeconds", func(l *accounts.Limits) { l.IdleTimeout = time.Hour }, func(l *accounts.Limits) { l.IdleTimeout = 10 * time.Minute }},
		{"absoluteTimeoutSeconds", func(l *accounts.Limits) { l.AbsoluteTimeout = 24 * time.Hour }, func(l *accounts.Limits) { l.AbsoluteTimeout = 2 * time.Hour }},
		{"maxSessions", func(l *accounts.Limits) { l.MaxSessions = 30 }, func(l *accounts.Limits) { l.MaxSessions = 2 }},
		{"maxFailures", func(l *accounts.Limits) { l.MaxFailures = 15 }, func(l *accounts.Limits) { l.MaxFailures = 5 }},
		{"lockSeconds", func(l *accounts.Limits) { l.LockFor = time.Minute }, func(l *accounts.Limits) { l.LockFor = time.Hour }},
		{"sourceSignInsPerMinute", func(l *accounts.Limits) { l.SourceSignInsPerMinute = 30 }, func(l *accounts.Limits) { l.SourceSignInsPerMinute = 5 }},
		{"minPasswordLength", func(l *accounts.Limits) { l.MinPassword = 12 }, func(l *accounts.Limits) { l.MinPassword = 20 }},
		{"reauthSeconds", func(l *accounts.Limits) { l.ReauthFor = 8 * time.Hour }, func(l *accounts.Limits) { l.ReauthFor = 5 * time.Minute }},
		{"allowWeakPasswords", func(l *accounts.Limits) { l.AllowWeakPasswords = true }, func(l *accounts.Limits) {}},
		{"passwordCharClasses", func(l *accounts.Limits) { l.PasswordCharClasses = 1 }, func(l *accounts.Limits) { l.PasswordCharClasses = 4 }},
	} {
		base := on
		base.MinPassword = 16
		base.ReauthFor = 20 * time.Minute
		base.PasswordCharClasses = 2
		looser, harder := base, base
		c.looser(&looser)
		c.harder(&harder)
		r := Relaxations(base, looser)
		if len(r) != 1 || r[0].Field != c.field {
			t.Errorf("%s looser: %v", c.field, r)
		}
		if r := Relaxations(base, harder); len(r) != 0 {
			t.Errorf("%s harder: %v", c.field, r)
		}
	}
	// Below the built-in 12 is a loosening too.
	twelve, ten := on, on
	twelve.MinPassword, ten.MinPassword = 12, 10
	if r := Relaxations(twelve, ten); len(r) != 1 || r[0].Field != "minPasswordLength" || r[0].From != "12" || r[0].To != "10" {
		t.Errorf("12 to 10: %v", r)
	}
	if r := Relaxations(on, d); len(r) != 1 || r[0].Field != "requireTOTP" || r[0].From != "true" || r[0].To != "false" {
		t.Errorf("requireTOTP off: %v", r)
	}
	if r := Relaxations(d, on); len(r) != 0 {
		t.Errorf("requireTOTP on: %v", r)
	}
	// Turning the pattern rules back on, or asking for kinds from none,
	// tightens; the reverse loosens, from the built-in rules too.
	weakOK, kinds := d, d
	weakOK.AllowWeakPasswords, kinds.PasswordCharClasses = true, 3
	if r := Relaxations(d, weakOK); len(r) != 1 || r[0].Field != "allowWeakPasswords" || r[0].From != "false" || r[0].To != "true" {
		t.Errorf("pattern rules off: %v", r)
	}
	if r := Relaxations(kinds, d); len(r) != 1 || r[0].Field != "passwordCharClasses" || r[0].From != "3" || r[0].To != "0" {
		t.Errorf("kinds 3 to 0: %v", r)
	}
	if r := Relaxations(weakOK, kinds); len(r) != 0 {
		t.Errorf("pattern rules on and kinds asked: %v", r)
	}
	loose := accounts.Limits{IdleTimeout: 8 * time.Hour, AbsoluteTimeout: 7 * 24 * time.Hour, MaxSessions: 50, MaxFailures: 20, LockFor: time.Minute, SourceSignInsPerMinute: 60, MinPassword: 12, AllowWeakPasswords: true, ReauthFor: 8 * time.Hour}
	tight := accounts.Limits{IdleTimeout: 5 * time.Minute, AbsoluteTimeout: time.Hour, MaxSessions: 1, MaxFailures: 3, LockFor: 24 * time.Hour, SourceSignInsPerMinute: 3, MinPassword: 64, PasswordCharClasses: 4, RequireTOTP: true, ReauthFor: 5 * time.Minute}
	if got := Stricter(loose, tight); got != tight {
		t.Errorf("stricter: %+v", got)
	}
	if got := Stricter(tight, loose); got != tight {
		t.Errorf("stricter, the other way: %+v", got)
	}
	if r := Relaxations(tight, loose); len(r) != 11 {
		t.Errorf("all: %v", r)
	}
}

func TestParse(t *testing.T) {
	s, err := Parse([]byte(`{"maxSessions":5,"requireTOTP":true}`))
	if err != nil || s.MaxSessions != 5 || !s.RequireTOTP {
		t.Fatal(s, err)
	}
	s, err = Parse([]byte(`{"allowWeakPasswords":true,"passwordCharClasses":3}`))
	if err != nil || !s.AllowWeakPasswords || s.PasswordCharClasses != 3 || !s.Limits().AllowWeakPasswords || s.Limits().PasswordCharClasses != 3 {
		t.Fatal(s, err)
	}
	for _, bad := range []string{`{"passwordCharClasses":5}`, `{"passwordCharClasses":-1}`, `{"allowWeakPasswords":"true"}`, `{"AllowWeakPasswords":true}`, `{"maxSessions":0.5}`, `{"maxSession":5}`, `{"maxSessions":500}`, `{} {}`, `[]`, `x`, `{"maxSessions":"5"}`, strings.Repeat(" ", 5000) + "{}"} {
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if Encode(Settings{}) != nil {
		t.Error("unset encodes")
	}
}

func TestHistory(t *testing.T) {
	var data []byte
	var h []Revision
	for i := range MaxHistory + 5 {
		data = AddHistory(h, Revision{Time: time.Unix(int64(i), 0).UTC(), By: "admin", After: Settings{MaxSessions: i%50 + 1}})
		h = ParseHistory(data)
	}
	if len(h) != MaxHistory || h[0].After.MaxSessions != (MaxHistory+4)%50+1 {
		t.Fatalf("%d, newest %+v", len(h), h[0])
	}
	// What does not pass is left out, not taken for settings.
	var raw []json.RawMessage
	_ = json.Unmarshal(data, &raw)
	raw = append([]json.RawMessage{json.RawMessage(`{"time":"2026-01-01T00:00:00Z","by":"x","before":{},"after":{"maxSessions":999},"relaxations":[]}`)}, raw...)
	bad, _ := json.Marshal(raw)
	if got := ParseHistory(bad); len(got) != MaxHistory || got[0].After.MaxSessions == 999 {
		t.Errorf("an invalid revision kept: %d", len(got))
	}
	if got := ParseHistory([]byte("junk")); len(got) != 0 {
		t.Error("junk")
	}
}

// fakeReader serves a ConfigMap, or an error; failing, the first so many
// readings fail.
type fakeReader struct {
	client.Reader
	mu      sync.Mutex
	cm      *corev1.ConfigMap
	err     error
	failing int
	reads   int
}

func (f *fakeReader) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func (f *fakeReader) Get(_ context.Context, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.failing > 0 {
		f.failing--
		return errors.New("connection refused")
	}
	if f.err != nil {
		return f.err
	}
	*obj.(*corev1.ConfigMap) = *f.cm.DeepCopy()
	return nil
}

func TestHolderNeverLoosens(t *testing.T) {
	r := &fakeReader{cm: &corev1.ConfigMap{Data: map[string]string{}}}
	h := &Holder{Store: &Store{Reader: r, Namespace: "ns", Name: "login-security"}, Log: logr.Discard()}
	if h.Limits() != accounts.DefaultLimits || h.Problem() == "" {
		t.Error("before the first reading")
	}
	ctx := context.Background()

	// Cold start without the ConfigMap: the built-in rules.
	r.err = errors.New("not found")
	r.cm = nil
	h.Refresh(ctx)
	if h.Limits() != accounts.DefaultLimits || h.Problem() == "" {
		t.Errorf("cold start: %+v %q", h.Limits(), h.Problem())
	}

	// Looser than built-in, read: in effect.
	loose := Settings{IdleTimeoutSeconds: 4 * 3600, MaxFailures: 20, LockSeconds: 60, RequireTOTP: true, MinPasswordLength: 16,
		AllowWeakPasswords: true, PasswordCharClasses: 3}
	r.err, r.cm = nil, &corev1.ConfigMap{Data: map[string]string{Key: string(Encode(loose))}}
	h.Refresh(ctx)
	if h.Limits() != loose.Limits() || h.Problem() != "" {
		t.Fatalf("read: %+v %q", h.Limits(), h.Problem())
	}

	// Then not valid: the stricter of the built-in and the last read, so
	// neither the looser idle timeout nor the failures stay, and the
	// requirement and the longer password do.
	r.cm = &corev1.ConfigMap{Data: map[string]string{Key: `{"maxSessions":500}`}}
	h.Refresh(ctx)
	got := h.Limits()
	want := Stricter(accounts.DefaultLimits, loose.Limits())
	if got != want || got.IdleTimeout != accounts.DefaultLimits.IdleTimeout || got.MaxFailures != accounts.DefaultLimits.MaxFailures ||
		got.LockFor != accounts.DefaultLimits.LockFor || !got.RequireTOTP || got.MinPassword != 16 ||
		got.AllowWeakPasswords || got.PasswordCharClasses != 3 || h.Problem() == "" {
		t.Errorf("unreadable: %+v %q", got, h.Problem())
	}
	// Unreachable: the same.
	r.err = errors.New("connection refused")
	h.Refresh(ctx)
	if h.Limits() != want {
		t.Errorf("unreachable: %+v", h.Limits())
	}
}

// On a host the ConfigMap is a file of the control plane's own.
func TestStoreInAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "login-security.json")
	objects := &alerting.FileObjects{Path: path, Namespace: "ns", ConfigMap: "login-security"}
	st := &Store{Reader: objects, Writer: objects, Namespace: "ns", Name: "login-security"}
	ctx := context.Background()
	s, v, err := st.Get(ctx)
	if err != nil || s != (Settings{}) || v != "0" {
		t.Fatal(s, v, err)
	}
	want := Settings{MaxSessions: 3, RequireTOTP: true}
	v2, err := st.Put(ctx, want, v, Revision{Time: time.Now().UTC(), By: "admin", After: want, Relaxations: []Relaxation{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(ctx, Settings{}, v, Revision{}); !errors.Is(err, ErrConflict) {
		t.Errorf("over an old version: %v", err)
	}
	if s, v, err := st.Get(ctx); err != nil || s != want || v != v2 {
		t.Errorf("read back: %+v %s %v", s, v, err)
	}
	if h, err := st.History(ctx); err != nil || len(h) != 1 || h[0].After != want {
		t.Errorf("history: %v %v", h, err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode: %v %v", fi.Mode(), err)
	}
	// Written past the API, not valid: refused with its version, so that
	// a write may still replace it.
	var cm corev1.ConfigMap
	if err := objects.Get(ctx, client.ObjectKey{Namespace: "ns", Name: "login-security"}, &cm); err != nil {
		t.Fatal(err)
	}
	cm.Data[Key] = `{"maxSessions":300}`
	if err := objects.Update(ctx, &cm); err != nil {
		t.Fatal(err)
	}
	v2 = cm.ResourceVersion
	if _, v, err := st.Get(ctx); !errors.Is(err, ErrInvalid) || v != v2 {
		t.Errorf("invalid: %s %v", v, err)
	}
}

// Settings that do not pass are read field by field (review M-1): each
// that reads counts where stricter, the others are the built-in rules, and
// a requireTOTP that does not read is on where codes can be checked.
func TestLenient(t *testing.T) {
	d := accounts.DefaultLimits
	for _, c := range []struct {
		name, raw string
		totp      bool
		want      func(l *accounts.Limits)
		unread    string
	}{
		{"one field out of bounds", `{"maxSessions":500,"maxFailures":4,"requireTOTP":true}`, true,
			func(l *accounts.Limits) { l.MaxFailures, l.RequireTOTP = 4, true }, "maxSessions"},
		{"looser where it reads", `{"idleTimeoutSeconds":7200,"lockSeconds":60,"minPasswordLength":20,"extra":1}`, false,
			func(l *accounts.Limits) { l.MinPassword = 20 }, "extra"},
		{"requireTOTP not a bool, key there", `{"requireTOTP":"yes","maxSessions":5}`, true,
			func(l *accounts.Limits) { l.RequireTOTP, l.MaxSessions = true, 5 }, "requireTOTP"},
		{"requireTOTP not a bool, no key", `{"requireTOTP":1}`, false, func(*accounts.Limits) {}, "requireTOTP"},
		{"requireTOTP unset", `{"maxSessions":5,"maxFailures":2}`, true, func(l *accounts.Limits) { l.MaxSessions = 5 }, "maxFailures"},
		// A name not known may be requireTOTP misspelt (review L-2).
		{"a name not known, key there", `{"maxSessions":5,"x":2}`, true, func(l *accounts.Limits) { l.MaxSessions, l.RequireTOTP = 5, true }, "x"},
		{"a name not known, no key", `{"maxSessions":5,"x":2}`, false, func(l *accounts.Limits) { l.MaxSessions = 5 }, "x"},
		{"not JSON, key there", `{"requireTOTP":true,`, true, func(l *accounts.Limits) { l.RequireTOTP = true }, "absoluteTimeoutSeconds,allowWeakPasswords,idleTimeoutSeconds,lockSeconds,maxFailures,maxSessions,minPasswordLength,passwordCharClasses,reauthSeconds,requireTOTP,sourceSignInsPerMinute"},
		{"not an object, no key", `[1]`, false, func(*accounts.Limits) {}, "absoluteTimeoutSeconds,allowWeakPasswords,idleTimeoutSeconds,lockSeconds,maxFailures,maxSessions,minPasswordLength,passwordCharClasses,reauthSeconds,requireTOTP,sourceSignInsPerMinute"},
		{"too large", `{"requireTOTP":true}` + strings.Repeat(" ", maxStored), true, func(l *accounts.Limits) { l.RequireTOTP = true }, "absoluteTimeoutSeconds,allowWeakPasswords,idleTimeoutSeconds,lockSeconds,maxFailures,maxSessions,minPasswordLength,passwordCharClasses,reauthSeconds,requireTOTP,sourceSignInsPerMinute"},
		{"a float", `{"maxFailures":4.5,"lockSeconds":3600}`, false, func(l *accounts.Limits) { l.LockFor = time.Hour }, "maxFailures"},
	} {
		want := d
		c.want(&want)
		got, unread := Lenient([]byte(c.raw), c.totp)
		if got != want || strings.Join(unread, ",") != c.unread {
			t.Errorf("%s: %+v %v, want %+v %s", c.name, got, unread, want, c.unread)
		}
	}
}

// Run reads at once and again soon while what is stored was never known;
// nothing waits for it (review H-A): Ready stays false meanwhile, which the
// API answers signing in with 503.
func TestHolderRunRetriesUntilKnown(t *testing.T) {
	old := startWait
	startWait = time.Millisecond
	t.Cleanup(func() { startWait = old })
	run := func(r *fakeReader, d time.Duration) *Holder {
		h := &Holder{Store: &Store{Reader: r, Namespace: "ns", Name: "login-security"}, Log: logr.Discard(), TOTPAvailable: func() bool { return true }}
		ctx, cancel := context.WithTimeout(context.Background(), d)
		done := make(chan struct{})
		go func() { h.Run(ctx); close(done) }()
		for ctx.Err() == nil && !h.Ready() {
			time.Sleep(time.Millisecond)
		}
		cancel()
		<-done
		return h
	}
	r := &fakeReader{failing: 3, cm: &corev1.ConfigMap{Data: map[string]string{Key: `{"requireTOTP":"on","maxFailures":3}`}}}
	h := run(r, 5*time.Second)
	if l := h.Limits(); !h.Ready() || r.count() != 4 || !l.RequireTOTP || l.MaxFailures != 3 || h.Problem() == "" {
		t.Errorf("%v, %d readings, %+v %q", h.Ready(), r.count(), l, h.Problem())
	}
	// Never reachable: not ready, read again and again, Run ends with ctx.
	r = &fakeReader{failing: 1 << 30}
	h = run(r, 50*time.Millisecond)
	// requireTOTP taken as on, the key there (review H-1).
	unknown := accounts.DefaultLimits
	unknown.RequireTOTP = true
	if h.Ready() || r.count() < 2 || h.Limits() != unknown || !strings.Contains(h.Problem(), "503") {
		t.Errorf("unreachable: ready %v after %d readings, %q", h.Ready(), r.count(), h.Problem())
	}
	// Known not to be there: ready, with the built-in rules.
	r = &fakeReader{err: apierrors.NewNotFound(corev1.Resource("configmaps"), "login-security")}
	h = run(r, 5*time.Second)
	if !h.Ready() || h.Limits() != accounts.DefaultLimits || r.count() != 1 {
		t.Errorf("missing: %v %+v %d", h.Ready(), h.Limits(), r.count())
	}
	// Once ready, a reading that fails leaves it ready, on the last rules.
	r = &fakeReader{cm: &corev1.ConfigMap{Data: map[string]string{Key: `{"maxFailures":3}`}}}
	h = &Holder{Store: &Store{Reader: r, Namespace: "ns", Name: "login-security"}, Log: logr.Discard()}
	if !h.Refresh(context.Background()) {
		t.Fatal("first reading")
	}
	r.mu.Lock()
	r.failing = 1
	r.mu.Unlock()
	if h.Refresh(context.Background()) || !h.Ready() || h.Limits().MaxFailures != 3 {
		t.Errorf("after: %v %+v", h.Ready(), h.Limits())
	}
}

// Names are taken as written by Parse and Lenient alike (review L-A): a
// requireTOTP in another case is refused by Parse, and Lenient takes it as
// a requireTOTP that did not read, on where codes can be checked.
func TestReviewLenientCaseVariantRequireTOTP(t *testing.T) {
	if _, err := Parse([]byte(`{"RequireTOTP": true}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse took a name in another case: %v", err)
	}
	if _, err := Parse([]byte(`{"MaxFailures": 3}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse took a name in another case: %v", err)
	}
	for _, raw := range []string{`{"RequireTOTP": true}`, `{"RequireTOTP": true, "maxFailures": 2}`, `{"REQUIRETOTP": false, "maxFailures": 3}`} {
		l, unread := Lenient([]byte(raw), true)
		if !l.RequireTOTP {
			t.Errorf("%s: requireTOTP off, unread %v", raw, unread)
		}
		if l, _ := Lenient([]byte(raw), false); l.RequireTOTP {
			t.Errorf("%s: requireTOTP on with no key", raw)
		}
	}
	// Another field in another case is that field not read: the built-in
	// rule, never the value written; and, being a name not known, it may
	// be requireTOTP misspelt (review L-2): on where codes can be checked.
	l, unread := Lenient([]byte(`{"MaxFailures": 50, "maxSessions": 5}`), true)
	if l.MaxFailures != accounts.DefaultLimits.MaxFailures || l.MaxSessions != 5 || !l.RequireTOTP || strings.Join(unread, ",") != "MaxFailures" {
		t.Errorf("%+v %v", l, unread)
	}
}

// Any name not known in settings that do not pass may be requireTOTP
// written wrong (review L-2): a trailing space, a character unseen, a
// misspelling. Taken as on where codes can be checked, never as off.
func TestLenientUnknownNameMayBeRequireTOTP(t *testing.T) {
	for _, raw := range []string{
		`{"requireTOTP ":true}`,
		"{\"require\u200bTOTP\":true}",
		`{"requireTotp":true}`,
		`{"requireTOPT":true}`,
		`{"require_totp":true}`,
		`{"requireTOTP":false,"lockSecond":600}`,
		`{"requireTOTP":false,"requireTOTP ":true}`,
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Parse took it: %v", raw, err)
		}
		if l, unread := Lenient([]byte(raw), true); !l.RequireTOTP || len(unread) == 0 {
			t.Errorf("%s: requireTOTP off, unread %v", raw, unread)
		}
		if l, _ := Lenient([]byte(raw), false); l.RequireTOTP {
			t.Errorf("%s: requireTOTP on with no key", raw)
		}
	}
}

// Until what is stored was ever known (review H-1), the rules are the
// built-in ones with requireTOTP on where codes can be checked, as for a
// requireTOTP that does not read: before the first reading, and after
// readings that fail; a reading puts the stored ones in effect.
func TestHolderUnknownRequiresTOTP(t *testing.T) {
	r := &fakeReader{failing: 1 << 30, cm: &corev1.ConfigMap{Data: map[string]string{Key: `{"requireTOTP":false,"minPasswordLength":20}`}}}
	key := true
	h := &Holder{Store: &Store{Reader: r, Namespace: "ns", Name: "ls"}, Log: logr.Discard(), TOTPAvailable: func() bool { return key }}
	want := accounts.DefaultLimits
	want.RequireTOTP = true
	if l := h.Limits(); l != want {
		t.Errorf("before the first reading: %+v", l)
	}
	if h.Refresh(context.Background()) || h.Ready() {
		t.Fatal("known while unreadable")
	}
	if l := h.Limits(); l != want {
		t.Errorf("after a failed reading: %+v", l)
	}
	// No key: on would lock every account without two-step out.
	key = false
	if h.Refresh(context.Background()); h.Limits() != accounts.DefaultLimits {
		t.Errorf("no key: %+v", h.Limits())
	}
	h2 := &Holder{Store: &Store{Reader: r, Namespace: "ns", Name: "ls"}, Log: logr.Discard(), TOTPAvailable: func() bool { return false }}
	if h2.Limits() != accounts.DefaultLimits {
		t.Errorf("no key, before the first reading: %+v", h2.Limits())
	}
	// Read: what is stored, off as stored.
	key = true
	r.mu.Lock()
	r.failing = 0
	r.mu.Unlock()
	if !h.Refresh(context.Background()) || !h.Ready() {
		t.Fatal("not known once readable")
	}
	if l := h.Limits(); l.RequireTOTP || l.MinPassword != 20 {
		t.Errorf("once read: %+v", l)
	}
}

// Review 4 M-2: rules kept field by field from settings that do not pass
// are a floor for a reading that then fails, whether settings that passed
// came before or not; settings that pass again replace them whole.
func TestHolderInvalidThenUnreadableKeepsFloor(t *testing.T) {
	const invalid = `{"requireTOTP":true,"minPasswordLength":20,"lockSecond":600}`
	for _, first := range []string{"", `{"minPasswordLength":14}`} {
		r := &fakeReader{cm: &corev1.ConfigMap{Data: map[string]string{}}}
		if first != "" {
			r.cm.Data[Key] = first
		}
		h := &Holder{Store: &Store{Reader: r, Namespace: "ns", Name: "ls"}, Log: logr.Discard(), TOTPAvailable: func() bool { return true }}
		if !h.Refresh(context.Background()) {
			t.Fatalf("first %q: not known", first)
		}
		r.mu.Lock()
		r.cm.Data[Key] = invalid
		r.mu.Unlock()
		h.Refresh(context.Background())
		l := h.Limits()
		if !l.RequireTOTP || l.MinPassword != 20 {
			t.Fatalf("first %q: invalid not read field by field: %+v", first, l)
		}
		r.mu.Lock()
		r.failing = 3
		r.mu.Unlock()
		for range 3 {
			if h.Refresh(context.Background()) {
				t.Fatal("a failed reading said known")
			}
			if l2 := h.Limits(); !l2.RequireTOTP || l2.MinPassword < 20 || !h.Ready() {
				t.Fatalf("first %q: loosened on a failed reading after an invalid one: %+v -> %+v", first, l, l2)
			}
		}
		r.mu.Lock()
		r.cm.Data[Key] = `{"minPasswordLength":13}`
		r.mu.Unlock()
		h.Refresh(context.Background())
		if l3 := h.Limits(); l3.RequireTOTP || l3.MinPassword != 13 {
			t.Fatalf("first %q: settings that pass did not replace the floor: %+v", first, l3)
		}
	}
}

// Stored settings that do not read keep the pattern rules on, whatever the
// file says of them, and the kinds of character asked for where they read.
func TestLenientPasswordRules(t *testing.T) {
	for _, c := range []struct {
		name, data string
		classes    int
		unread     string
	}{
		{"weak allowed, bad field next to it", `{"allowWeakPasswords":true,"maxSessions":500}`, 0, "maxSessions"},
		{"weak allowed not a bool", `{"allowWeakPasswords":1,"passwordCharClasses":2}`, 2, "allowWeakPasswords"},
		{"kinds out of bounds", `{"passwordCharClasses":9,"maxSessions":500}`, 0, "maxSessions,passwordCharClasses"},
		{"kinds a string", `{"passwordCharClasses":"4"}`, 0, "passwordCharClasses"},
	} {
		l, unread := Lenient([]byte(c.data), false)
		if l.AllowWeakPasswords || l.PasswordCharClasses != c.classes || strings.Join(unread, ",") != c.unread {
			t.Errorf("%s: %+v %v", c.name, l, unread)
		}
	}
}
