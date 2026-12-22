package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/matrixplusio/mxwaf/controlplane/accesslog"
)

func TestHostFlagsCheck(t *testing.T) {
	dir := t.TempDir()
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0o777)
	api := apiFlags{addr: "127.0.0.1:9443", uiDir: "/opt/ui"}
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		h   hostFlags
		api apiFlags
		ok  bool
	}{
		"none":                {hostFlags{auditRetention: 180 * day}, apiFlags{}, true},
		"host":                {hostFlags{historyDir: dir, uploadDir: dir, auditRetention: 180 * day}, api, true},
		"uploads alone":       {hostFlags{uploadDir: dir, auditRetention: 180 * day}, api, false},
		"history, no api":     {hostFlags{historyDir: dir, auditRetention: 180 * day}, apiFlags{}, false},
		"others write it":     {hostFlags{historyDir: open, auditRetention: 180 * day}, api, false},
		"relative":            {hostFlags{historyDir: "var/lib", auditRetention: 180 * day}, api, false},
		"accounts":            {hostFlags{accountDSN: "/etc/mxwaf/db/ui.dsn", stateFile: "/var/lib/mxwaf/ui-state", auditRetention: 180 * day}, api, true},
		"accounts, no ui":     {hostFlags{accountDSN: "/etc/mxwaf/db/ui.dsn", stateFile: "/x", auditRetention: 180 * day}, apiFlags{addr: api.addr}, false},
		"no state":            {hostFlags{accountDSN: "/etc/mxwaf/db/ui.dsn", auditRetention: 180 * day}, api, false},
		"password alone":      {hostFlags{adminPassword: "/x", auditRetention: 180 * day}, api, false},
		"retention short":     {hostFlags{auditRetention: time.Hour}, api, false},
		"events, no api":      {hostFlags{eventStoreDSN: "/x", auditRetention: 180 * day}, apiFlags{}, false},
		"alerting":            {hostFlags{historyDir: dir, alerting: true, alertingFile: "/etc/mxwaf/alerting.json", auditRetention: 180 * day}, api, true},
		"alerting, no file":   {hostFlags{historyDir: dir, alerting: true, auditRetention: 180 * day}, api, false},
		"alerting file alone": {hostFlags{alertingFile: "/etc/mxwaf/alerting.json", auditRetention: 180 * day}, api, false},
		"alerting relative":   {hostFlags{historyDir: dir, alertingFile: "etc/alerting.json", auditRetention: 180 * day}, api, false},
		"retention":           {hostFlags{historyDir: dir, retentionFile: "/etc/mxwaf/retention.json", auditRetention: 180 * day}, api, true},
		"retention alone":     {hostFlags{retentionFile: "/etc/mxwaf/retention.json", auditRetention: 180 * day}, api, false},
		"retention relative":  {hostFlags{historyDir: dir, retentionFile: "etc/retention.json", auditRetention: 180 * day}, api, false},
		"uploads hold config": {hostFlags{historyDir: dir, uploadDir: dir, configPath: filepath.Join(dir, "mxwaf.json"), auditRetention: 180 * day}, api, false},
		"uploads hold alerts": {hostFlags{historyDir: dir, uploadDir: dir, alertingFile: filepath.Join(dir, "sub", "alerting.json"), auditRetention: 180 * day}, api, false},
		"config beside":       {hostFlags{historyDir: dir, uploadDir: dir, configPath: filepath.Join(filepath.Dir(dir), "mxwaf.json"), auditRetention: 180 * day}, api, true},
		"uploads hold look":   {hostFlags{historyDir: dir, uploadDir: dir, appearanceFile: filepath.Join(dir, "appearance.json"), auditRetention: 180 * day}, api, false},
		"uploads hold keep":   {hostFlags{historyDir: dir, uploadDir: dir, retentionFile: filepath.Join(dir, "retention.json"), auditRetention: 180 * day}, api, false},
		"access log file":     {hostFlags{historyDir: dir, accessLogDir: "/var/lib/mxwaf/access-log", accessLogFile: "/etc/mxwaf/access-log.json", auditRetention: 180 * day}, api, true},
		// Ignored with a warning (openAccessLog): an empty -access-log-dir
		// turns the log off and must not stop the control plane.
		"access log file alone":           {hostFlags{historyDir: dir, accessLogFile: "/etc/mxwaf/access-log.json", auditRetention: 180 * day}, api, true},
		"access log file without history": {hostFlags{accessLogDir: "/var/lib/mxwaf/access-log", accessLogFile: "/etc/mxwaf/access-log.json", auditRetention: 180 * day}, api, false},
		"access log file twice":           {hostFlags{historyDir: dir, accessLogDir: "/var/lib/mxwaf/access-log", accessLogFile: "/etc/mxwaf/retention.json", retentionFile: "/etc/mxwaf/retention.json", auditRetention: 180 * day}, api, false},
		"one file twice":                  {hostFlags{historyDir: dir, alertingFile: "/etc/mxwaf/settings.json", retentionFile: "/etc/mxwaf/settings.json", auditRetention: 180 * day}, api, false},
		"look is config":                  {hostFlags{historyDir: dir, configPath: "/etc/mxwaf/mxwaf.json", appearanceFile: "/etc/mxwaf/mxwaf.json", auditRetention: 180 * day}, api, false},
		"files apart":                     {hostFlags{historyDir: dir, configPath: "/etc/mxwaf/mxwaf.json", alertingFile: "/etc/mxwaf/alerting.json", appearanceFile: "/etc/mxwaf/appearance.json", retentionFile: "/etc/mxwaf/retention.json", auditRetention: 180 * day}, api, true},
	} {
		if err := c.h.check(c.api); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStateMarker(t *testing.T) {
	m := stateMarker{filepath.Join(t.TempDir(), "ui-state")}
	if ok, err := m.initialised(); ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := m.mark(); err != nil {
		t.Fatal(err)
	}
	if ok, err := m.initialised(); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if fi, _ := os.Stat(m.path); fi.Mode().Perm() != 0o600 {
		t.Errorf("%v", fi.Mode())
	}
}

// A log directory that cannot be used leaves the log off and the control
// plane up: the gateways' configuration comes from it (review M-A).
func TestAccessLogDirUnusableKeepsRunning(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := hostFlags{accessLogDir: file}.openAccessLog(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || l != nil {
		t.Fatalf("got %v, %v; want no log and no error", l, err)
	}
	l, err = hostFlags{}.openAccessLog(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || l != nil {
		t.Fatalf("no directory: got %v, %v", l, err)
	}
}

// The settings reach the log at each check; a file broken by hand shows no
// more than before: no header, and the query string never in full.
func TestAccessLogSettingsReader(t *testing.T) {
	dir := t.TempDir()
	l, err := accesslog.New(accesslog.Config{Dir: filepath.Join(dir, "log")})
	if err != nil {
		t.Fatal(err)
	}
	h := hostFlags{accessLogFile: filepath.Join(dir, "access-log.json")}
	store := h.accessLogSettingsStore()
	read := accessLogSettingsReader(slog.New(slog.NewTextHandler(io.Discard, nil)), store, l)
	if got := read(); len(got) != 0 {
		t.Fatalf("no file: %v", got)
	}
	ctx := context.Background()
	_, version, err := store.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, accesslog.Settings{Headers: []string{"x-tenant"}, Query: accesslog.QueryFull}, version); err != nil {
		t.Fatal(err)
	}
	if got := read(); len(got) != 1 || got[0] != "x-tenant" {
		t.Fatalf("stored: %v", got)
	}
	if err := os.WriteFile(h.accessLogFile, []byte(`{"configMap":{"version":9,"data":{"access-log.json":"{\"query\":\"everything\"}"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := read(); len(got) != 0 {
		t.Fatalf("unreadable: headers %v", got)
	}
}

// An empty -access-log-dir with the unit's -access-log-file: the log is off,
// said once, and the control plane starts.
func TestAccessLogFileWithoutDir(t *testing.T) {
	var buf strings.Builder
	h := hostFlags{accessLogFile: "/etc/mxwaf/access-log.json"}
	l, err := h.openAccessLog(slog.New(slog.NewTextHandler(&buf, nil)))
	if l != nil || err != nil || !strings.Contains(buf.String(), "-access-log-file is ignored") {
		t.Errorf("%v %v %q", l, err, buf.String())
	}
}

// Settings that do not read when the control plane starts keep the least:
// what was chosen before (query off here) is not known, and the defaults
// would keep more.
func TestAccessLogBrokenSettingsAtStart(t *testing.T) {
	dir := t.TempDir()
	h := hostFlags{accessLogFile: filepath.Join(dir, "access-log.json")}
	if err := os.WriteFile(h.accessLogFile, []byte(`{"configMap":{"version":3,"data":{"access-log.json":"{\"query\":\"off\",\"x\":1}"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := accesslog.New(accesslog.Config{Dir: filepath.Join(dir, "log")})
	if err != nil {
		t.Fatal(err)
	}
	read := accessLogSettingsReader(slog.New(slog.NewTextHandler(io.Discard, nil)), h.accessLogSettingsStore(), l)
	if got := read(); len(got) != 0 {
		t.Fatalf("headers %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.Run(ctx)
	now := time.Now()
	l.Receive("edge", []*datav3.HTTPAccessLogEntry{{CommonProperties: &datav3.AccessLogCommon{StartTime: timestamppb.New(now)},
		Request: &datav3.HTTPRequestProperties{Path: "/p?email=alice@example.test&q=1", Referer: "https://a.test/?q=2"}}})
	for range 100 {
		res, err := l.Search(context.Background(), accesslog.Query{Since: now.Add(-time.Minute), Until: now.Add(time.Minute), Limit: 10})
		if err == nil && len(res.Items) == 1 {
			if e := res.Items[0]; e.Query != "" || e.Referer != "https://a.test/" || e.Path != "/p" {
				t.Errorf("kept %+v", e)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the entry was not written")
}
