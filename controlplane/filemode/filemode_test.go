package filemode

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func file(gateways ...string) string {
	return `{"gateways":[` + strings.Join(gateways, ",") + `]}`
}

func gateway(name, mode string) string {
	return `{"name":"` + name + `","waf":{"mode":"` + mode + `"},"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web-` + name + `","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]}}]}]}`
}

type recorder struct {
	published map[string]string // gateway -> version
	removed   []string
	fail      bool
	// failOn makes delivery fail for one gateway only.
	failOn string
}

func newRunner(t *testing.T) (*Runner, *recorder, string) {
	t.Helper()
	rec := &recorder{published: map[string]string{}}
	path := filepath.Join(t.TempDir(), "gateways.json")
	r := &Runner{
		Path:  path,
		Rules: []dataplane.RuleFile{{Path: "/etc/mxwaf/crs/rules"}},
		Publish: func(_ context.Context, s *snapshot.Snapshot) error {
			if rec.fail || rec.failOn == s.Gateway {
				return errors.New("down")
			}
			rec.published[s.Gateway] = s.Version
			return nil
		},
		Remove: func(gw string) { rec.removed = append(rec.removed, gw) },
	}
	return r, rec, path
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAppliesAndFollowsChanges(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Observe")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := rec.published["edge"]
	if first == "" || r.Status().Gateways[0] != "edge" {
		t.Fatalf("nothing applied: %v %+v", rec.published, r.Status())
	}
	// Same content: nothing to do.
	if err := r.Sync(context.Background()); !errors.Is(err, ErrUnchanged) {
		t.Errorf("unchanged file: %v", err)
	}
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec.published["edge"] == first {
		t.Error("a policy change was not delivered")
	}
}

// A broken file changes nothing: the configuration in effect stays, and the
// refusal is recorded.
func TestBrokenFileKeepsWhatIsInEffect(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block")))
	_ = r.Sync(context.Background())
	good := rec.published["edge"]
	for name, content := range map[string]string{
		"not json":     `{"gateways": [`,
		"unknown mode": file(gateway("edge", "block")),
		"empty":        ``,
	} {
		write(t, path, content)
		if err := r.Sync(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if rec.published["edge"] != good {
			t.Errorf("%s: what is in effect changed", name)
		}
	}
	st := r.Status()
	if st.LastError == "" || st.Refusals != 3 || len(st.Gateways) != 1 {
		t.Errorf("status %+v", st)
	}
	// Fixed again, it is applied and the error clears.
	write(t, path, file(gateway("edge", "Observe")))
	if err := r.Sync(context.Background()); err != nil || r.Status().LastError != "" {
		t.Errorf("after the fix: %v %+v", err, r.Status())
	}
}

// One gateway that cannot be built stops the whole file: no gateway is left
// on a mix of the old file and the new.
func TestFileIsAppliedWholeOrNotAtAll(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block"), gateway("internal", "Block")))
	_ = r.Sync(context.Background())
	before := map[string]string{"edge": rec.published["edge"], "internal": rec.published["internal"]}

	// The second gateway's route excludes more rules than a route may have
	// once merged with its system setting: each is valid, the merge is not.
	var a, b []string
	for i := range 600 {
		a = append(a, itoa(920100+i))
		b = append(b, itoa(930100+i))
	}
	internal := `{"name":"internal","waf":{"excludedRules":[` + strings.Join(a, ",") + `]},"listeners":[{"name":"http","port":8080,"routes":[
		{"name":"web-internal","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":80}]},"waf":{"excludedRules":[` + strings.Join(b, ",") + `]}}]}]}`
	write(t, path, file(gateway("edge", "Observe"), internal))
	err := r.Sync(context.Background())
	if err == nil || !strings.Contains(err.Error(), "uninspected") {
		t.Fatalf("a file with an uninspected route was applied: %v", err)
	}
	if rec.published["edge"] != before["edge"] || rec.published["internal"] != before["internal"] {
		t.Error("part of the refused file was delivered")
	}

	// Allowed explicitly, it goes through.
	r.AllowDegraded = true
	if err := r.Sync(context.Background()); err != nil {
		t.Errorf("with AllowDegraded: %v", err)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestGatewayRemovedFromTheFile(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block"), gateway("internal", "Block")))
	_ = r.Sync(context.Background())
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rec.removed) != 1 || rec.removed[0] != "internal" {
		t.Errorf("removed %v", rec.removed)
	}
}

// A delivery that failed halfway handed over a gateway the file that was last
// complete does not have. Gone from the file again, it still has to go.
func TestGatewayDeliveredByAFailedAttemptIsRemoved(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block")))
	_ = r.Sync(context.Background())
	write(t, path, file(gateway("edge", "Block"), gateway("a-new", "Block"), gateway("z-last", "Block")))
	rec.failOn = "z-last"
	if err := r.Sync(context.Background()); err == nil {
		t.Fatal("a failed delivery was reported as success")
	}
	rec.failOn = ""
	if rec.published["a-new"] == "" {
		t.Fatal("the first gateway was not delivered")
	}
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rec.removed) != 1 || rec.removed[0] != "a-new" {
		t.Errorf("removed %v", rec.removed)
	}
}

// A delivery that fails leaves the file unmarked, so the next check tries the
// whole file again rather than skipping it as unchanged.
func TestFailedDeliveryIsRetried(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block")))
	rec.fail = true
	if err := r.Sync(context.Background()); err == nil {
		t.Fatal("a failed delivery was reported as success")
	}
	rec.fail = false
	if err := r.Sync(context.Background()); err != nil {
		t.Errorf("retry: %v", err)
	}
	if rec.published["edge"] == "" {
		t.Error("never delivered")
	}
}

func TestMissingFileIsAnError(t *testing.T) {
	r, _, _ := newRunner(t)
	if err := r.Sync(context.Background()); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block")))
	r.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for r.Status().Applied.IsZero() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	write(t, path, file(gateway("edge", "Observe")))
	first := ""
	for time.Now().Before(deadline) {
		r.mu.Lock()
		v := rec.published["edge"]
		r.mu.Unlock()
		if first == "" {
			first = v
		} else if v != first {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.mu.Lock()
	changed := rec.published["edge"] != first && first != ""
	r.mu.Unlock()
	if !changed {
		t.Error("Run did not deliver the change")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// Delivery fails for the second of two gateways: the first is already on the
// new file. Putting the old file back must not be taken as "unchanged": the
// first gateway has to be brought back too.
func TestRevertAfterPartialDeliveryIsDelivered(t *testing.T) {
	r, rec, path := newRunner(t)
	oldFile := file(gateway("a", "Block"), gateway("b", "Block"))
	write(t, path, oldFile)
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	blockA := rec.published["a"]

	write(t, path, file(gateway("a", "Observe"), gateway("b", "Observe")))
	rec.failOn = "b"
	if err := r.Sync(context.Background()); err == nil {
		t.Fatal("a failed delivery was reported as success")
	}
	if rec.published["a"] == blockA {
		t.Fatal("the test needs gateway a to have moved to the new file")
	}

	rec.failOn = ""
	write(t, path, oldFile)
	if err := r.Sync(context.Background()); err != nil {
		t.Fatalf("putting the old file back: %v", err)
	}
	if rec.published["a"] != blockA {
		t.Error("gateway a stayed on the file that was taken back")
	}
	if r.Status().LastError != "" {
		t.Errorf("status still reports the old failure: %+v", r.Status())
	}
}

// A file left broken is reported once, not at every check.
func TestBrokenFileIsReportedOnce(t *testing.T) {
	r, _, path := newRunner(t)
	write(t, path, `{"gateways": [`)
	for range 5 {
		_ = r.Sync(context.Background())
	}
	if n := r.Status().Refusals; n != 1 {
		t.Errorf("%d refusals for one broken file", n)
	}
	// A different broken content is a new refusal.
	write(t, path, `{"gateways": `)
	_ = r.Sync(context.Background())
	if n := r.Status().Refusals; n != 2 {
		t.Errorf("%d refusals after a second broken file", n)
	}
}

// Every gateway is checked before any is delivered.
func TestCheckFailureDeliversNothing(t *testing.T) {
	r, rec, path := newRunner(t)
	r.Check = func(s *snapshot.Snapshot) error {
		if s.Gateway == "b" {
			return errors.New("would not be accepted")
		}
		return nil
	}
	write(t, path, file(gateway("a", "Block"), gateway("b", "Block")))
	if err := r.Sync(context.Background()); err == nil {
		t.Fatal("accepted")
	}
	if len(rec.published) != 0 {
		t.Errorf("delivered %v although b was refused", rec.published)
	}
}

func TestNotARegularFile(t *testing.T) {
	r, _, path := newRunner(t)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.Sync(context.Background()); err == nil {
		t.Error("a directory was accepted as the configuration file")
	}
}

// Current is what was delivered: a file that failed to deliver does not
// show, and the model comes with its snapshot.
func TestCurrentIsWhatWasDelivered(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	cur := r.Current()
	if len(cur) != 1 || cur[0].Gateway.Model.Name != "edge" || cur[0].Snapshot.Version != rec.published["edge"] {
		t.Fatalf("%+v", cur)
	}
	write(t, path, file(gateway("edge", "Observe"), gateway("internal", "Block")))
	rec.fail = true
	_ = r.Sync(context.Background())
	if cur := r.Current(); len(cur) != 1 || cur[0].Snapshot.Version != rec.published["edge"] {
		t.Errorf("a failed delivery shows: %+v", cur)
	}
}

// A delivery that fails part way shows each gateway as it was handed
// over: the ones delivered before the failure with the new file.
func TestCurrentAfterPartialDelivery(t *testing.T) {
	r, rec, path := newRunner(t)
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	write(t, path, file(gateway("edge", "Observe"), gateway("internal", "Block")))
	rec.failOn = "internal"
	if err := r.Sync(context.Background()); err == nil {
		t.Fatal("a failed delivery was reported as success")
	}
	cur := r.Current()
	if len(cur) != 1 || cur[0].Gateway.Model.Name != "edge" || cur[0].Snapshot.Version != rec.published["edge"] {
		t.Errorf("%+v", cur)
	}
	if r.Problem() == "" {
		t.Error("no problem reported")
	}
}

// Putting the file in effect back after a refused one clears the problem.
func TestProblemClearedWhenFileRestored(t *testing.T) {
	r, _, path := newRunner(t)
	good := file(gateway("edge", "Block"))
	write(t, path, good)
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	write(t, path, file(gateway("edge", "Nonsense")))
	_ = r.Sync(context.Background())
	if r.Problem() == "" {
		t.Fatal("refusal not reported")
	}
	write(t, path, good)
	_ = r.Sync(context.Background())
	if p := r.Problem(); p != "" {
		t.Errorf("still reported: %s", p)
	}
}
