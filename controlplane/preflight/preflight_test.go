package preflight

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// tool writes a stand-in for the real one, which has tests of its own.
func tool(t *testing.T, body string) (path, log string) {
	t.Helper()
	dir := t.TempDir()
	path, log = filepath.Join(dir, "tool"), filepath.Join(dir, "log")
	script := "#!/bin/sh\necho run >> " + log + "\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path, log
}

func runs(t *testing.T, log string) int {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		return 0
	}
	return strings.Count(string(data), "run")
}

func TestVerdictsByExitStatus(t *testing.T) {
	for body, want := range map[string]Verdict{
		"exit 0":               Passed,
		"echo bad >&2; exit 1": Refused,
		"exit 2":               NotChecked,
		"kill -9 $$":           NotChecked,
	} {
		path, _ := tool(t, body)
		if got, _ := New(path, t.TempDir()).Check(context.Background(), []byte("{}")); got != want {
			t.Errorf("%s: %v, want %v", body, got, want)
		}
	}
}

// Not a pass, which is what would hold up the whole gateway again.
func TestToolMissingIsNotAPass(t *testing.T) {
	c := New(filepath.Join(t.TempDir(), "gone"), t.TempDir())
	if c.Ready() == nil {
		t.Error("ready")
	}
	if got, _ := c.Check(context.Background(), []byte("{}")); got != NotChecked {
		t.Errorf("got %v", got)
	}
}

func TestOutOfTimeIsNotAVerdict(t *testing.T) {
	path, log := tool(t, "exec sleep 30")
	c := New(path, t.TempDir())
	c.timeout = 100 * time.Millisecond
	c.retry = 0
	for range 2 {
		if got, _ := c.Check(context.Background(), []byte("{}")); got != NotChecked {
			t.Errorf("got %v", got)
		}
	}
	if n := runs(t, log); n != 2 {
		t.Errorf("%d runs: an answer that is no verdict was remembered", n)
	}
}

func TestVerdictIsKeptByContent(t *testing.T) {
	path, log := tool(t, "exit 0")
	c := New(path, t.TempDir())
	for range 3 {
		c.Check(context.Background(), []byte(`{"a":1}`))
	}
	c.Check(context.Background(), []byte(`{"a":2}`))
	if n := runs(t, log); n != 2 {
		t.Errorf("%d runs", n)
	}
}

// The file is gone after, the environment not passed, the argument fixed.
func TestWhatTheToolIsGiven(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "seen")
	path, _ := tool(t, `echo "$1 $3 [$SECRET_FOR_TEST]" > `+out)
	t.Setenv("SECRET_FOR_TEST", "x")
	if got, _ := New(path, dir).Check(context.Background(), []byte("{}")); got != Passed {
		t.Fatalf("got %v", got)
	}
	seen, err := os.ReadFile(out)
	if err != nil || !strings.HasPrefix(string(seen), "openapi --sha256 []") {
		t.Errorf("seen %q %v", seen, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestRunningIsBounded(t *testing.T) {
	path, _ := tool(t, "exec sleep 0.2")
	c := New(path, t.TempDir())
	done := make(chan struct{})
	over := make(chan int, 16)
	go func() {
		defer close(over)
		for {
			select {
			case <-done:
				return
			default:
				over <- len(c.running)
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()
	finished := make(chan struct{}, 6)
	for i := range 6 {
		go func() {
			c.Check(context.Background(), []byte(strconv.Itoa(i)))
			finished <- struct{}{}
		}()
	}
	for range 6 {
		<-finished
	}
	close(done)
	for n := range over {
		if n > maxRunning {
			t.Fatalf("%d at once", n)
		}
	}
}

func TestReadyNeedsSomewhereToWrite(t *testing.T) {
	path, _ := tool(t, "exit 0")
	if err := New(path, filepath.Join(t.TempDir(), "gone")).Ready(); err == nil {
		t.Error("ready with nowhere to write")
	}
	if err := New(path, t.TempDir()).Ready(); err != nil {
		t.Error(err)
	}
}

// Soon, not at once: a hanging tool would cost its timeout at every reconcile.
func TestNoAnswerIsAskedAgainNotAtOnce(t *testing.T) {
	path, log := tool(t, "exit 3")
	c := New(path, t.TempDir())
	for range 3 {
		if got, _ := c.Check(context.Background(), []byte("{}")); got != NotChecked {
			t.Errorf("got %v", got)
		}
	}
	if n := runs(t, log); n != 1 {
		t.Errorf("%d runs", n)
	}
}

func TestCallerGoingAwayIsNotRemembered(t *testing.T) {
	path, log := tool(t, "exit 0")
	c := New(path, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.Check(ctx, []byte("{}"))
	if got, _ := c.Check(context.Background(), []byte("{}")); got != Passed {
		t.Errorf("got %v, %d runs", got, runs(t, log))
	}
}

func TestReadyClearsWhatADeadProcessLeft(t *testing.T) {
	path, _ := tool(t, "exit 0")
	dir := t.TempDir()
	stale := filepath.Join(dir, "definition-1.json")
	if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(path, dir).Ready(); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}
