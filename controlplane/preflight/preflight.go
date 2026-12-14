// Package preflight asks the module's own code whether it would load an
// interface definition. The module refuses a whole configuration over one
// definition it cannot compile, holding back every update of the gateway, so
// this is asked before delivery: a definition that fails closes its routes
// alone.
package preflight

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// errNoMemory is a check not run for want of memory: the container's limit
// less what the control plane holds now, and what the checks running hold,
// leaves less than a check needs (review 5 M-1). The definition is then not
// checked, as when the tool cannot run, and asked about again later.
var errNoMemory = errors.New("not enough memory left in the container for a definition check")

var skipped = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "mxwaf_controlplane_definition_checks_skipped_total",
	Help: "Interface definition checks not run, by reason: memory (the container's limit less what the control plane holds and the checks running hold left too little); the definition is not checked, and its routes run without the context layer until it is.",
}, []string{"reason"})

func init() { metrics.Registry.MustRegister(skipped) }

// Verdict is what a check came to.
type Verdict int

const (
	// Passed: the module would load it.
	Passed Verdict = iota + 1
	// Refused: the module would not.
	Refused
	// NotChecked: no answer, for instance the tool missing or out of time.
	// It is no verdict and is not remembered, and callers must not treat it
	// as a pass: the module may still refuse the definition.
	NotChecked
)

const (
	checkTimeout = 10 * time.Second
	// maxRunning bounds the tools running at once: each compiles up to the
	// largest definition, inside the control plane's memory limit.
	maxRunning = 2
	// A refusal is remembered for a while only: the tool also exits 1 over a
	// file it could not read, which is not about the content.
	refusalLasts = 5 * time.Minute
	// No answer is asked again soon, but not at every reconcile: a tool that
	// hangs would cost its timeout each time.
	notCheckedLasts = 30 * time.Second
	maxVerdicts     = 1024
	maxDetail       = 4 << 10
)

// Checker runs one tool. Its answers are kept by content digest, as a
// definition's are the same wherever it is mounted.
type Checker struct {
	path, dir string
	timeout   time.Duration
	retry     time.Duration
	running   chan struct{}

	mu       sync.Mutex
	verdicts map[string]remembered
	// reserved is what the checks running were given; Go's own soft limit
	// is lowered by as much while they run, the two sharing one cgroup.
	reserved uint64
}

type remembered struct {
	verdict Verdict
	detail  string
	at      time.Time
}

// New returns a checker running the tool at path, writing what it checks
// under dir ("" for the system's temporary directory).
func New(path, dir string) *Checker {
	return &Checker{path: path, dir: dir, timeout: checkTimeout, retry: notCheckedLasts, running: make(chan struct{}, maxRunning), verdicts: map[string]remembered{}}
}

// Ready says whether the tool can be run, for a problem at start to be logged
// rather than first seen on a route. The directory given at New is taken as
// this checker's own: what looks left over in it is removed.
func (c *Checker) Ready() error {
	info, err := os.Stat(c.path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return errors.New("not an executable file")
	}
	// Left by a process that died mid-check: nothing else writes here, and
	// the volume is small enough to fill. Not in the system's directory,
	// which is not ours.
	if c.dir != "" {
		stale, _ := filepath.Glob(filepath.Join(c.dir, "definition-*.json"))
		for _, name := range stale {
			_ = os.Remove(name)
		}
	}
	if _, err := containerToolMemory(0); err != nil {
		return err
	}
	// The runtime image has no /tmp of its own: without somewhere to write,
	// every check would fail, and every route naming a definition close.
	f, err := os.CreateTemp(c.dir, "definition-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString("{}")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Check says whether the module would load this definition. detail is the
// tool's own words, which quote the definition: for the log only.
func (c *Checker) Check(ctx context.Context, data []byte) (verdict Verdict, detail string) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	c.mu.Lock()
	if r, ok := c.verdicts[digest]; ok && c.current(r) {
		c.mu.Unlock()
		return r.verdict, r.detail
	}
	c.mu.Unlock()

	select {
	case c.running <- struct{}{}:
		defer func() { <-c.running }()
	case <-ctx.Done():
		return NotChecked, ctx.Err().Error()
	}
	verdict, detail = c.run(ctx, data, digest)
	// A caller going away says nothing about the tool.
	if ctx.Err() == nil {
		c.mu.Lock()
		if len(c.verdicts) >= maxVerdicts {
			clear(c.verdicts)
		}
		c.verdicts[digest] = remembered{verdict, detail, time.Now()}
		c.mu.Unlock()
	}
	return verdict, detail
}

func (c *Checker) current(r remembered) bool {
	switch r.verdict {
	case Passed:
		return true
	case Refused:
		return time.Since(r.at) < refusalLasts
	}
	return time.Since(r.at) < c.retry
}

// reserve gives a check its share of the container's memory: what is
// left, at the time, by the control plane and the checks running. While it
// runs Go's heap limit is lowered as much, so that the two together stay
// within the container's.
func (c *Checker) reserve() (uint64, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	memory, err := containerToolMemory(c.reserved)
	if err != nil {
		if errors.Is(err, errNoMemory) {
			skipped.WithLabelValues("memory").Inc()
			slog.Warn("an interface definition is not checked now, for want of memory; its routes run without the context layer until it is", "detail", err.Error())
		}
		return 0, nil, err
	}
	c.reserved += memory
	squeezed := int64(0)
	if cur := debug.SetMemoryLimit(-1); cur != math.MaxInt64 && memory < math.MaxInt64 && cur > int64(memory) {
		squeezed = int64(memory)
		debug.SetMemoryLimit(cur - squeezed)
	}
	return memory, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.reserved -= memory
		if squeezed > 0 {
			debug.SetMemoryLimit(debug.SetMemoryLimit(-1) + squeezed)
		}
	}, nil
}

func (c *Checker) run(ctx context.Context, data []byte, digest string) (Verdict, string) {
	f, err := os.CreateTemp(c.dir, "definition-*.json")
	if err != nil {
		return NotChecked, err.Error()
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return NotChecked, err.Error()
	}
	memory, release, err := c.reserve()
	if err != nil {
		return NotChecked, err.Error()
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// Started directly, not by a shell, and the name is one made here. No
	// environment: the control plane's credentials are not the tool's.
	cmd := exec.CommandContext(ctx, c.path, "openapi", f.Name(), "--sha256", digest)
	cmd.Env = []string{}
	var words limited
	cmd.Stderr = &words
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return NotChecked, err.Error()
	}
	if err := limitResources(cmd.Process.Pid, memory); err != nil {
		slog.Warn("the openapi preflight tool runs without its resource limits", "error", err)
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return NotChecked, "out of time"
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return Passed, ""
	case errors.As(err, &exit) && exit.ExitCode() == 1:
		return Refused, string(words)
	}
	return NotChecked, err.Error() + ": " + string(words)
}

// limited keeps the start of what is written and takes the rest without
// complaint, so that a tool with much to say is not stopped for it.
type limited []byte

func (l *limited) Write(p []byte) (int, error) {
	if room := maxDetail - len(*l); room > 0 {
		*l = append(*l, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

var _ io.Writer = (*limited)(nil)
