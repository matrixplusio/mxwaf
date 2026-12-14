package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The release scenarios need what fortio does not report: which version
// answered each request, when, and whether connections were cut. rollout
// sends requests on a fixed schedule (open loop: latency counts from the
// scheduled time, so a stalled gateway cannot slow the load down) and keeps
// a timeline of answers per version.

const (
	maxRolloutRate = 20000
	maxSessions    = 10000
	maxSamples     = 2 << 20
)

type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(v string) error {
	k, _, ok := strings.Cut(v, ":")
	if !ok || strings.TrimSpace(k) == "" || strings.ContainsAny(v, "\r\n") {
		return fmt.Errorf("header %q is not name: value", v)
	}
	*h = append(*h, v)
	return nil
}

type versionSeen struct {
	Count     int64 `json:"count"`
	FirstNano int64 `json:"first_unix_nano"`
	LastNano  int64 `json:"last_unix_nano"`
}

type rolloutResult struct {
	URL              string                    `json:"url"`
	Rate             int                       `json:"rate"`
	StartUnixNano    int64                     `json:"start_unix_nano"`
	Sent             int64                     `json:"sent"`
	ClientDropped    int64                     `json:"client_dropped"`
	Statuses         map[string]int64          `json:"statuses"`
	Errors           map[string]int64          `json:"errors"`
	Versions         map[string]*versionSeen   `json:"versions"`
	Unexpected       int64                     `json:"unexpected"`
	Connections      int64                     `json:"connections_dialed"`
	ConnLimit        int                       `json:"connection_limit"`
	Sessions         int                       `json:"sessions"`
	SessionsSwitched int                       `json:"sessions_switched"`
	BucketMS         int64                     `json:"bucket_ms"`
	Timeline         map[string]map[string]int `json:"timeline"`
	Latency          percentiles               `json:"latency"`
}

type rolloutRun struct {
	mu        sync.Mutex
	res       rolloutResult
	lat       []time.Duration
	sessSeen  []map[string]bool
	bucket    time.Duration
	start     time.Time
	wantCode  int
	inflight  atomic.Int64
	dials     atomic.Int64
	sessionID []string
}

func runRollout(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rollout", flag.ContinueOnError)
	addr := fs.String("addr", "", "host:port to connect to (the gateway)")
	host := fs.String("host", "", "Host header")
	path := fs.String("path", "/", "request path")
	rate := fs.Int("rate", 500, "requests per second (fixed schedule)")
	dur := fs.Duration("duration", 60*time.Second, "how long to send")
	conns := fs.Int("conns", 32, "keep-alive connections at most; more dials mean connections were cut")
	sessions := fs.Int("sessions", 0, "client sessions with a cookie each (0: none)")
	cookie := fs.String("cookie", "bench-session", "session cookie name")
	want := fs.Int("want", 0, "status counted as expected; 0 means any 2xx")
	bucket := fs.Duration("bucket", 100*time.Millisecond, "timeline resolution")
	maxInflight := fs.Int("max-inflight", 8192, "requests outstanding at most; beyond, counted as client_dropped")
	timeout := fs.Duration("timeout", 5*time.Second, "per request")
	var headers headerFlags
	fs.Var(&headers, "header", "extra request header, name: value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *addr == "" || *host == "" || !strings.HasPrefix(*path, "/") {
		return errors.New("rollout: -addr, -host and a -path starting with / are required")
	}
	if *rate < 1 || *rate > maxRolloutRate || *dur <= 0 || *conns < 1 || *sessions < 0 || *sessions > maxSessions ||
		*bucket < time.Millisecond || *maxInflight < 1 || *want < 0 || *want > 599 {
		return fmt.Errorf("rollout: -rate 1..%d, -duration > 0, -conns >= 1, -sessions 0..%d, -bucket >= 1ms, -want 0..599", maxRolloutRate, maxSessions)
	}

	r := &rolloutRun{bucket: *bucket, wantCode: *want}
	r.res = rolloutResult{URL: "http://" + *host + *path, Rate: *rate, Statuses: map[string]int64{}, Errors: map[string]int64{},
		Versions: map[string]*versionSeen{}, ConnLimit: *conns, Sessions: *sessions, BucketMS: bucket.Milliseconds(),
		Timeline: map[string]map[string]int{}}
	for i := 0; i < *sessions; i++ {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		r.sessionID = append(r.sessionID, fmt.Sprintf("s%d-%s", i, hex.EncodeToString(b)))
		r.sessSeen = append(r.sessSeen, map[string]bool{})
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			MaxConnsPerHost:     *conns,
			MaxIdleConnsPerHost: *conns,
			IdleConnTimeout:     5 * time.Minute,
			DisableCompression:  true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				r.dials.Add(1)
				return dialer.DialContext(ctx, network, *addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	r.start = time.Now()
	r.res.StartUnixNano = r.start.UnixNano()
	total := int(float64(*rate) * dur.Seconds())
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		at := r.start.Add(time.Duration(float64(i) / float64(*rate) * float64(time.Second)))
		time.Sleep(time.Until(at))
		r.res.Sent++
		if r.inflight.Load() >= int64(*maxInflight) {
			r.mu.Lock()
			r.res.ClientDropped++
			r.mu.Unlock()
			continue
		}
		r.inflight.Add(1)
		wg.Add(1)
		sess := -1
		if *sessions > 0 {
			sess = i % *sessions
		}
		go func() {
			defer wg.Done()
			defer r.inflight.Add(-1)
			r.one(client, *host, *path, headers, *cookie, sess, at)
		}()
	}
	wg.Wait()
	r.res.Connections = r.dials.Load()
	for _, seen := range r.sessSeen {
		if len(seen) > 1 {
			r.res.SessionsSwitched++
		}
	}
	r.res.Latency = summarize(r.lat)
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(r.res)
}

func (r *rolloutRun) one(c *http.Client, host, path string, headers headerFlags, cookie string, sess int, at time.Time) {
	req, err := http.NewRequest(http.MethodGet, "http://"+host+path, nil)
	if err != nil {
		r.record(at, "", 0, "other", sess)
		return
	}
	for _, h := range headers {
		k, v, _ := strings.Cut(h, ":")
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	if sess >= 0 {
		req.AddCookie(&http.Cookie{Name: cookie, Value: r.sessionID[sess]})
	}
	resp, err := c.Do(req)
	if err != nil {
		r.record(at, "", 0, classify(err), sess)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	r.record(at, resp.Header.Get("X-Bench-Version"), resp.StatusCode, "", sess)
}

func classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNRESET), strings.Contains(err.Error(), "connection reset"):
		return "reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), strings.Contains(err.Error(), "server closed"):
		return "closed"
	case errors.Is(err, os.ErrDeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return "other"
}

func (r *rolloutRun) record(at time.Time, version string, code int, errKind string, sess int) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lat) < maxSamples {
		r.lat = append(r.lat, now.Sub(at))
	}
	b := strconv.FormatInt(int64(at.Sub(r.start)/r.bucket), 10)
	if r.res.Timeline[b] == nil {
		r.res.Timeline[b] = map[string]int{}
	}
	if errKind != "" {
		r.res.Errors[errKind]++
		r.res.Timeline[b]["error:"+errKind]++
		r.res.Unexpected++
		return
	}
	r.res.Statuses[strconv.Itoa(code)]++
	ok := code >= 200 && code < 300
	if r.wantCode != 0 {
		ok = code == r.wantCode
	}
	if !ok {
		r.res.Unexpected++
	}
	key := version
	if key == "" {
		key = "status:" + strconv.Itoa(code)
	}
	r.res.Timeline[b][key]++
	if version == "" {
		return
	}
	v := r.res.Versions[version]
	if v == nil {
		v = &versionSeen{FirstNano: now.UnixNano()}
		r.res.Versions[version] = v
	}
	v.Count++
	v.LastNano = now.UnixNano()
	if sess >= 0 {
		r.sessSeen[sess][version] = true
	}
}

// runFetch prints one small JSON object from inside the cluster, such as a
// backend's /stats; only http URLs, and the body is read up to 64 KiB.
func runFetch(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	url := fs.String("url", "", "http URL to GET")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !strings.HasPrefix(*url, "http://") {
		return errors.New("fetch: -url must be an http URL")
	}
	c := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(*url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch: status %d", resp.StatusCode)
	}
	// Re-indented: the runner reads results from the Pod log, where a result
	// is an indented JSON object (lib/jsonblock.py).
	var v map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&v); err != nil {
		return fmt.Errorf("fetch: not a JSON object: %w", err)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
