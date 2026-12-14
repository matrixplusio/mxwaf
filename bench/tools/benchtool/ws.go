package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
)

const (
	maxConns      = 100000
	maxRate       = 10000
	maxMsg        = 64 << 10
	maxEchoSample = 1 << 20
)

type wsResult struct {
	Target      string      `json:"target"`
	Requested   int         `json:"requested"`
	Opened      int64       `json:"opened"`
	Failed      int64       `json:"failed"`
	Dropped     int64       `json:"dropped"`
	HeldAtEnd   int64       `json:"held_at_end"`
	EchoErrors  int64       `json:"echo_errors"`
	Connect     percentiles `json:"connect"`
	Echo        percentiles `json:"echo"`
	FirstErrors []string    `json:"first_errors,omitempty"`
}

type wsRun struct {
	addr, host, path string
	msg              []byte
	interval, dialTO time.Duration

	mu        sync.Mutex
	connect   []time.Duration
	echo      []time.Duration
	errs      []string
	opened    atomic.Int64
	failed    atomic.Int64
	dropped   atomic.Int64
	echoErrs  atomic.Int64
	heldAtEnd atomic.Int64
}

func runWS(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ws", flag.ContinueOnError)
	addr := fs.String("addr", "", "host:port to dial (the gateway)")
	host := fs.String("host", "", "Host header; default -addr")
	path := fs.String("path", "/ws", "request path")
	conns := fs.Int("conns", 1000, "connections to open")
	rate := fs.Int("rate", 200, "new connections per second (fixed schedule)")
	hold := fs.Duration("hold", 60*time.Second, "how long to hold them all once open")
	interval := fs.Duration("interval", 5*time.Second, "one echo per connection this often; 0 for none")
	size := fs.Int("msg", 64, "echo message size in bytes")
	dialTO := fs.Duration("dial-timeout", 10*time.Second, "handshake timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *addr == "" || !strings.HasPrefix(*path, "/") {
		return errors.New("ws: -addr and a -path starting with / are required")
	}
	if *conns < 1 || *conns > maxConns || *rate < 1 || *rate > maxRate || *size < 1 || *size > maxMsg || *hold <= 0 || *interval < 0 {
		return fmt.Errorf("ws: -conns 1..%d, -rate 1..%d, -msg 1..%d, -hold > 0, -interval >= 0", maxConns, maxRate, maxMsg)
	}
	if *host == "" {
		*host = *addr
	}
	r := &wsRun{addr: *addr, host: *host, path: *path, msg: []byte(strings.Repeat("m", *size)), interval: *interval, dialTO: *dialTO}

	start := time.Now()
	ramp := time.Duration(float64(*conns) / float64(*rate) * float64(time.Second))
	end := start.Add(ramp + *hold)
	var wg sync.WaitGroup
	// Open on a fixed schedule, not as fast as the previous handshake allows,
	// so that a slow gateway is not given a slower load (coordinated omission).
	for i := 0; i < *conns; i++ {
		at := start.Add(time.Duration(float64(i) / float64(*rate) * float64(time.Second)))
		time.Sleep(time.Until(at))
		wg.Add(1)
		go func() { defer wg.Done(); r.one(end) }()
	}
	wg.Wait()
	res := wsResult{
		Target: *addr + *path, Requested: *conns,
		Opened: r.opened.Load(), Failed: r.failed.Load(), Dropped: r.dropped.Load(),
		HeldAtEnd: r.heldAtEnd.Load(), EchoErrors: r.echoErrs.Load(),
		Connect: summarize(r.connect), Echo: summarize(r.echo), FirstErrors: r.errs,
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func (r *wsRun) note(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.errs) < 10 {
		r.errs = append(r.errs, err.Error())
	}
}

func (r *wsRun) one(end time.Time) {
	t0 := time.Now()
	conn, err := r.dial()
	if err != nil {
		r.failed.Add(1)
		r.note(err)
		return
	}
	defer func() { _ = conn.Close() }()
	r.opened.Add(1)
	r.mu.Lock()
	r.connect = append(r.connect, time.Since(t0))
	r.mu.Unlock()

	for {
		wait := time.Until(end)
		if r.interval > 0 && r.interval < wait {
			wait = r.interval
		}
		if wait <= 0 {
			r.heldAtEnd.Add(1)
			return
		}
		time.Sleep(wait)
		if !time.Now().Before(end) {
			r.heldAtEnd.Add(1)
			return
		}
		if r.interval == 0 {
			continue
		}
		e0 := time.Now()
		_ = conn.SetDeadline(e0.Add(10 * time.Second))
		var reply []byte
		if err := websocket.Message.Send(conn, r.msg); err != nil {
			r.dropped.Add(1)
			r.note(err)
			return
		}
		if err := websocket.Message.Receive(conn, &reply); err != nil {
			r.echoErrs.Add(1)
			r.dropped.Add(1)
			r.note(err)
			return
		}
		r.mu.Lock()
		if len(r.echo) < maxEchoSample {
			r.echo = append(r.echo, time.Since(e0))
		}
		r.mu.Unlock()
	}
}

// dial connects to addr but names host in the handshake, so that the
// gateway routes by Host as it would for a browser.
func (r *wsRun) dial() (*websocket.Conn, error) {
	cfg, err := websocket.NewConfig("ws://"+r.host+r.path, "http://"+r.host+"/")
	if err != nil {
		return nil, err
	}
	nc, err := net.DialTimeout("tcp", r.addr, r.dialTO)
	if err != nil {
		return nil, err
	}
	_ = nc.SetDeadline(time.Now().Add(r.dialTO))
	ws, err := websocket.NewClient(cfg, nc)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	return ws, nil
}
