package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
)

// Upper bounds on what a request may ask for. The backend is reachable through
// every gateway under test, so its parameters are untrusted input like any other.
const (
	maxSize    = 4 << 20
	maxDelay   = 10 * time.Second
	maxBody    = 16 << 20
	maxWSFrame = 1 << 20
)

type config struct {
	size    int
	delay   time.Duration
	version string
}

type backend struct {
	cfg    config
	filler []byte
	// served counts answered requests (not health checks), for the release
	// scenarios: how many mirrored requests reached a version.
	served atomic.Int64
}

func newBackend(cfg config) *backend {
	f := make([]byte, maxSize)
	for i := range f {
		f[i] = 'a' + byte(i%26)
	}
	return &backend{cfg: cfg, filler: f}
}

func (b *backend) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.Handle("GET /ws", websocket.Server{
		// Origin is not checked: the echo exposes nothing, and load tools send none.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler:   wsEcho,
	})
	mux.HandleFunc("/", b.serve)
	return mux
}

// serve drains the request body (up to maxBody) and answers with size bytes
// after delay, both overridable per request by ?size= and ?delay= (ms).
func (b *backend) serve(w http.ResponseWriter, r *http.Request) {
	size, delay, err := b.params(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	n, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	if delay > 0 {
		t := time.NewTimer(delay)
		select {
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
	}
	b.served.Add(1)
	if b.cfg.version != "" {
		// The release scenarios count answers per version from this header.
		w.Header().Set("X-Bench-Version", b.cfg.version)
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Length", strconv.Itoa(size))
	w.Header().Set("X-Bench-Request-Bytes", strconv.FormatInt(n, 10))
	_, _ = w.Write(b.filler[:size])
}

func (b *backend) params(r *http.Request) (int, time.Duration, error) {
	size, delay := b.cfg.size, b.cfg.delay
	q := r.URL.Query()
	if s := q.Get("size"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 || v > maxSize {
			return 0, 0, fmt.Errorf("size must be 0..%d", maxSize)
		}
		size = v
	}
	if s := q.Get("delay"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 || time.Duration(v)*time.Millisecond > maxDelay {
			return 0, 0, fmt.Errorf("delay must be 0..%d ms", maxDelay.Milliseconds())
		}
		delay = time.Duration(v) * time.Millisecond
	}
	return size, delay, nil
}

// statsRoutes are served on a port of their own that no route points at, so
// that only Pods in the cluster read them, never a client through a gateway.
func (b *backend) statsRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": b.cfg.version, "served": b.served.Load()})
	})
	return mux
}

func wsEcho(ws *websocket.Conn) {
	ws.MaxPayloadBytes = maxWSFrame
	defer func() { _ = ws.Close() }()
	for {
		var msg []byte
		if err := websocket.Message.Receive(ws, &msg); err != nil {
			return
		}
		if err := websocket.Message.Send(ws, msg); err != nil {
			return
		}
	}
}
