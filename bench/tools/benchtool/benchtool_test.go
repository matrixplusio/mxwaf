package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestWS(t *testing.T) {
	var hosts atomic.Value
	s := httptest.NewServer(websocket.Server{
		Handshake: func(_ *websocket.Config, r *http.Request) error { hosts.Store(r.Host); return nil },
		Handler: func(ws *websocket.Conn) {
			for {
				var b []byte
				if websocket.Message.Receive(ws, &b) != nil || websocket.Message.Send(ws, b) != nil {
					return
				}
			}
		},
	})
	defer s.Close()
	var out bytes.Buffer
	addr := strings.TrimPrefix(s.URL, "http://")
	err := runWS([]string{"-addr", addr, "-host", "chat.example.com", "-conns", "20", "-rate", "200", "-hold", "300ms", "-interval", "100ms"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var res wsResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Opened != 20 || res.Failed != 0 || res.HeldAtEnd != 20 || res.Echo.N == 0 {
		t.Fatalf("%+v", res)
	}
	if hosts.Load() != "chat.example.com" {
		t.Fatalf("host %v", hosts.Load())
	}
}

func TestWSRejectsBadFlags(t *testing.T) {
	for _, a := range [][]string{{"-addr", "x:1", "-conns", "0"}, {"-addr", "x:1", "-rate", "999999"}, {"-conns", "1"}, {"-addr", "x:1", "-path", "ws"}} {
		if runWS(a, new(bytes.Buffer)) == nil {
			t.Errorf("%v accepted", a)
		}
	}
}

func TestProbeConverges(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "new.example.com" || n.Add(1) <= 5 {
			http.NotFound(w, r)
			return
		}
	}))
	defer s.Close()
	var out bytes.Buffer
	err := runProbe([]string{"-addr", strings.TrimPrefix(s.URL, "http://"), "-host", "new.example.com", "-path", "/r", "-interval", "5ms"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var res probeResult
	_ = json.Unmarshal(out.Bytes(), &res)
	if res.Statuses["404"] != 5 || res.Statuses["200"] != 3 || res.TimedOut || res.ElapsedToStableMS <= 0 {
		t.Fatalf("%+v", res)
	}
}

func TestProbeTimesOut(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	err := runProbe([]string{"-addr", strings.TrimPrefix(s.URL, "http://"), "-host", "x.example.com", "-interval", "5ms", "-timeout", "50ms"}, new(bytes.Buffer))
	if err == nil {
		t.Fatal("no timeout")
	}
}

func TestSummarize(t *testing.T) {
	var d []time.Duration
	for i := 1; i <= 1000; i++ {
		d = append(d, time.Duration(i)*time.Millisecond)
	}
	p := summarize(d)
	if p.P50 != 500 || p.P99 != 990 || p.P999 != 999 || p.Max != 1000 {
		t.Fatalf("%+v", p)
	}
}

func TestRolloutCountsVersionsAndSessions(t *testing.T) {
	var n atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Canary") == "true" {
			w.Header().Set("X-Bench-Version", "green")
			return
		}
		// The first half blue, then green: a switch in the middle.
		if n.Add(1) <= 100 {
			w.Header().Set("X-Bench-Version", "blue")
		} else {
			w.Header().Set("X-Bench-Version", "green")
		}
	}))
	defer s.Close()
	addr := strings.TrimPrefix(s.URL, "http://")
	var out bytes.Buffer
	if err := runRollout([]string{"-addr", addr, "-host", "release.example.com", "-rate", "400", "-duration", "500ms", "-conns", "4", "-sessions", "10"}, &out); err != nil {
		t.Fatal(err)
	}
	var res rolloutResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Sent != 200 || res.Versions["blue"].Count != 100 || res.Versions["green"].Count != 100 || res.Unexpected != 0 {
		t.Fatalf("%+v", res)
	}
	if res.Versions["blue"].LastNano > res.Versions["green"].LastNano || res.SessionsSwitched != 10 || res.Connections > 4 {
		t.Fatalf("switch %+v %+v sessions %d conns %d", res.Versions["blue"], res.Versions["green"], res.SessionsSwitched, res.Connections)
	}
	out.Reset()
	if err := runRollout([]string{"-addr", addr, "-host", "release.example.com", "-rate", "100", "-duration", "200ms", "-header", "X-Canary: true", "-want", "403"}, &out); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(out.Bytes(), &res)
	if res.Versions["green"].Count != 20 || res.Unexpected != 20 {
		t.Fatalf("header/want: %+v", res)
	}
}

func TestRolloutCountsCutConnections(t *testing.T) {
	var n atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1)%10 == 0 {
			w.Header().Set("Connection", "close")
		}
	}))
	defer s.Close()
	var out bytes.Buffer
	if err := runRollout([]string{"-addr", strings.TrimPrefix(s.URL, "http://"), "-host", "x.example.com", "-rate", "200", "-duration", "500ms", "-conns", "2"}, &out); err != nil {
		t.Fatal(err)
	}
	var res rolloutResult
	_ = json.Unmarshal(out.Bytes(), &res)
	if res.Connections <= 2 {
		t.Fatalf("closed connections not seen: %d", res.Connections)
	}
}

func TestRolloutRejectsBadFlags(t *testing.T) {
	for _, a := range [][]string{{"-addr", "x:1", "-host", "h"}, {"-addr", "x:1", "-host", "h", "-rate", "0"}, {"-addr", "x:1", "-host", "h", "-header", "bad"}} {
		if len(a) == 4 {
			a = append(a, "-path", "nope")
		}
		if runRollout(a, new(bytes.Buffer)) == nil {
			t.Errorf("%v accepted", a)
		}
	}
	if runFetch([]string{"-url", "file:///etc/passwd"}, new(bytes.Buffer)) == nil {
		t.Error("fetch accepted a file URL")
	}
}

func TestProbeWantHeader(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := "blue"
		if n.Add(1) > 4 {
			v = "green"
		}
		w.Header().Set("X-Bench-Version", v)
	}))
	defer s.Close()
	var out bytes.Buffer
	err := runProbe([]string{"-addr", strings.TrimPrefix(s.URL, "http://"), "-host", "r.example.com", "-want-header", "X-Bench-Version=green", "-interval", "5ms"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var res probeResult
	_ = json.Unmarshal(out.Bytes(), &res)
	if res.Statuses["other-header"] != 4 || res.Statuses["200"] != 3 {
		t.Fatalf("%+v", res.Statuses)
	}
	if runProbe([]string{"-addr", "x:1", "-host", "h", "-want-header", "novalue"}, new(bytes.Buffer)) == nil {
		t.Fatal("bad -want-header accepted")
	}
}

func TestProbeSendsHeader(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Mxwaf-Bench-Probe") == "crs430" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer s.Close()
	addr := strings.TrimPrefix(s.URL, "http://")
	if err := runProbe([]string{"-addr", addr, "-host", "h.example.com", "-header", "X-Mxwaf-Bench-Probe=crs430", "-want", "418", "-interval", "5ms"}, new(bytes.Buffer)); err != nil {
		t.Fatal(err)
	}
	if runProbe([]string{"-addr", addr, "-host", "h.example.com", "-header", "novalue"}, new(bytes.Buffer)) == nil {
		t.Fatal("a -header without a value was accepted")
	}
}
