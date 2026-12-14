package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func srv(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(newBackend(config{size: 16}).routes())
	t.Cleanup(s.Close)
	return s
}

func get(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestDefaultAndOverrideSize(t *testing.T) {
	s := srv(t)
	if resp, b := get(t, s.URL+"/"); resp.StatusCode != 200 || len(b) != 16 {
		t.Fatalf("default: %d %d", resp.StatusCode, len(b))
	}
	if resp, b := get(t, s.URL+"/any/path?size=65536"); resp.StatusCode != 200 || len(b) != 65536 {
		t.Fatalf("override: %d %d", resp.StatusCode, len(b))
	}
}

func TestBoundsRejected(t *testing.T) {
	s := srv(t)
	for _, q := range []string{"size=-1", "size=99999999", "size=x", "delay=-5", "delay=600000"} {
		if resp, _ := get(t, s.URL+"/?"+q); resp.StatusCode != 400 {
			t.Errorf("%s: got %d", q, resp.StatusCode)
		}
	}
}

func TestDelay(t *testing.T) {
	s := srv(t)
	start := time.Now()
	get(t, s.URL+"/?delay=50")
	if d := time.Since(start); d < 50*time.Millisecond {
		t.Fatalf("delay not applied: %s", d)
	}
}

func TestBodyCapped(t *testing.T) {
	s := srv(t)
	resp, err := http.Post(s.URL+"/upload", "application/octet-stream", strings.NewReader(strings.Repeat("x", maxBody+1)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", resp.StatusCode)
	}
	resp, err = http.Post(s.URL+"/upload", "application/octet-stream", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Bench-Request-Bytes") != "3" {
		t.Fatalf("got %q", resp.Header.Get("X-Bench-Request-Bytes"))
	}
}

func TestWebSocketEcho(t *testing.T) {
	s := srv(t)
	ws, err := websocket.Dial("ws"+strings.TrimPrefix(s.URL, "http")+"/ws", "", "http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.Close() }()
	if err := websocket.Message.Send(ws, "ping"); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := websocket.Message.Receive(ws, &got); err != nil || got != "ping" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestVersionAndStats(t *testing.T) {
	b := newBackend(config{size: 4, version: "green"})
	s := httptest.NewServer(b.routes())
	defer s.Close()
	resp, _ := get(t, s.URL+"/")
	get(t, s.URL+"/healthz")
	if resp.Header.Get("X-Bench-Version") != "green" {
		t.Fatalf("version %q", resp.Header.Get("X-Bench-Version"))
	}
	st := httptest.NewServer(b.statsRoutes())
	defer st.Close()
	_, body := get(t, st.URL+"/stats")
	if !strings.Contains(string(body), `"served":1`) || !strings.Contains(string(body), `"version":"green"`) {
		t.Fatalf("stats %s", body)
	}
}
