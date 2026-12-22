package main

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/xds"
)

// A sign-in rules file the control plane will not read (review H-A): mode
// not 0600, or its outer JSON broken. startAPI returns at once, so that
// run goes on to serve xDS; the API answers, signing in with 503 until the
// file reads, then no more.
func TestUnreadableLoginSecurityFileBlocksOnlySignIn(t *testing.T) {
	for name, c := range map[string]struct {
		mode    os.FileMode
		content string
	}{
		"mode 0644":         {0o644, `{"configMap":{"data":{}}}`},
		"outer JSON broken": {0o600, `{"configMap":`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "login-security.json")
			if err := os.WriteFile(path, []byte(c.content), c.mode); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(path, c.mode)
			tokenFile := filepath.Join(dir, "token")
			if err := os.WriteFile(tokenFile, []byte(rand.Text()+rand.Text()), 0o600); err != nil {
				t.Fatal(err)
			}
			dsnFile := filepath.Join(dir, "dsn")
			// A socket nobody listens on: the account database stays out
			// of reach, which is not what is looked at here.
			if err := os.WriteFile(dsnFile, []byte("host="+dir+" dbname=ui user=mxui"), 0o600); err != nil {
				t.Fatal(err)
			}
			addr := freeLoopback(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			done := make(chan error, 1)
			start := time.Now()
			go func() {
				done <- startAPI(ctx, log, &filemode.Runner{}, xds.New(), apiFlags{addr: addr, tokenFile: tokenFile},
					hostFlags{accountDSN: dsnFile, stateFile: filepath.Join(dir, "state"), loginSecurityFile: path})
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("startAPI waits for the sign-in rules: xDS would not be served")
			}
			t.Logf("startAPI returned after %v", time.Since(start).Round(time.Millisecond))
			signIn := func() (int, string) {
				req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/api/v1/session", strings.NewReader(`{"name":"admin","password":"x"}`))
				req.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(b)
			}
			code, body := signIn()
			if code != http.StatusServiceUnavailable || !strings.Contains(body, "signing in is not available yet") {
				t.Fatalf("signing in before the rules read: %d %s", code, body)
			}
			if strings.Contains(body, path) || strings.Contains(body, "mode") {
				t.Errorf("the answer says where the rules are: %s", body)
			}
			// The rest is served.
			resp, err := http.Get("http://" + addr + "/api/v1/info")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				t.Errorf("/info: %d", resp.StatusCode)
			}
			// Put right: taken up by the next reading, signing in no longer
			// refused for the rules.
			if err := os.WriteFile(path, []byte(`{"configMap":{"data":{}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(path, 0o600)
			deadline := time.Now().Add(15 * time.Second)
			for {
				code, body = signIn()
				if !strings.Contains(body, "signing in is not available yet") {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("still refused after the file was put right: %d %s", code, body)
				}
				time.Sleep(200 * time.Millisecond)
			}
			t.Logf("after: %d %s", code, body)
		})
	}
}

func freeLoopback(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}
