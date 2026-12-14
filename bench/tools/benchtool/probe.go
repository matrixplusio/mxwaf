package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type probeResult struct {
	URL               string         `json:"url"`
	Want              int            `json:"want"`
	StartUnixNano     int64          `json:"start_unix_nano"`
	FirstOKUnixNano   int64          `json:"first_ok_unix_nano"`
	StableOKUnixNano  int64          `json:"stable_ok_unix_nano"`
	ElapsedToStableMS float64        `json:"elapsed_to_stable_ms"`
	Attempts          int            `json:"attempts"`
	Statuses          map[string]int `json:"statuses"`
	TimedOut          bool           `json:"timed_out"`
}

func runProbe(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	addr := fs.String("addr", "", "host:port to connect to (the gateway)")
	host := fs.String("host", "", "Host header")
	path := fs.String("path", "/", "request path")
	want := fs.Int("want", 200, "status that counts as converged")
	consecutive := fs.Int("consecutive", 3, "answers in a row with -want before it counts")
	interval := fs.Duration("interval", 20*time.Millisecond, "time between attempts (fixed schedule)")
	timeout := fs.Duration("timeout", 120*time.Second, "give up after this")
	wantHeader := fs.String("want-header", "", "NAME=VALUE the answer must also carry to count")
	sendHeader := fs.String("header", "", "NAME=VALUE to send with every attempt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *addr == "" || *host == "" || !strings.HasPrefix(*path, "/") {
		return errors.New("probe: -addr, -host and a -path starting with / are required")
	}
	hName, hValue, hasHeader := strings.Cut(*wantHeader, "=")
	if *wantHeader != "" && (!hasHeader || hName == "") {
		return errors.New("probe: -want-header must be NAME=VALUE")
	}
	sName, sValue, hasSend := strings.Cut(*sendHeader, "=")
	if *sendHeader != "" && (!hasSend || sName == "") {
		return errors.New("probe: -header must be NAME=VALUE")
	}
	if *want < 100 || *want > 599 || *consecutive < 1 || *interval < time.Millisecond || *timeout <= 0 {
		return errors.New("probe: -want 100..599, -consecutive >= 1, -interval >= 1ms, -timeout > 0")
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			// Every attempt on a new connection: a converged route must be
			// what a new client gets, not only an old connection.
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, *addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res := probeResult{URL: "http://" + *host + *path, Want: *want, Statuses: map[string]int{}}
	start := time.Now()
	res.StartUnixNano = start.UnixNano()
	streak := 0
	for i := 0; ; i++ {
		at := start.Add(time.Duration(i) * *interval)
		if at.Sub(start) > *timeout {
			res.TimedOut = true
			break
		}
		time.Sleep(time.Until(at))
		res.Attempts++
		code := attempt(client, res.URL, sName, sValue, hName, hValue)
		res.Statuses[code]++
		if code == strconv.Itoa(*want) {
			if streak == 0 {
				res.FirstOKUnixNano = time.Now().UnixNano()
			}
			streak++
			if streak >= *consecutive {
				res.StableOKUnixNano = res.FirstOKUnixNano
				res.ElapsedToStableMS = float64(res.FirstOKUnixNano-res.StartUnixNano) / 1e6
				break
			}
		} else {
			streak = 0
		}
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		return err
	}
	if res.TimedOut {
		return fmt.Errorf("probe: no %d after %s", *want, *timeout)
	}
	return nil
}

// attempt returns the status, or "other-header" when a wanted header does
// not carry the wanted value. sName, when set, is sent as a request header.
func attempt(c *http.Client, url, sName, sValue, hName, hValue string) string {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "error"
	}
	if sName != "" {
		req.Header.Set(sName, sValue)
	}
	resp, err := c.Do(req)
	if err != nil {
		return "error"
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if hName != "" && resp.Header.Get(hName) != hValue {
		return "other-header"
	}
	return strconv.Itoa(resp.StatusCode)
}
