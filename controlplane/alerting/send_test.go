package alerting

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

func port(srv *httptest.Server) string {
	u, _ := url.Parse(srv.URL)
	return u.Port()
}

// testClient is the guard's client, connecting to the test server whatever
// the name, and trusting its certificate: the request goes out as for a
// real destination, example.com (in the test certificate).
func testClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	h := (&Guard{}).Client()
	tr := h.Transport.(*http.Transport)
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return h
}

func testGuard(srv *httptest.Server) *Guard {
	hosts, _ := kube.ParseHostAllowlist("example.com:" + port(srv))
	return &Guard{Hosts: hosts}
}

func message() Message {
	at := time.Date(2026, 11, 28, 1, 0, 0, 0, time.UTC)
	return Message{Category: CategoryGateway, At: at, Firing: []Alert{{Category: CategoryGateway, Scope: "infra/edge (uninspected_routes)", Severity: SeverityCritical,
		Status: StatusFiring, Summary: "3 条路由不检查放行 / 3 routes served uninspected", Metric: "mxwaf_controlplane_uninspected_routes", Since: at.Add(-6 * time.Minute)}}}
}

// Values computed with Python's hmac and base64, independently, by the
// documented algorithm: the key "timestamp\nsecret", an empty message.
func TestFeishuSign(t *testing.T) {
	for _, c := range []struct {
		ts     int64
		secret string
		want   string
	}{
		{1599360473, "demo-secret", "3/MaVZ8JLIy4TUG+7KSFJqvUkTKd+HWY8g+56DZWq8s="},
		{1700000000, "abc", "VIS10b0EBvzzSdFnuk4tznEmK5wHaruvf/WnViv2yR4="},
	} {
		if got := FeishuSign(c.secret, c.ts); got != c.want {
			t.Errorf("%d %s: %s, want %s", c.ts, c.secret, got, c.want)
		}
	}
}

func TestWebhookSignature(t *testing.T) {
	// Python: hmac.new(b"k", b"1700000000.{\"a\":1}", sha256).hexdigest()
	if got := WebhookSignature("k", 1700000000, []byte(`{"a":1}`)); got != "v1=1b6ad1bc9bf48c52ce01939866d5877c6cc4e87ddad27e16673cb8c4964394a3" {
		t.Error(got)
	}
}

func TestSendWebhook(t *testing.T) {
	var got webhookBody
	var ts, sig string
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		ts, sig = r.Header.Get("X-Mxwaf-Timestamp"), r.Header.Get("X-Mxwaf-Signature")
		if n, _ := strconv.ParseInt(ts, 10, 64); sig != "" && WebhookSignature("sk", n, b) != sig {
			status = http.StatusUnauthorized
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(strings.Repeat("x", 1<<20)))
	}))
	defer srv.Close()
	g, h := testGuard(srv), testClient(t, srv)
	c := Channel{ID: "ops", Type: TypeWebhook, Enabled: true}
	sec := Secrets{"ops.url": []byte("https://example.com:" + port(srv) + "/hook?token=t0ken"), "ops.signingKey": []byte("sk")}
	now := time.Unix(1700000000, 0)
	if err := sendWebhook(context.Background(), g, h, c, sec, message(), now); err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFiring || got.Category != CategoryGateway || len(got.Alerts) != 1 || got.Firing != 1 || !strings.Contains(got.Text, "infra/edge") || ts != "1700000000" || sig == "" {
		t.Errorf("%+v %s %s", got, ts, sig)
	}
	// A 5xx may pass; a 4xx will not. The error never names the URL.
	for code, retry := range map[int]bool{500: true, 503: true, 429: true, 400: false, 404: false} {
		status = code
		err := sendWebhook(context.Background(), g, h, c, sec, message(), now)
		if err == nil || retryable(err) != retry || strings.Contains(err.Error(), "t0ken") || strings.Contains(err.Error(), "/hook") {
			t.Errorf("%d: %v (retry %v)", code, err, retryable(err))
		}
	}
	status = http.StatusOK
	// Unset, or off the list: refused, not tried again.
	if err := sendWebhook(context.Background(), g, h, c, Secrets{}, message(), now); err == nil {
		t.Error("sent without a URL")
	}
	sec["ops.url"] = []byte("https://elsewhere.example.net/hook")
	if err := sendWebhook(context.Background(), g, h, c, sec, message(), now); err == nil || retryable(err) {
		t.Errorf("off the list: %v", err)
	}
}

func TestSendFeishu(t *testing.T) {
	var got map[string]any
	answer := `{"code":0,"msg":"success"}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = nil
		_ = json.Unmarshal(b, &got)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	g, h := testGuard(srv), testClient(t, srv)
	c := Channel{ID: "fs", Type: TypeFeishu, Enabled: true}
	sec := Secrets{"fs.url": []byte("https://example.com:" + port(srv) + "/open-apis/bot/v2/hook/x"), "fs.signingKey": []byte("demo-secret")}
	if err := sendFeishu(context.Background(), g, h, c, sec, message(), time.Unix(1599360473, 0)); err != nil {
		t.Fatal(err)
	}
	content, _ := got["content"].(map[string]any)
	if got["msg_type"] != "text" || got["timestamp"] != "1599360473" || got["sign"] != "3/MaVZ8JLIy4TUG+7KSFJqvUkTKd+HWY8g+56DZWq8s=" || !strings.Contains(content["text"].(string), "infra/edge") {
		t.Errorf("%v", got)
	}
	answer = `{"code":19021,"msg":"sign match fail or timestamp is not within one hour from current time"}`
	if err := sendFeishu(context.Background(), g, h, c, sec, message(), time.Now()); err == nil || retryable(err) || !strings.Contains(err.Error(), "refused") {
		t.Errorf("bad signature: %v", err)
	}
	answer = `{"code":11232,"msg":"frequency limited"}`
	if err := sendFeishu(context.Background(), g, h, c, sec, message(), time.Now()); err == nil || !retryable(err) {
		t.Errorf("rate limited: %v", err)
	}
	answer = `<html>not the robot</html>`
	if err := sendFeishu(context.Background(), g, h, c, sec, message(), time.Now()); err == nil {
		t.Error("an answer not the robot's is taken as sent")
	}
}

func TestSendWeCom(t *testing.T) {
	var got struct {
		Msgtype string
		Text    struct{ Content string }
	}
	answer := `{"errcode":0,"errmsg":"ok"}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	g, h := testGuard(srv), testClient(t, srv)
	c := Channel{ID: "wx", Type: TypeWeCom, Enabled: true}
	sec := Secrets{"wx.url": []byte("https://example.com:" + port(srv) + "/cgi-bin/webhook/send?key=k3y")}
	m := message()
	// Long, in characters of three bytes: cut at 2048 bytes, whole.
	m.Firing[0].Summary = strings.Repeat("拦", 1000)
	if err := sendWeCom(context.Background(), g, h, c, sec, m); err != nil {
		t.Fatal(err)
	}
	if got.Msgtype != "text" || len(got.Text.Content) > wecomMaxText || !utf8.ValidString(got.Text.Content) {
		t.Errorf("%s: %d bytes", got.Msgtype, len(got.Text.Content))
	}
	answer = `{"errcode":93000,"errmsg":"invalid webhook url"}`
	if err := sendWeCom(context.Background(), g, h, c, sec, m); err == nil || strings.Contains(err.Error(), "k3y") {
		t.Errorf("refused: %v", err)
	}
}

// fakeSMTP answers like a server without STARTTLS, recording what it is told.
func fakeSMTP(t *testing.T, starttls bool) (string, *[]string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var said []string
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		rd := bufio.NewReader(conn)
		_, _ = conn.Write([]byte("220 mail.example.com ESMTP\r\n"))
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			said = append(said, strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(line, "EHLO"):
				if starttls {
					_, _ = conn.Write([]byte("250-mail.example.com\r\n250 STARTTLS\r\n"))
				} else {
					_, _ = conn.Write([]byte("250-mail.example.com\r\n250 AUTH PLAIN\r\n"))
				}
			case strings.HasPrefix(line, "QUIT"):
				_, _ = conn.Write([]byte("221 bye\r\n"))
				return
			default:
				_, _ = conn.Write([]byte("502 not here\r\n"))
			}
		}
	}()
	return ln.Addr().String(), &said
}

// No STARTTLS on 587: the message is not sent, the password never said.
func TestEmailRequiresTLS(t *testing.T) {
	addr, said := fakeSMTP(t, false)
	old := dialMail
	dialMail = func(ctx context.Context, _ *Guard, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	defer func() { dialMail = old }()
	hosts, _ := kube.ParseHostAllowlist("smtp.example.com:587")
	c := Channel{ID: "mail", Type: TypeEmail, Enabled: true, Email: &Email{Host: "smtp.example.com", Port: 587, Username: "u", From: "alerts@example.com", To: []string{"ops@example.com"}}}
	err := sendEmail(context.Background(), &Guard{Hosts: hosts}, c, Secrets{"mail.password": []byte("pw")}, message(), time.Now())
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("%v", err)
	}
	for _, l := range *said {
		if strings.HasPrefix(l, "AUTH") || strings.HasPrefix(l, "MAIL") {
			t.Errorf("said %q in the clear", l)
		}
	}
	// Off the list: not even connected.
	c.Email.Host = "smtp.other.example"
	if err := sendEmail(context.Background(), &Guard{Hosts: hosts}, c, nil, message(), time.Now()); err == nil || retryable(err) {
		t.Errorf("off the list: %v", err)
	}
}

// The message's headers hold only what was checked; the body is base64.
func TestEmailMessage(t *testing.T) {
	e := &Email{Host: "smtp.example.com", Port: 465, From: "alerts@example.com", To: []string{"a@example.com", "b@example.com"}}
	b, err := emailMessage(e, message(), time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	head, _, _ := strings.Cut(string(b), "\r\n\r\n")
	if !strings.Contains(head, "To: a@example.com, b@example.com") || !strings.Contains(head, "Subject: =?utf-8?b?") || !strings.Contains(head, "Content-Transfer-Encoding: base64") {
		t.Error(head)
	}
	for _, bad := range []string{"a@example.com\r\nBcc: x@example.net", "Ops <a@example.com>", "a@example.com, b@example.com", "nobody"} {
		e.To = []string{bad}
		if _, err := emailMessage(e, message(), time.Now()); err == nil {
			t.Errorf("%q is written", bad)
		}
	}
}

func TestRetryable(t *testing.T) {
	if retryable(&sendError{msg: "x"}) || !retryable(&sendError{msg: "x", retry: true}) || retryable(ErrNotAllowed) || !retryable(errors.New("connection reset")) {
		t.Error("retry classes")
	}
}

// Review M-2: a server that sends a reply line without end is cut off at
// 64 KiB, not read whole.
func TestEmailReplyIsBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("220 "))
		chunk := []byte(strings.Repeat("x", 64<<10))
		for range 64 {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()
	old := dialMail
	dialMail = func(ctx context.Context, _ *Guard, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	defer func() { dialMail = old }()
	hosts, _ := kube.ParseHostAllowlist("smtp.example.com:587")
	c := Channel{ID: "mail", Type: TypeEmail, Enabled: true, Email: &Email{Host: "smtp.example.com", Port: 587, From: "a@example.com", To: []string{"b@example.com"}}}
	err = sendEmail(context.Background(), &Guard{Hosts: hosts}, c, nil, message(), time.Now())
	if err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Errorf("%v", err)
	}
}

// Review M-3: names are dialled fully qualified, past the search domains.
func TestDialledNamesAreAbsolute(t *testing.T) {
	for in, want := range map[string]string{
		"open.feishu.cn:443":  "open.feishu.cn.:443",
		"open.feishu.cn.:443": "open.feishu.cn.:443",
		"10.0.0.1:443":        "10.0.0.1:443",
		"[2001:db8::1]:443":   "[2001:db8::1]:443",
	} {
		if got := absolute(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// Review L-3: angle brackets of a summary are not a Feishu mention.
func TestFeishuTextHasNoMarkup(t *testing.T) {
	var got map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()
	m := message()
	m.Firing[0].Summary = `x <at user_id="all">所有人</at>`
	sec := Secrets{"fs.url": []byte("https://example.com:" + port(srv) + "/open-apis/bot/v2/hook/x")}
	if err := sendFeishu(context.Background(), testGuard(srv), testClient(t, srv), Channel{ID: "fs", Type: TypeFeishu}, sec, m, time.Now()); err != nil {
		t.Fatal(err)
	}
	if text := got["content"].(map[string]any)["text"].(string); strings.ContainsAny(text, "<>") {
		t.Errorf("%q", text)
	}
}
