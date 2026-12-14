package alerting

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// sender delivers one message to one channel.
type sender func(ctx context.Context, c Channel, sec Secrets, m Message) error

type senders map[string]sender

func (s senders) send(ctx context.Context, c Channel, sec Secrets, m Message) error {
	f := s[c.Type]
	if f == nil {
		return &sendError{msg: "this kind of channel is not supported"}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*sendTimeout)
	defer cancel()
	return f(ctx, c, sec, m)
}

func defaultSenders(g *Guard) senders {
	if g == nil {
		g = &Guard{}
	}
	h := g.Client()
	return senders{
		TypeWebhook: func(ctx context.Context, c Channel, sec Secrets, m Message) error {
			return sendWebhook(ctx, g, h, c, sec, m, time.Now())
		},
		TypeFeishu: func(ctx context.Context, c Channel, sec Secrets, m Message) error {
			return sendFeishu(ctx, g, h, c, sec, m, time.Now())
		},
		TypeWeCom: func(ctx context.Context, c Channel, sec Secrets, m Message) error {
			return sendWeCom(ctx, g, h, c, sec, m)
		},
		TypeEmail: func(ctx context.Context, c Channel, sec Secrets, m Message) error {
			return sendEmail(ctx, g, c, sec, m, time.Now())
		},
	}
}

// RedactURL shows a URL as its scheme and host: the path and query of a
// webhook often hold its token (a WeCom robot's key is its query).
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(not a URL)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// post sends a JSON body and reads the answer, its errors free of the URL:
// net/http's name the URL in full, token and all.
func post(ctx context.Context, g *Guard, h *http.Client, raw string, body []byte, headers http.Header) (int, []byte, error) {
	u, err := g.CheckURL(raw)
	if err != nil {
		return 0, nil, &sendError{msg: err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, &sendError{msg: "the request could not be made"}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "mxwaf-alerting")
	for k, v := range headers {
		req.Header[k] = v
	}
	resp, err := h.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, &sendError{msg: "sending to " + u.Host + ": " + err.Error(), retry: !errors.Is(err, ErrNotAllowed)}
	}
	defer resp.Body.Close()
	return resp.StatusCode, readBounded(resp.Body), nil
}

// statusError judges an HTTP status: 2xx is nil; 429 and 5xx may pass.
func statusError(host string, status int) error {
	switch {
	case status >= 200 && status < 300:
		return nil
	case status >= 300 && status < 400:
		return &sendError{msg: fmt.Sprintf("%s answered %d: redirects are not followed", host, status)}
	case status == http.StatusTooManyRequests || status >= 500:
		return &sendError{msg: fmt.Sprintf("%s answered %d", host, status), retry: true}
	}
	return &sendError{msg: fmt.Sprintf("%s answered %d", host, status)}
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "the destination"
	}
	return u.Host
}

// webhookBody is what a generic webhook receives (docs/design/alerting.md).
type webhookBody struct {
	Version  string  `json:"version"`
	Source   string  `json:"source"`
	Category string  `json:"category"`
	Status   string  `json:"status"`
	Test     bool    `json:"test,omitempty"`
	Digest   bool    `json:"digest,omitempty"`
	Time     string  `json:"time"`
	Firing   int     `json:"firing"`
	Resolved int     `json:"resolved"`
	Omitted  int     `json:"omitted,omitempty"`
	Alerts   []Alert `json:"alerts"`
	Text     string  `json:"text"`
	Console  string  `json:"console,omitempty"`
}

func messageStatus(m Message) string {
	if len(m.Firing) > 0 {
		return StatusFiring
	}
	return StatusResolved
}

// WebhookSignature is the signature a webhook with a signing key is sent
// with: hex HMAC-SHA256, keyed with the signing key, of the timestamp (Unix
// seconds, as in the timestamp header), a dot, and the body.
func WebhookSignature(key string, timestamp int64, body []byte) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(strconv.FormatInt(timestamp, 10)))
	h.Write([]byte("."))
	h.Write(body)
	return "v1=" + hex.EncodeToString(h.Sum(nil))
}

func sendWebhook(ctx context.Context, g *Guard, h *http.Client, c Channel, sec Secrets, m Message, now time.Time) error {
	raw := sec.Get(c.ID, SecretURL)
	if raw == "" {
		return &sendError{msg: "the channel's URL is not set"}
	}
	b := webhookBody{Version: "1", Source: "mxwaf", Category: m.Category, Status: messageStatus(m), Test: m.Test, Digest: m.Digest,
		Time: m.At.UTC().Format(time.RFC3339), Firing: counted(m.Firing), Resolved: counted(m.Resolved), Omitted: m.Omitted,
		Alerts: append(append([]Alert{}, m.Firing...), m.Resolved...), Text: Render(m), Console: m.Console}
	if m.Test {
		b.Status = "test"
	}
	body, _ := json.Marshal(b)
	hdr := http.Header{}
	if key := sec.Get(c.ID, SecretSigningKey); key != "" {
		ts := now.Unix()
		hdr.Set("X-Mxwaf-Timestamp", strconv.FormatInt(ts, 10))
		hdr.Set("X-Mxwaf-Signature", WebhookSignature(key, ts, body))
	}
	status, _, err := post(ctx, g, h, raw, body, hdr)
	if err != nil {
		return err
	}
	return statusError(hostOf(raw), status)
}

// FeishuSign is a Feishu or Lark custom robot's signature, as their
// documentation gives it: "timestamp\nsecret" as the HMAC-SHA256 key over an
// empty message, in base64; the timestamp in seconds.
func FeishuSign(secret string, timestamp int64) string {
	h := hmac.New(sha256.New, []byte(strconv.FormatInt(timestamp, 10)+"\n"+secret))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Feishu's limits: a body of at most 20 KB; its rate-limit code.
const (
	feishuMaxText   = 18 << 10
	feishuRateLimit = 11232
)

func sendFeishu(ctx context.Context, g *Guard, h *http.Client, c Channel, sec Secrets, m Message, now time.Time) error {
	raw := sec.Get(c.ID, SecretURL)
	if raw == "" {
		return &sendError{msg: "the channel's URL is not set"}
	}
	// Its text reads <at ...> as a mention, @all among them: no angle
	// bracket of a summary is taken for one (review L-3).
	text := strings.NewReplacer("<", "＜", ">", "＞").Replace(Render(m))
	body := map[string]any{"msg_type": "text", "content": map[string]string{"text": truncateUTF8(text, feishuMaxText)}}
	if secret := sec.Get(c.ID, SecretSigningKey); secret != "" {
		ts := now.Unix()
		body["timestamp"] = strconv.FormatInt(ts, 10)
		body["sign"] = FeishuSign(secret, ts)
	}
	b, _ := json.Marshal(body)
	status, answer, err := post(ctx, g, h, raw, b, nil)
	if err != nil {
		return err
	}
	if err := statusError(hostOf(raw), status); err != nil {
		return err
	}
	var a struct {
		Code *int   `json:"code"`
		Msg  string `json:"msg"`
	}
	if json.Unmarshal(answer, &a) != nil || a.Code == nil {
		return &sendError{msg: "the answer was not the robot's"}
	}
	switch *a.Code {
	case 0:
		return nil
	case feishuRateLimit:
		return &sendError{msg: "rate limited by the platform", retry: true, code: strconv.Itoa(*a.Code)}
	}
	return &sendError{msg: "the platform refused the message: " + clean(a.Msg, 120), code: strconv.Itoa(*a.Code)}
}

// WeCom's limit on a text message's content, in bytes.
const wecomMaxText = 2048

func sendWeCom(ctx context.Context, g *Guard, h *http.Client, c Channel, sec Secrets, m Message) error {
	raw := sec.Get(c.ID, SecretURL)
	if raw == "" {
		return &sendError{msg: "the channel's URL is not set"}
	}
	b, _ := json.Marshal(map[string]any{"msgtype": "text", "text": map[string]string{"content": truncateUTF8(Render(m), wecomMaxText)}})
	status, answer, err := post(ctx, g, h, raw, b, nil)
	if err != nil {
		return err
	}
	if err := statusError(hostOf(raw), status); err != nil {
		return err
	}
	var a struct {
		Code *int   `json:"errcode"`
		Msg  string `json:"errmsg"`
	}
	if json.Unmarshal(answer, &a) != nil || a.Code == nil {
		return &sendError{msg: "the answer was not the robot's"}
	}
	if *a.Code != 0 {
		// The send interface's codes are not documented on its page; none is
		// taken as passing.
		return &sendError{msg: "the platform refused the message: " + clean(a.Msg, 120), code: strconv.Itoa(*a.Code)}
	}
	return nil
}

// category names, as messages show them.
var categoryNames = map[string]string{
	CategoryAttack:      "攻击突增 Attack surge",
	CategoryGateway:     "网关异常 Gateway trouble",
	CategoryCertificate: "证书将到期 Certificate expiry",
	CategoryEvents:      "事件丢弃 Events lost",
}

// counted is how many alerts a list stands for, folded lines counting each
// alert they fold.
func counted(list []Alert) int {
	n := 0
	for _, a := range list {
		n += max(a.Count, 1)
	}
	return n
}

// Render is a message as text, the same for every channel.
func Render(m Message) string {
	var b strings.Builder
	if m.Test {
		b.WriteString("【MXWAF】测试消息 Test message\n这个渠道能收到告警。This channel receives alerts.\n")
		if m.Console != "" {
			b.WriteString("控制台 Console: " + m.Console + "\n")
		}
		return b.String()
	}
	firing, resolved := counted(m.Firing), counted(m.Resolved)
	fmt.Fprintf(&b, "【MXWAF】%s：告警 %d / firing %d，已恢复 %d / resolved %d\n", categoryNames[m.Category], firing, firing, resolved, resolved)
	line := func(tag string, a Alert) {
		fmt.Fprintf(&b, "[%s] %s: %s", tag, a.Scope, a.Summary)
		if a.Metric != "" {
			fmt.Fprintf(&b, " (%s)", a.Metric)
		}
		fmt.Fprintf(&b, "，自 since %s\n", a.Since.UTC().Format("2006-01-02 15:04 UTC"))
	}
	for _, a := range m.Firing {
		tag := "警告 warning"
		if a.Severity == SeverityCritical {
			tag = "严重 critical"
		}
		line(tag, a)
	}
	for _, a := range m.Resolved {
		line("已恢复 resolved", a)
	}
	if m.Omitted > 0 {
		fmt.Fprintf(&b, "另有 %d 条未列出 / %d more not listed\n", m.Omitted, m.Omitted)
	}
	if m.Console != "" {
		b.WriteString("控制台 Console: " + m.Console + "\n")
	}
	return b.String()
}
