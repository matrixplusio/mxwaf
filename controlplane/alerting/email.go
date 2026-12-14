package alerting

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// sendEmail sends over TLS only: from the start on port 465, by STARTTLS on
// 587, and a server that does not offer STARTTLS is refused, never spoken
// to in the clear. The password is sent only once TLS is up (net/smtp's
// PlainAuth refuses otherwise, too).
func sendEmail(ctx context.Context, g *Guard, c Channel, sec Secrets, m Message, now time.Time) error {
	e := c.Email
	if e == nil {
		return &sendError{msg: "the channel has no email settings"}
	}
	if err := g.CheckMailHost(e.Host, e.Port); err != nil {
		return &sendError{msg: err.Error()}
	}
	msg, err := emailMessage(e, m, now)
	if err != nil {
		return &sendError{msg: err.Error()}
	}
	raw, err := dialMail(ctx, g, net.JoinHostPort(e.Host, strconv.Itoa(e.Port)))
	if err != nil {
		return &sendError{msg: "connecting to " + e.Host + ": " + err.Error(), retry: !errors.Is(err, ErrNotAllowed)}
	}
	defer raw.Close()
	// What the server says is read through a bound: net/smtp reads a reply
	// line whole, however long (review M-2).
	var conn net.Conn = &boundedConn{Conn: raw, left: maxResponse}
	deadline := now.Add(2 * sendTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	cfg := g.tlsConfig(e.Host)
	if e.Port == 465 {
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return &sendError{msg: "TLS with " + e.Host + ": " + err.Error(), retry: true}
		}
		conn = tc
	}
	cl, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		return smtpError(e.Host, err)
	}
	defer cl.Close()
	if err := cl.Hello("mxwaf"); err != nil {
		return smtpError(e.Host, err)
	}
	if e.Port != 465 {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return &sendError{msg: e.Host + " does not offer STARTTLS; mail is not sent in the clear"}
		}
		if err := cl.StartTLS(cfg); err != nil {
			return smtpError(e.Host, err)
		}
	}
	if e.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", e.Username, sec.Get(c.ID, SecretPassword), e.Host)); err != nil {
			return smtpError(e.Host, err)
		}
	}
	if err := cl.Mail(e.From); err != nil {
		return smtpError(e.Host, err)
	}
	for _, to := range e.To {
		if err := cl.Rcpt(to); err != nil {
			return smtpError(e.Host, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return smtpError(e.Host, err)
	}
	if _, err := w.Write(msg); err != nil {
		return smtpError(e.Host, err)
	}
	if err := w.Close(); err != nil {
		return smtpError(e.Host, err)
	}
	_ = cl.Quit()
	return nil
}

// errTooMuch is a server that said more than a conversation needs.
var errTooMuch = errors.New("the mail server sent more than 64 KiB")

// boundedConn reads at most left bytes in all, then fails.
type boundedConn struct {
	net.Conn
	left int
}

func (c *boundedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooMuch
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	return n, err
}

// dialMail connects to a mail server through the guard; tests replace it.
var dialMail = func(ctx context.Context, g *Guard, addr string) (net.Conn, error) {
	return g.DialContext(ctx, "tcp", addr)
}

// smtpError: a 4xx reply may pass, a 5xx will not; the network may.
func smtpError(host string, err error) error {
	var te *textproto.Error
	if errors.As(err, &te) {
		return &sendError{msg: fmt.Sprintf("%s: %d %s", host, te.Code, clean(te.Msg, 160)), retry: te.Code >= 400 && te.Code < 500, code: strconv.Itoa(te.Code)}
	}
	return &sendError{msg: host + ": " + clean(err.Error(), 160), retry: true}
}

// emailMessage is the message: plain text in UTF-8, base64, the subject
// encoded (RFC 2047). The addresses were checked to be bare (Email), so no
// header can be made to hold another.
func emailMessage(e *Email, m Message, now time.Time) ([]byte, error) {
	for _, a := range append([]string{e.From}, e.To...) {
		if !address(a) {
			return nil, errors.New("an address is not valid")
		}
	}
	text := Render(m)
	subject, _, _ := strings.Cut(text, "\n")
	var id [12]byte
	_, _ = rand.Read(id[:])
	_, domain, _ := strings.Cut(e.From, "@")
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", e.From)
	h("To", strings.Join(e.To, ", "))
	h("Subject", mime.BEncoding.Encode("utf-8", subject))
	h("Date", now.UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id[:])+"@"+domain+">")
	h("MIME-Version", "1.0")
	h("Content-Type", `text/plain; charset="utf-8"`)
	h("Content-Transfer-Encoding", "base64")
	h("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(text))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return b.Bytes(), nil
}
