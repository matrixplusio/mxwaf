package accesslog

import (
	"slices"
	"strings"
)

// Header is a logged request header: its value, cut to maxHeaderValue, and
// its length as sent. A sensitive header has no value, only Redacted.
type Header struct {
	Value    string `json:"value,omitempty"`
	Length   int    `json:"length"`
	Redacted bool   `json:"redacted,omitempty"`
}

const maxHeaderValue = 256

// sensitiveHeaders carry credentials or sessions in the standards
// (RFC 9110 Authorization and Proxy-Authorization, RFC 6265 cookies, RFC
// 9449 DPoP) and in common practice (API keys, bearer and CSRF tokens, AWS
// session tokens, the identity assertions Cloudflare Access, Google IAP and
// AWS ALB add in front of a gateway), and this gateway's own pass and queue
// headers: logged as present with their length, whatever the settings list.
var sensitiveHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "api-key": true, "apikey": true, "x-auth-token": true, "x-access-token": true,
	"x-csrf-token": true, "x-xsrf-token": true, "x-amz-security-token": true,
	"cf-access-jwt-assertion": true, "x-goog-iap-jwt-assertion": true, "x-amzn-oidc-data": true,
	"dpop": true, "x-key": true, "x-pin": true, "x-otp": true, "x-mfa-code": true, "x-sig": true,
	"x-sign": true, "x-hmac": true, "x-pass": true, "mxwaf-pass": true, "mxwaf-queue": true,
}

// sensitiveHeaderStems catch the variants a list cannot: x-myapp-token,
// x-client-secret, x-session-id, x-user-password, x-jwt-assertion.
var sensitiveHeaderStems = []string{"token", "secret", "passw", "pwd", "passcode", "session", "cookie", "credential",
	"api-key", "api_key", "apikey", "private-key", "privatekey", "auth", "signature", "jwt", "assertion", "oidc", "principal"}

// SensitiveHeader says whether a header's value is never logged.
func SensitiveHeader(name string) bool {
	name = strings.ToLower(name)
	if sensitiveHeaders[name] {
		return true
	}
	for _, s := range sensitiveHeaderStems {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

// headersOf keeps the listed headers of what the proxy sent: one it was
// asked for earlier and no longer listed is dropped.
func headersOf(sent map[string]string, listed []string) map[string]Header {
	if len(sent) == 0 || len(listed) == 0 {
		return nil
	}
	var out map[string]Header
	for name, v := range sent {
		name = strings.ToLower(name)
		if !slices.Contains(listed, name) {
			continue
		}
		if out == nil {
			out = map[string]Header{}
		}
		h := Header{Length: len(v)}
		if SensitiveHeader(name) {
			h.Redacted = true
		} else {
			h.Value = bounded(v, maxHeaderValue)
		}
		out[name] = h
	}
	return out
}

// SensitiveHeaderNames gives the headers logged by length only, and the
// name parts that make any header so.
func SensitiveHeaderNames() (names, parts []string) {
	for n := range sensitiveHeaders {
		names = append(names, n)
	}
	slices.Sort(names)
	return names, slices.Clone(sensitiveHeaderStems)
}
