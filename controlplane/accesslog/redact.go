package accesslog

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"unicode"
)

// DefaultRedact are the query parameter names whose values are never kept
// unless the query string is logged in full: names that carry credentials,
// sessions, signatures and one-time codes in common frameworks and
// protocols (OAuth 2.0 and 1.0a, OpenID Connect, SAML, signed URLs, the
// app_key and sign of open platforms, SMS and e-mail codes), and card data.
// Short names are matched whole; longer ones also as part of a name
// (redactStems).
var DefaultRedact = []string{
	"token", "access_token", "refresh_token", "id_token", "password", "passwd", "pwd", "pass",
	"secret", "client_secret", "key", "api_key", "apikey", "code", "session", "sessionid",
	"session_id", "sid", "sig", "signature", "auth", "authorization", "jwt", "credential",
	"credentials", "otp", "state", "nonce", "ticket", "x-amz-signature", "x-amz-credential",
	"x-amz-security-token", "x-goog-signature", "x-goog-credential",
	"auth_code", "authcode", "pin", "otp_code", "sms_code", "smscode", "verify_code", "verifycode",
	"verification_code", "captcha", "app_key", "appkey", "app_secret", "sign", "hmac", "mac",
	"bearer", "assertion", "client_assertion", "samlresponse", "samlrequest", "samlart",
	"oauth_verifier", "ak", "sk", "cvv", "cvc", "card_number", "cardnumber", "pan", "ssn",
	"hash", "refresh",
}

// redactStems redact any name holding one of them, in any case: variants
// such as csrf_token, user_password, awsSessionToken or aws_access_key are
// many more than a list.
var redactStems = []string{
	"token", "password", "passw", "pwd", "passcode", "passphrase", "secret", "credential",
	"apikey", "api_key", "api-key", "access_key", "accesskey", "access-key", "private_key",
	"privatekey", "private-key", "signature", "session", "jwt", "assertion", "saml", "verifier",
	"license",
}

// redactLastWords redact a name whose last word is one of them, the words
// split at separators and at a lower-case letter followed by a capital:
// client_key, appSign, user.pin. Whole words, so that monkey or design
// stay.
var redactLastWords = map[string]bool{"key": true, "sign": true, "pin": true, "otp": true, "hash": true}

// redactEndings redact a name ending in them once separators are dropped:
// newpass, user_pass, vcode, email_code, captcha_code; but a code that
// names a place, a status or an encoding (codeKept) is kept.
var redactEndings = []string{"pass", "code"}

// codeKept are the names ending in code, separators dropped, that are no
// secret: they stay readable.
var codeKept = []string{"zipcode", "postcode", "postalcode", "countrycode", "regioncode", "citycode",
	"areacode", "statuscode", "errorcode", "langcode", "languagecode", "localecode", "currencycode",
	"barcode", "qrcode", "unicode", "encode", "decode"}

// mask stands for what is not kept.
const mask = "***"

// maxDecode is how many times a name is decoded: one encoded again and
// again is still read as the backend may read it.
const maxDecode = 3

// redactor redacts query strings by parameter name.
type redactor struct {
	names map[string]bool
}

func newRedactor(extra []string) *redactor {
	r := &redactor{names: make(map[string]bool, len(DefaultRedact)+len(extra))}
	for _, n := range DefaultRedact {
		r.names[n] = true
	}
	for _, n := range extra {
		r.names[strings.ToLower(n)] = true
	}
	return r
}

// sensitive says whether a decoded name is redacted, in any case: the whole
// name, any of its parts in user[password] or user.password, a stem, its
// last word or its ending.
func (r *redactor) sensitive(original string) bool {
	name := strings.ToLower(original)
	if r.names[name] {
		return true
	}
	for _, part := range strings.FieldsFunc(name, func(c rune) bool { return c == '[' || c == ']' || c == '.' }) {
		if r.names[part] {
			return true
		}
	}
	for _, s := range redactStems {
		if strings.Contains(name, s) {
			return true
		}
	}
	if words := nameWords(original); len(words) > 0 && redactLastWords[words[len(words)-1]] {
		return true
	}
	joined := strings.Join(nameWords(original), "")
	for _, e := range redactEndings {
		if strings.HasSuffix(joined, e) {
			for _, k := range codeKept {
				if strings.HasSuffix(joined, k) {
					return false
				}
			}
			return true
		}
	}
	return false
}

// nameWords splits a name into lower-cased words of letters and digits, at
// anything else and where a lower-case letter or digit meets a capital.
func nameWords(name string) []string {
	var words []string
	var cur []rune
	var prev rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for _, c := range name {
		switch {
		case !unicode.IsLetter(c) && !unicode.IsDigit(c):
			flush()
		case unicode.IsUpper(c) && (unicode.IsLower(prev) || unicode.IsDigit(prev)):
			flush()
			cur = append(cur, c)
		default:
			cur = append(cur, c)
		}
		prev = c
	}
	flush()
	return words
}

// decoded unescapes s as a backend may, up to maxDecode times; false when
// it cannot be read.
func decoded(s string) (string, bool) {
	for range maxDecode {
		d, err := url.QueryUnescape(s)
		if err != nil {
			return "", false
		}
		if d == s {
			return d, true
		}
		s = d
	}
	// Still changing: read as written by no one honest.
	return "", false
}

// maxRedactInput bounds what of a query string is read: past what is kept
// (maxQuery) it is cut first, so that a long one costs no more than a short.
const maxRedactInput = 2 * maxQuery

// query redacts a raw query string (without "?"): the value of every
// parameter whose name is sensitive becomes ***. A part whose name cannot
// be decoded is replaced whole; a value that cannot be decoded is replaced
// even under a name that is not sensitive, so that nothing unread is
// echoed. Parameters are separated by &, as backends read them today; a ;
// inside one is looked into for names too, as older backends split there,
// and from a sensitive name on the rest of the parameter is replaced: a
// value holding a ; is never kept in part.
func (r *redactor) query(raw string) string {
	if raw == "" {
		return ""
	}
	if len(raw) > maxRedactInput {
		raw = raw[:maxRedactInput]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i, p := range strings.Split(raw, "&") {
		if i > 0 {
			b.WriteByte('&')
		}
		r.param(&b, p)
	}
	return b.String()
}

// param redacts one &-separated parameter.
func (r *redactor) param(b *strings.Builder, p string) {
	for i, sub := range strings.Split(p, ";") {
		if i > 0 {
			b.WriteByte(';')
		}
		out, sensitive := r.part(sub)
		b.WriteString(out)
		if sensitive {
			return
		}
	}
}

// part redacts one name=value, and says whether its name is sensitive.
func (r *redactor) part(p string) (string, bool) {
	if p == "" {
		return "", false
	}
	rawName, value, hasValue := strings.Cut(p, "=")
	name, ok := decoded(rawName)
	if !ok {
		return mask, false
	}
	if !hasValue {
		// A bare JSON Web Token is a credential by its look alone.
		if looksLikeJWT(name) {
			return mask, false
		}
		return p, false
	}
	if r.sensitive(strings.TrimSpace(name)) {
		return rawName + "=" + mask, true
	}
	v, ok := decoded(value)
	if !ok || looksLikeJWT(v) {
		// Unread, or a token under any name (?t=, ?id=).
		return rawName + "=" + mask, false
	}
	return p, false
}

// looksLikeJWT: a JSON Web Token (RFC 7519) or JWE (RFC 7516), alone or
// after "Bearer ": three or five base64url parts, the header a JSON
// object's, and the payload (JWS) or ciphertext (JWE) never empty; a
// signature or a JWE's key may be.
func looksLikeJWT(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 && len(parts) != 5 {
		return false
	}
	body := 1
	if len(parts) == 5 {
		body = 3
	}
	if parts[0] == "" || parts[body] == "" {
		return false
	}
	for _, p := range parts {
		if strings.TrimLeft(p, base64URL) != "" {
			return false
		}
	}
	h, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	h = bytes.TrimLeft(h, " \t\r\n")
	return err == nil && len(h) > 0 && h[0] == '{'
}

const base64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="

// target splits a request target into its path and what the query mode
// keeps of the query string; the fragment, which a browser never sends but
// a client may, is dropped.
func (r *redactor) target(t, mode string) (path, query string) {
	if i := strings.IndexByte(t, '#'); i >= 0 {
		t = t[:i]
	}
	path, query, _ = strings.Cut(t, "?")
	switch mode {
	case QueryOff:
		query = ""
	case QueryFull:
	default:
		query = r.query(query)
	}
	return path, query
}

// referer keeps a Referer as the query mode keeps the request's own query
// string.
func (r *redactor) referer(v, mode string) string {
	if v == "" {
		return ""
	}
	path, query := r.target(v, mode)
	if query == "" {
		return path
	}
	return path + "?" + query
}
