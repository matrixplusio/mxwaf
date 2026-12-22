// Package accesslog is a host's access log (docs/design/host.md): the
// gateways send every HTTP request's entry to the control plane over their
// xDS connection, and the control plane keeps chosen fields of it in hourly
// files under a directory of its own, bounded by age and size, searched by
// the management API for administrators.
//
// The gateway runs as another user than the control plane, so it writes no
// file the control plane reads: what a compromised gateway could plant
// there would be read by the more privileged service.
package accesslog

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/matrixplusio/mxwaf/controlplane/traffic"
)

// Entry is one request, as kept: chosen fields only. The query string and
// the Referer's keep what the settings' query mode keeps (by default the
// values of credential-like parameters redacted); headers only those the
// settings list, sensitive ones by length alone; never a cookie, a body or a
// response header.
type Entry struct {
	// Time is when the request started, RFC 3339 in UTC.
	Time      string `json:"time"`
	RequestID string `json:"requestId,omitempty"`
	// Gateway is the one whose client certificate sent the entry, never
	// what the entry itself says.
	Gateway string `json:"gateway"`
	// Client is the address the WAF and access rules use, after the
	// trusted proxies and the PROXY protocol; Peer the connection's own.
	Client   string `json:"client,omitempty"`
	Peer     string `json:"peer,omitempty"`
	Method   string `json:"method,omitempty"`
	Host     string `json:"host,omitempty"`
	Path     string `json:"path,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	// Status is 0 when no response was sent (the client went away).
	Status        int    `json:"status"`
	ResponseFlags string `json:"responseFlags,omitempty"`
	// BytesIn and BytesOut are the bodies'.
	BytesIn    uint64 `json:"bytesIn"`
	BytesOut   uint64 `json:"bytesOut"`
	DurationMs int64  `json:"durationMs"`
	// UpstreamMs is until the backend's first byte; absent without one.
	UpstreamMs      *int64 `json:"upstreamMs,omitempty"`
	Route           string `json:"route,omitempty"`
	UpstreamCluster string `json:"upstreamCluster,omitempty"`
	UpstreamHost    string `json:"upstreamHost,omitempty"`

	// Query is the query string without "?", as the query mode keeps it.
	Query        string `json:"query,omitempty"`
	Scheme       string `json:"scheme,omitempty"`
	UserAgent    string `json:"userAgent,omitempty"`
	Referer      string `json:"referer,omitempty"`
	ForwardedFor string `json:"forwardedFor,omitempty"`
	ListenerPort uint32 `json:"listenerPort,omitempty"`
	// Country is the client's ISO 3166-1 code from the region database,
	// "internal" for a private, loopback or link-local address, absent
	// when unknown.
	Country string `json:"country,omitempty"`
	// TLS, on a TLS listener: TLSv1.2 or TLSv1.3, the cipher suite's IANA
	// name, the server name the client asked for, and its JA3 fingerprint.
	TLSVersion string `json:"tlsVersion,omitempty"`
	TLSCipher  string `json:"tlsCipher,omitempty"`
	SNI        string `json:"sni,omitempty"`
	JA3        string `json:"ja3,omitempty"`
	// RequestHeaderBytes and ResponseHeaderBytes are the headers' sizes.
	RequestHeaderBytes  uint64 `json:"requestHeaderBytes,omitempty"`
	ResponseHeaderBytes uint64 `json:"responseHeaderBytes,omitempty"`
	// Attempts are the requests sent upstream, retries included.
	Attempts           uint32 `json:"attempts,omitempty"`
	UpstreamFailure    string `json:"upstreamFailure,omitempty"`
	ResponseDetails    string `json:"responseDetails,omitempty"`
	TerminationDetails string `json:"terminationDetails,omitempty"`
	// Times from the request's first byte, in milliseconds; each absent
	// when it did not happen.
	TimeToLastRxMs            *int64 `json:"timeToLastRxMs,omitempty"`
	TimeToFirstUpstreamTxMs   *int64 `json:"timeToFirstUpstreamTxMs,omitempty"`
	TimeToLastUpstreamTxMs    *int64 `json:"timeToLastUpstreamTxMs,omitempty"`
	TimeToLastUpstreamRxMs    *int64 `json:"timeToLastUpstreamRxMs,omitempty"`
	TimeToFirstDownstreamTxMs *int64 `json:"timeToFirstDownstreamTxMs,omitempty"`
	TimeToLastDownstreamTxMs  *int64 `json:"timeToLastDownstreamTxMs,omitempty"`
	// Headers are the request headers the settings list, by lower-case
	// name.
	Headers map[string]Header `json:"headers,omitempty"`
	// Truncated: the entry was too long for a line, and only what the
	// client does not choose at length was kept (encodeLine).
	Truncated bool `json:"truncated,omitempty"`
}

// encodeLine writes e as one line, its newline included, that the reader
// takes back: no HTML escaping (json.Marshal writes & as six bytes), and,
// were it still longer than a line read, the entry without the fields a
// client fills at length, marked truncated, never a line skipped.
func encodeLine(e Entry) ([]byte, error) {
	b, err := marshalLine(e)
	if err != nil || len(b) <= maxLine {
		return b, err
	}
	e.Query, e.UserAgent, e.Referer, e.ForwardedFor, e.Headers = "", "", "", "", nil
	e.Path = bounded(e.Path, maxOther)
	e.Truncated = true
	return marshalLine(e)
}

func marshalLine(e Entry) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Lengths kept of what a client chooses, so that one line stays bounded.
const (
	maxHost  = 255
	maxPath  = 2048
	maxOther = 256
	maxID    = 64
	maxAgent = 512
	maxQuery = 2048
	maxJA3   = 64
)

// view is what an entry is made with beyond the proxy's: the settings and
// the region database.
type view struct {
	mode    string
	redact  *redactor
	headers []string
	region  traffic.Resolver
}

// entryOf keeps the chosen fields of what a gateway's proxy sent.
func entryOf(gateway string, e *datav3.HTTPAccessLogEntry, now time.Time, v *view) Entry {
	c, req, resp := e.GetCommonProperties(), e.GetRequest(), e.GetResponse()
	start := now
	if t := c.GetStartTime(); t != nil && t.IsValid() {
		start = t.AsTime()
	}
	out := Entry{
		Time:            start.UTC().Format(time.RFC3339Nano),
		RequestID:       bounded(req.GetRequestId(), maxID),
		Gateway:         bounded(gateway, maxOther),
		Client:          ipOf(c.GetDownstreamRemoteAddress()),
		Peer:            ipOf(c.GetDownstreamDirectRemoteAddress()),
		Host:            strings.ToLower(bounded(req.GetAuthority(), maxHost)),
		Protocol:        protocols[e.GetProtocolVersion()],
		Status:          int(resp.GetResponseCode().GetValue()),
		ResponseFlags:   flagsOf(c.GetResponseFlags()),
		BytesIn:         req.GetRequestBodyBytes(),
		BytesOut:        resp.GetResponseBodyBytes(),
		Route:           bounded(c.GetRouteName(), maxOther),
		UpstreamCluster: bounded(c.GetUpstreamCluster(), maxOther),
		UpstreamHost:    addrPortOf(c.GetUpstreamRemoteAddress()),
	}
	if m := req.GetRequestMethod(); m != corev3.RequestMethod_METHOD_UNSPECIFIED {
		out.Method = bounded(m.String(), maxOther)
	}
	// As the proxy's own access log: the path before a rewrite, when there
	// was one.
	target := req.GetOriginalPath()
	if target == "" {
		target = req.GetPath()
	}
	path, query := v.redact.target(target, v.mode)
	out.Path = bounded(path, maxPath)
	// Cut after redaction: a part cut short can no longer be told by name.
	out.Query = bounded(query, maxQuery)
	out.Referer = bounded(v.redact.referer(req.GetReferer(), v.mode), maxPath)
	out.Scheme = strings.ToLower(bounded(req.GetScheme(), 16))
	out.UserAgent = bounded(req.GetUserAgent(), maxAgent)
	out.ForwardedFor = bounded(req.GetForwardedFor(), maxAgent)
	if _, port, ok := addrOf(c.GetDownstreamLocalAddress()); ok && port <= 65535 {
		out.ListenerPort = port
	}
	out.Country = countryOf(out.Client, v.region)
	if t := c.GetTlsProperties(); t != nil {
		out.TLSVersion = tlsVersions[t.GetTlsVersion()]
		if cs := t.GetTlsCipherSuite(); cs != nil && cs.GetValue() <= 0xffff {
			out.TLSCipher = tls.CipherSuiteName(uint16(cs.GetValue()))
		}
		// A client names its own SNI: no control characters reach a
		// log line or an export.
		out.SNI = strings.ToLower(bounded(noControl(t.GetTlsSniHostname()), maxHost))
		out.JA3 = bounded(t.GetJa3Fingerprint(), maxJA3)
	}
	out.RequestHeaderBytes = req.GetRequestHeadersBytes()
	out.ResponseHeaderBytes = resp.GetResponseHeadersBytes()
	out.Attempts = c.GetUpstreamRequestAttemptCount()
	out.UpstreamFailure = bounded(c.GetUpstreamTransportFailureReason(), maxOther)
	out.ResponseDetails = bounded(resp.GetResponseCodeDetails(), maxOther)
	out.TerminationDetails = bounded(c.GetConnectionTerminationDetails(), maxOther)
	out.TimeToLastRxMs = msOf(c.GetTimeToLastRxByte())
	out.TimeToFirstUpstreamTxMs = msOf(c.GetTimeToFirstUpstreamTxByte())
	out.TimeToLastUpstreamTxMs = msOf(c.GetTimeToLastUpstreamTxByte())
	out.TimeToLastUpstreamRxMs = msOf(c.GetTimeToLastUpstreamRxByte())
	out.TimeToFirstDownstreamTxMs = msOf(c.GetTimeToFirstDownstreamTxByte())
	out.TimeToLastDownstreamTxMs = msOf(c.GetTimeToLastDownstreamTxByte())
	out.Headers = headersOf(req.GetRequestHeaders(), v.headers)
	if d := c.GetDuration(); d != nil && d.IsValid() {
		out.DurationMs = d.AsDuration().Milliseconds()
	} else if d := c.GetTimeToLastDownstreamTxByte(); d != nil && d.IsValid() {
		out.DurationMs = d.AsDuration().Milliseconds()
	}
	out.UpstreamMs = msOf(c.GetTimeToFirstUpstreamRxByte())
	return out
}

func msOf(d *durationpb.Duration) *int64 {
	if d == nil || !d.IsValid() {
		return nil
	}
	ms := d.AsDuration().Milliseconds()
	return &ms
}

var tlsVersions = map[datav3.TLSProperties_TLSVersion]string{
	datav3.TLSProperties_TLSv1:   "TLSv1",
	datav3.TLSProperties_TLSv1_1: "TLSv1.1",
	datav3.TLSProperties_TLSv1_2: "TLSv1.2",
	datav3.TLSProperties_TLSv1_3: "TLSv1.3",
}

// Internal is the country of a private, loopback, link-local or shared
// (CGNAT) address, as the console marks them.
const Internal = "internal"

var internalRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
}

// countryOf places the client: internal for an address no database places,
// the database's country, or "" when unknown.
func countryOf(client string, r traffic.Resolver) string {
	a, err := netip.ParseAddr(client)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return Internal
	}
	for _, p := range internalRanges {
		if p.Contains(a) {
			return Internal
		}
	}
	if r == nil || !r.Available() {
		return ""
	}
	country, _, ok := r.Lookup(netip.PrefixFrom(a, a.BitLen()))
	if !ok {
		return ""
	}
	return traffic.RegionCode(country, "")
}

var protocols = map[datav3.HTTPAccessLogEntry_HTTPVersion]string{
	datav3.HTTPAccessLogEntry_HTTP10: "HTTP/1.0",
	datav3.HTTPAccessLogEntry_HTTP11: "HTTP/1.1",
	datav3.HTTPAccessLogEntry_HTTP2:  "HTTP/2",
	datav3.HTTPAccessLogEntry_HTTP3:  "HTTP/3",
}

// bounded keeps valid UTF-8 of at most n bytes, cut at a character.
func bounded(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func addrOf(a *corev3.Address) (netip.Addr, uint32, bool) {
	sa := a.GetSocketAddress()
	if sa == nil {
		return netip.Addr{}, 0, false
	}
	ip, err := netip.ParseAddr(sa.GetAddress())
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return ip.Unmap().WithZone(""), sa.GetPortValue(), true
}

func ipOf(a *corev3.Address) string {
	if ip, _, ok := addrOf(a); ok {
		return ip.String()
	}
	return ""
}

func addrPortOf(a *corev3.Address) string {
	ip, port, ok := addrOf(a)
	if !ok || port > 65535 {
		return ""
	}
	return netip.AddrPortFrom(ip, uint16(port)).String()
}

// flagsOf writes the response flags as Envoy's short codes do, in its
// access log's order.
func flagsOf(f *datav3.ResponseFlags) string {
	if f == nil {
		return ""
	}
	var out []string
	for _, x := range []struct {
		on   bool
		code string
	}{
		{f.GetNoHealthyUpstream(), "UH"},
		{f.GetUpstreamConnectionFailure(), "UF"},
		{f.GetUpstreamOverflow(), "UO"},
		{f.GetNoRouteFound(), "NR"},
		{f.GetUpstreamRetryLimitExceeded(), "URX"},
		{f.GetNoClusterFound(), "NC"},
		{f.GetDurationTimeout(), "DT"},
		{f.GetDownstreamConnectionTermination(), "DC"},
		{f.GetFailedLocalHealthcheck(), "LH"},
		{f.GetUpstreamRequestTimeout(), "UT"},
		{f.GetLocalReset(), "LR"},
		{f.GetUpstreamRemoteReset(), "UR"},
		{f.GetUpstreamConnectionTermination(), "UC"},
		{f.GetDelayInjected(), "DI"},
		{f.GetFaultInjected(), "FI"},
		{f.GetRateLimited(), "RL"},
		{f.GetUnauthorizedDetails() != nil, "UAEX"},
		{f.GetRateLimitServiceError(), "RLSE"},
		{f.GetInvalidEnvoyRequestHeaders(), "IH"},
		{f.GetStreamIdleTimeout(), "SI"},
		{f.GetDownstreamProtocolError(), "DPE"},
		{f.GetUpstreamProtocolError(), "UPE"},
		{f.GetUpstreamMaxStreamDurationReached(), "UMSDR"},
		{f.GetResponseFromCacheFilter(), "RFCF"},
		{f.GetNoFilterConfigFound(), "NFCF"},
		{f.GetOverloadManager(), "OM"},
		{f.GetDnsResolutionFailure(), "DF"},
		{f.GetDownstreamRemoteReset(), "DR"},
	} {
		if x.on {
			out = append(out, x.code)
		}
	}
	return strings.Join(out, ",")
}

// noControl replaces C0 control characters and DEL with '?'.
func noControl(v string) string {
	if strings.IndexFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) < 0 {
		return v
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, v)
}
