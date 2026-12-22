package alerting

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// Guard is how alerts leave: to names the installer allowed, connecting
// only to addresses that are not the cluster's, the host's or the cloud's
// own. The address is checked as it is connected to (net.Dialer.Control),
// so that a name that resolves to a public address when looked at and to a
// private one a moment later (DNS rebinding) is still refused.
type Guard struct {
	// Hosts are the names alerts may be sent to: host[:port] or
	// *.domain[:port], port 443 unless one is given.
	Hosts kube.HostAllowlist
	// Allowed are private ranges the installer opened for an alert gateway
	// of their own; loopback, link-local and the like may not be among
	// them (ParseAllowed).
	Allowed []netip.Prefix
	// Proxy, if set, is the HTTPS proxy webhooks go through; its address
	// must pass the same check. Email does not use it.
	Proxy *url.URL
	// Roots, if set, are the certificates destinations are checked against:
	// the system's and the installer's own CA (an alert gateway with a
	// private CA). Nil uses the system's.
	Roots *x509.CertPool
}

// LoadRoots gives the system's roots and those of a PEM file.
func LoadRoots(file string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("no certificate in the alerting CA file")
	}
	return pool, nil
}

func (g *Guard) tlsConfig(serverName string) *tls.Config {
	return &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, RootCAs: g.Roots}
}

// Timeouts and bounds of one delivery.
const (
	sendTimeout = 10 * time.Second
	maxResponse = 64 << 10
)

// ErrNotAllowed is a destination the installation does not allow.
var ErrNotAllowed = errors.New("not allowed by the installation")

// ParseAllowed reads the private ranges an installer opens. A range that
// takes in loopback, link-local (cloud metadata among it), multicast or the
// unspecified address is refused: those are never an alert gateway.
func ParseAllowed(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, e := range strings.Split(s, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return nil, fmt.Errorf("%q: not an address range", e)
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q: write an IPv4 range as IPv4", e)
		}
		for _, n := range neverAllowed {
			if p.Overlaps(n) {
				return nil, fmt.Errorf("%q: takes in %s, which is never an alert destination", e, n)
			}
		}
		if p.Addr().IsMulticast() || p.Contains(netip.AddrFrom4([4]byte{239, 255, 255, 255})) || p.Contains(netip.IPv6LinkLocalAllNodes()) {
			return nil, fmt.Errorf("%q: takes in multicast addresses, never an alert destination", e)
		}
		out = append(out, p)
	}
	return out, nil
}

// neverAllowed may not be opened. Multicast is refused besides, by
// netip's own test.
var neverAllowed = append(prefixes("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
	"::/127", "::ffff:0:0/96", "fe80::/10", "ff00::/8",
	// AWS's IPv6 metadata service.
	"fd00:ec2::254/128"), reserved4, alibabaMetadata, oracleMetadata)

// Ranges of RFC 6890 and cloud metadata services, made from their bytes.
var (
	// reserved4 is the block reserved for future use, the former class E
	// (RFC 1112).
	reserved4 = netip.PrefixFrom(netip.AddrFrom4([4]byte{240, 0, 0, 0}), 4)
	// sharedAddress is the shared address space of carrier-grade NAT
	// (RFC 6598).
	sharedAddress = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, 0}), 10)
	// alibabaMetadata and oracleMetadata are those clouds' metadata
	// services, outside link-local: Alibaba's inside the shared range.
	alibabaMetadata = netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 100, 100, 200}), 32)
	oracleMetadata  = netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 0, 192}), 32)
)

// special are the IPv4 ranges that are not the public Internet (RFC 6890
// and the cloud metadata service), refused unless opened. Multicast is
// refused besides.
var special4 = append(prefixes("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24"), sharedAddress, reserved4)

// special6 are those of IPv6 inside 2000::/3, the only part allowed.
var special6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// Public says whether an address may be connected to without being opened:
// a unicast address of the public Internet. Addresses that carry an IPv4
// address inside them (mapped, 6to4, Teredo, NAT64) are judged by it.
func Public(a netip.Addr) bool {
	a = a.WithZone("")
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.IsMulticast() {
		return false
	}
	if a.Is4() {
		for _, p := range special4 {
			if p.Contains(a) {
				return false
			}
		}
		return true
	}
	if !a.Is6() {
		return false
	}
	b := a.As16()
	switch {
	case netip.MustParsePrefix("64:ff9b::/96").Contains(a):
		return Public(netip.AddrFrom4([4]byte(b[12:16])))
	case netip.MustParsePrefix("2002::/16").Contains(a):
		return false // 6to4: relays reach whatever it embeds
	case netip.MustParsePrefix("2001::/32").Contains(a):
		return false // Teredo
	}
	if !netip.MustParsePrefix("2000::/3").Contains(a) {
		return false
	}
	for _, p := range special6 {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// permitted says whether the address may be connected to.
func (g *Guard) permitted(a netip.Addr) bool {
	a = a.WithZone("")
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.IsMulticast() {
		return false
	}
	for _, n := range neverAllowed {
		if n.Contains(a) {
			return false
		}
	}
	if Public(a) {
		return true
	}
	for _, p := range g.Allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// control refuses a connection to an address not permitted, the address
// being the one the socket is about to connect to.
func (g *Guard) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("connecting to %q: %w", address, ErrNotAllowed)
	}
	if !g.permitted(ap.Addr()) {
		return fmt.Errorf("connecting to a private, loopback or reserved address: %w", ErrNotAllowed)
	}
	return nil
}

// DialContext connects through the check.
func (g *Guard) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, ErrNotAllowed
	}
	d := net.Dialer{Timeout: sendTimeout, Control: g.control}
	return d.DialContext(ctx, network, absolute(address))
}

// absolute makes a host name of host:port fully qualified, so that the
// resolver looks up that name alone: the pod's search domains would try
// open.feishu.cn.<namespace>.svc.cluster.local first, which a tenant owning
// a namespace named cn can answer (review M-3). The TLS server name and the
// Host header are not this, and stay as written.
func absolute(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	if _, err := netip.ParseAddr(host); err == nil || strings.HasSuffix(host, ".") {
		return address
	}
	return net.JoinHostPort(host+".", port)
}

// CheckURL says whether a webhook URL may be used: https, a host on the
// allow-list, nothing that would make the URL other than it reads.
func (g *Guard) CheckURL(raw string) (*url.URL, error) {
	if len(raw) > MaxURL || strings.ContainsAny(raw, " \t\r\n\\") {
		return nil, errors.New("not a URL")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.New("not a URL")
	case u.Scheme != "https":
		return nil, errors.New("only https URLs are accepted")
	case u.User != nil:
		return nil, errors.New("the URL may not hold a user name or password")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return nil, errors.New("the URL may not have a fragment")
	case u.Opaque != "":
		return nil, errors.New("not a URL")
	}
	host, port := u.Hostname(), uint32(443)
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("the port is not valid")
		}
		port = uint32(n)
	}
	if !hostName(host) {
		return nil, errors.New("the host must be a lower-case name, not an address")
	}
	if !g.Hosts.Allows(host, port) {
		return nil, fmt.Errorf("%s:%d is not on the installation's list of alert destinations (Helm alerting.allowedHosts; on a host MXWAF_ALERTING_HOSTS): %w", host, port, ErrNotAllowed)
	}
	return u, nil
}

// CheckMailHost says whether an SMTP server may be used.
func (g *Guard) CheckMailHost(host string, port int) error {
	if !hostName(host) || port < 1 || port > 65535 {
		return errors.New("the host must be a lower-case name, not an address")
	}
	if !g.Hosts.Allows(host, uint32(port)) {
		return fmt.Errorf("%s:%d is not on the installation's list of alert destinations (Helm alerting.allowedHosts; on a host MXWAF_ALERTING_HOSTS): %w", host, port, ErrNotAllowed)
	}
	return nil
}

// Client is the HTTP client webhooks are sent with: the check on every
// connection, the proxy only when the installer set one (never the
// environment's), no redirect followed, certificates checked.
func (g *Guard) Client() *http.Client {
	t := &http.Transport{
		DialContext:            g.DialContext,
		TLSClientConfig:        g.tlsConfig(""),
		TLSHandshakeTimeout:    sendTimeout,
		ResponseHeaderTimeout:  sendTimeout,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConns:           4,
		IdleConnTimeout:        90 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	if g.Proxy != nil {
		t.Proxy = http.ProxyURL(g.Proxy)
	}
	return &http.Client{
		Transport: t,
		Timeout:   sendTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ParseProxy reads the proxy URL: http or https, a name or an address, and
// a port. Its address is checked when connected to, like any other.
func ParseProxy(s string) (*url.URL, error) {
	if s == "" {
		return nil, nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Host == "" || u.Port() == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("alerting proxy: http(s)://host:port, nothing else (no user name or password)")
	}
	return u, nil
}

// readBounded reads at most maxResponse bytes of a response body.
func readBounded(r io.Reader) []byte {
	b, _ := io.ReadAll(io.LimitReader(r, maxResponse))
	return b
}
