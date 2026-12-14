package alerting

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// Every address a destination may not reach is refused, in every spelling
// that carries it.
func TestGuardRefusesTheClusterAndTheHost(t *testing.T) {
	g := &Guard{}
	for _, a := range []string{
		"127.0.0.1", "127.8.9.10", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "100.100.100.200",
		"169.254.169.254", "169.254.0.1", "0.0.0.0", "0.1.2.3", "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255",
		"192.0.0.192", "198.18.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1",
		"::", "::1", "fc00::1", "fd00:ec2::254", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2001:0:4136:e378::1", "2001:db8::1", "100::1", "fec0::1",
	} {
		if g.permitted(netip.MustParseAddr(a)) {
			t.Errorf("%s is permitted", a)
		}
		if err := g.control("tcp", netip.AddrPortFrom(netip.MustParseAddr(a), 443).String(), nil); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: dial %v", a, err)
		}
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "64:ff9b::808:808"} {
		if !g.permitted(netip.MustParseAddr(a)) {
			t.Errorf("%s is refused", a)
		}
	}
}

// A private range the installer opens is reachable; one taking in loopback,
// link-local or metadata may not be opened.
func TestGuardAllowedRanges(t *testing.T) {
	allowed, err := ParseAllowed("10.20.0.0/16, fd12:3456::/32")
	if err != nil {
		t.Fatal(err)
	}
	g := &Guard{Allowed: allowed}
	if !g.permitted(netip.MustParseAddr("10.20.3.4")) || !g.permitted(netip.MustParseAddr("fd12:3456::9")) || g.permitted(netip.MustParseAddr("10.21.0.1")) {
		t.Error("the ranges opened are not those reached")
	}
	for _, bad := range []string{"0.0.0.0/0", "127.0.0.0/8", "169.254.169.254/32", "100.64.0.0/10", "fd00::/8", "::/0", "10.0.0.1", "::ffff:10.0.0.0/104", "224.0.0.0/4"} {
		if _, err := ParseAllowed(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
}

// The check is made on the address connected to: a name that resolves to
// loopback is refused however it is spelled (DNS rebinding).
func TestGuardChecksTheAddressConnectedTo(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	g := &Guard{}
	for _, addr := range []string{"localhost:" + port, "127.0.0.1:" + port} {
		if c, err := g.DialContext(context.Background(), "tcp", addr); !errors.Is(err, ErrNotAllowed) {
			if c != nil {
				c.Close()
			}
			t.Errorf("%s: %v", addr, err)
		}
	}
	if _, err := g.DialContext(context.Background(), "udp", "8.8.8.8:53"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("udp: %v", err)
	}
}

func TestCheckURL(t *testing.T) {
	hosts, _ := kube.ParseHostAllowlist("open.feishu.cn,*.example.com,hooks.example.org:8443")
	g := &Guard{Hosts: hosts}
	for _, ok := range []string{
		"https://open.feishu.cn/open-apis/bot/v2/hook/abc",
		"https://a.example.com/x?key=1",
		"https://hooks.example.org:8443/",
	} {
		if _, err := g.CheckURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://open.feishu.cn/x", "https://user:pw@open.feishu.cn/x", "https://open.feishu.cn/x#f", "https://open.feishu.cn:444/x",
		"https://example.com/x", "https://8.8.8.8/x", "https://[2606:4700::1]/x", "https://hooks.example.org/x", "ftp://a.example.com/",
		"https://OPEN.FEISHU.CN/x", "https://open.feishu.cn/x\r\nX: y", "https://open.feishu.cn\\@evil.example.net/", "https://open.feishu.cn./x",
		"//open.feishu.cn/x", "https:open.feishu.cn", strings.Repeat("x", MaxURL+1),
	} {
		if _, err := g.CheckURL(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}

// Redirects are not followed: a 3xx is an answer, the Location never
// asked for.
func TestClientDoesNotFollowRedirects(t *testing.T) {
	asked := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			asked = true
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	h := testClient(t, srv)
	resp, err := h.Get("https://example.com:" + port(srv) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || asked {
		t.Errorf("status %d, followed %v", resp.StatusCode, asked)
	}
}

func TestParseProxy(t *testing.T) {
	if u, err := ParseProxy("http://proxy.internal.example:3128"); err != nil || u.Host != "proxy.internal.example:3128" {
		t.Errorf("%v %v", u, err)
	}
	for _, bad := range []string{"proxy:3128", "http://user:pw@proxy.example:3128", "http://proxy.example", "socks5://proxy.example:1080", "http://proxy.example:3128/path"} {
		if _, err := ParseProxy(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
}

// The installer's CA is what webhooks are checked against: a receiver with
// a private certificate is reached through the guard's own client.
func TestClientTrustsTheInstallersCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	h := (&Guard{Roots: pool}).Client()
	tr := h.Transport.(*http.Transport)
	if tr.TLSClientConfig.RootCAs != pool {
		t.Fatal("the client does not use the guard's roots")
	}
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	resp, err := h.Get("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// Without them, the same server is refused.
	h = (&Guard{}).Client()
	h.Transport.(*http.Transport).DialContext = tr.DialContext
	if _, err := h.Get("https://example.com/"); err == nil {
		t.Error("a private certificate is trusted without its CA")
	}
}
