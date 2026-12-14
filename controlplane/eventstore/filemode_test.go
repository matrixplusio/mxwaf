package eventstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/matrixplusio/mxwaf/controlplane/eventship"
)

// A file-mode gateway, whose certificate names it as it is, sends through
// the sidecar over mutual TLS and is recorded under its name; the same
// sidecar claiming another gateway is refused.
func TestFileModeSidecarToStore(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(cn string, usage x509.ExtKeyUsage) tls.Certificate {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: []string{"example.com"}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}

	in, s := ingest(1000, 100)
	srv := httptest.NewUnstartedServer(in)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		Certificates: []tls.Certificate{issue("example.com", x509.ExtKeyUsageServerAuth)}}
	srv.StartTLS()
	defer srv.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "example.com",
		Certificates: []tls.Certificate{issue("edge", x509.ExtKeyUsageClientAuth)}}}}

	send := func(gateway string) *eventship.StoreSink {
		sink := &eventship.StoreSink{URL: srv.URL + "/v1/events", Gateway: gateway, Client: client, MaxEvents: 10, MaxBytes: 1 << 20,
			Linger: 5 * time.Millisecond, RetryFor: 300 * time.Millisecond, BatchBytes: 1 << 20, BatchCount: 10,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)), All: true}
		sink.NewStoreMetrics(prometheus.NewRegistry())
		sink.Offer([]byte(decision))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		sink.Run(ctx, 2*time.Second)
		return sink
	}
	if sink := send("edge"); testutil.ToFloat64(sink.Delivered) != 1 {
		t.Fatalf("delivered %v", testutil.ToFloat64(sink.Delivered))
	}
	if got := s.take(); len(got) != 1 || got[0].Gateway != "edge" {
		t.Errorf("%+v", got)
	}
	if sink := send("other"); testutil.ToFloat64(sink.Dropped.WithLabelValues("failed")) != 1 {
		t.Errorf("another gateway: %v failed", testutil.ToFloat64(sink.Dropped.WithLabelValues("failed")))
	}
	if s.Queued() != 0 || testutil.ToFloat64(in.Metrics.Refused.WithLabelValues("identity")) < 1 {
		t.Errorf("%d queued, %v refused", s.Queued(), testutil.ToFloat64(in.Metrics.Refused.WithLabelValues("identity")))
	}
}
