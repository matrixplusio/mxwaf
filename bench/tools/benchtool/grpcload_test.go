package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/matrixplusio/mxwaf/bench/internal/grpcecho"
)

func TestGRPCLoad(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "grpc.example.com"},
		DNSNames: []string{"grpc.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}})))
	grpcecho.Register(s, "test.v1.Echo", "Unary", func(_ context.Context, req []byte) ([]byte, error) { return req, nil })
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(lis) }()
	defer s.Stop()

	var out bytes.Buffer
	err = runGRPC([]string{"-addr", lis.Addr().String(), "-authority", "grpc.example.com", "-cacert", ca,
		"-method", "/test.v1.Echo/Unary", "-data", "aGk=", "-rate", "200", "-duration", "500ms", "-conns", "2"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var res grpcResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Sent != 100 || res.Codes["OK"] != 100 || res.Latency.N != 100 || res.ActualRPS <= 0 {
		t.Fatalf("%+v", res)
	}
	if runGRPC([]string{"-addr", "x:1", "-authority", "a", "-cacert", ca, "-method", "/m", "-data", "!!"}, new(bytes.Buffer)) == nil {
		t.Fatal("bad base64 accepted")
	}
}
