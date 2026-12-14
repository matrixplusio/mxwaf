// Command mxwaf-events runs beside a gateway and delivers the WAF module's
// decision events to Kafka (docs/design/events.md, section 4). It listens on
// a unix datagram socket in a volume both containers share; the module sends
// each event there without waiting, and this command never makes it wait.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/matrixplusio/mxwaf/controlplane/eventship"
	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
	"github.com/matrixplusio/mxwaf/controlplane/shipcounts"
	"github.com/matrixplusio/mxwaf/controlplane/version"
)

const (
	maxRecords = 1000000
	maxBytes   = 1 << 30
)

type options struct {
	socket       string
	gid          int
	brokers      string
	topic        string
	clientID     string
	plaintext    bool
	caFile       string
	certFile     string
	keyFile      string
	serverName   string
	mechanism    string
	userFile     string
	passFile     string
	maxBuffered  int
	maxBytes     int64
	deliveryWait time.Duration
	drain        time.Duration
	metrics      string
	storeURL     string
	storeGateway string
	storeAll     bool
	storeCA      string
	storeCert    string
	storeKey     string
}

func main() {
	var o options
	flag.StringVar(&o.socket, "socket", "/run/mxwaf-events/events/events.sock", "the unix datagram socket the WAF module sends events to (its event_log unix:<path>); its directory is made, or must be, this process's, mode 0750")
	flag.IntVar(&o.gid, "socket-gid", -1, "group to give the socket and its directory, the one the gateway runs with; -1 keeps this process's")
	flag.StringVar(&o.brokers, "brokers", "", "Kafka brokers, host:port separated by commas; required unless -store-url is given")
	flag.StringVar(&o.topic, "topic", "", "Kafka topic to write the events to; required with -brokers")
	flag.StringVar(&o.clientID, "client-id", "mxwaf-events", "Kafka client id")
	flag.BoolVar(&o.plaintext, "plaintext", false, "talk to Kafka without TLS; events can hold request content and credentials, so only on a network nobody else can read")
	flag.StringVar(&o.caFile, "tls-ca", "", "CA (PEM) the brokers' certificates must chain to; empty uses the system's")
	flag.StringVar(&o.certFile, "tls-cert", "", "client certificate (PEM) for brokers that ask for one")
	flag.StringVar(&o.keyFile, "tls-key", "", "with -tls-cert: its key (PEM)")
	flag.StringVar(&o.serverName, "tls-server-name", "", "name the brokers' certificates must carry, when not the host in -brokers")
	flag.StringVar(&o.mechanism, "sasl", "", "SASL mechanism: plain, scram-sha-256 or scram-sha-512; empty for none")
	flag.StringVar(&o.userFile, "sasl-user-file", "", "with -sasl: file holding the user name")
	flag.StringVar(&o.passFile, "sasl-password-file", "", "with -sasl: file holding the password (never a flag: flags show in process listings)")
	flag.IntVar(&o.maxBuffered, "max-buffered", 100000, "events held for Kafka at most; beyond, new ones are dropped and counted")
	flag.Int64Var(&o.maxBytes, "max-buffered-bytes", 64<<20, "bytes of events held for Kafka at most, the bound on memory; beyond, new ones are dropped and counted")
	flag.DurationVar(&o.deliveryWait, "delivery-timeout", 2*time.Minute, "how long an event is retried before it is dropped and counted")
	flag.DurationVar(&o.drain, "drain", 10*time.Second, "on a stop signal, how long to go on receiving: the gateway keeps deciding requests while it drains its connections; with the 15s final flush it must fit the pod's termination grace period (30s by default)")
	flag.StringVar(&o.metrics, "metrics-listen", ":9102", "address of /metrics, in plain HTTP; empty for none")
	flag.StringVar(&o.storeURL, "store-url", "", "https URL of the event store's /v1/events; empty sends nothing there")
	flag.StringVar(&o.storeCA, "store-ca", "", "with -store-url: CA (PEM) the store's certificate must chain to")
	flag.StringVar(&o.storeGateway, "store-gateway", "", "with -store-url: the gateway (namespace.name) the events are of; the store takes them only if the client certificate is that gateway's")
	flag.StringVar(&o.storeCert, "store-cert", "", "with -store-url: the gateway's client certificate (PEM)")
	flag.StringVar(&o.storeKey, "store-key", "", "with -store-url: its key (PEM)")
	flag.BoolVar(&o.storeAll, "store-all", false, "with -store-url: send every event, not only those worth keeping; the store must also have -keep-all")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log, o); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func clientOptions(o options, log *slog.Logger) ([]kgo.Opt, error) {
	if o.brokers == "" || o.topic == "" {
		return nil, errors.New("-brokers and -topic go together, and one of them or -store-url is required")
	}
	if o.maxBuffered < 1 || o.maxBytes < eventship.MaxDatagram || o.deliveryWait <= 0 || o.drain < 0 {
		return nil, fmt.Errorf("-max-buffered and -delivery-timeout must be positive, and -max-buffered-bytes at least %d", eventship.MaxDatagram)
	}
	// The chart's limits as well: the client takes int, and memory for the
	// records grows with their count, not only their bytes.
	if o.maxBuffered > maxRecords || o.maxBytes > maxBytes {
		return nil, fmt.Errorf("-max-buffered is at most %d and -max-buffered-bytes at most %d", maxRecords, int64(maxBytes))
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(brokers(o.brokers)...),
		kgo.DefaultProduceTopic(o.topic),
		kgo.ClientID(o.clientID),
		// Acknowledged by every in-sync replica, retried until then or the
		// timeout: at least once.
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.RecordDeliveryTimeout(o.deliveryWait),
		kgo.MaxBufferedRecords(o.maxBuffered),
		// Without it only the record count bounds memory: 100,000 events
		// near 64 KiB each would be gigabytes.
		kgo.MaxBufferedBytes(int(o.maxBytes)),
		kgo.ProducerLinger(50 * time.Millisecond),
		kgo.ProducerBatchCompression(kgo.ZstdCompression(), kgo.NoCompression()),
		kgo.WithLogger(&eventship.KafkaLogger{Out: log}),
	}
	switch {
	case o.plaintext && (o.caFile != "" || o.certFile != "" || o.keyFile != "" || o.serverName != ""):
		return nil, errors.New("-plaintext and the -tls flags exclude each other")
	case !o.plaintext:
		cfg, err := tlsConfig(o)
		if err != nil {
			return nil, err
		}
		opts = append(opts, kgo.DialTLSConfig(cfg))
	}
	if o.mechanism != "" {
		// In the clear, PLAIN gives the password away and a captured SCRAM
		// exchange can be attacked offline: no SASL without TLS.
		if o.plaintext {
			return nil, errors.New("-sasl needs TLS")
		}
		m, err := mechanism(o)
		if err != nil {
			return nil, err
		}
		opts = append(opts, kgo.SASL(m))
	}
	return opts, nil
}

func brokers(list string) []string {
	var out []string
	for _, b := range strings.Split(list, ",") {
		if b = strings.TrimSpace(b); b != "" {
			out = append(out, b)
		}
	}
	return out
}

func tlsConfig(o options) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: o.serverName}
	if o.caFile != "" {
		pem, err := os.ReadFile(o.caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificate found", o.caFile)
		}
		cfg.RootCAs = pool
	}
	if (o.certFile == "") != (o.keyFile == "") {
		return nil, errors.New("-tls-cert and -tls-key go together")
	}
	if o.certFile != "" {
		// Read at start to fail early, then at every connection: a Secret
		// renewed in place reaches this process without a restart. The CA
		// above is read once; replacing it takes a restart.
		if _, err := tls.LoadX509KeyPair(o.certFile, o.keyFile); err != nil {
			return nil, err
		}
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
			return &c, err
		}
	}
	return cfg, nil
}

// mechanism reads the credentials at start to fail early, then at every
// authentication: a Secret renewed in place reaches this process without a
// restart.
func mechanism(o options) (sasl.Mechanism, error) {
	read := func(path, what string) (string, error) {
		if path == "" {
			return "", fmt.Errorf("-sasl needs -sasl-%s-file", what)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		v := strings.TrimRight(string(b), "\r\n")
		if v == "" {
			return "", fmt.Errorf("%s is empty", path)
		}
		return v, nil
	}
	for _, f := range []string{o.userFile, o.passFile} {
		if f != "" && !filepath.IsAbs(f) {
			return nil, fmt.Errorf("%s is not an absolute path", f)
		}
	}
	credentials := func() (user, pass string, err error) {
		if user, err = read(o.userFile, "user"); err != nil {
			return "", "", err
		}
		pass, err = read(o.passFile, "password")
		return user, pass, err
	}
	if _, _, err := credentials(); err != nil {
		return nil, err
	}
	scramAuth := func(context.Context) (scram.Auth, error) {
		user, pass, err := credentials()
		return scram.Auth{User: user, Pass: pass}, err
	}
	switch o.mechanism {
	case "plain":
		return plain.Plain(func(context.Context) (plain.Auth, error) {
			user, pass, err := credentials()
			return plain.Auth{User: user, Pass: pass}, err
		}), nil
	case "scram-sha-256":
		return scram.Sha256(scramAuth), nil
	case "scram-sha-512":
		return scram.Sha512(scramAuth), nil
	}
	return nil, fmt.Errorf("-sasl %q: plain, scram-sha-256 or scram-sha-512", o.mechanism)
}

// storeClient talks to the event store: its certificate must chain to the CA
// given, and the gateway's certificate is its identity there. Read at every
// connection, so that a Secret renewed in place needs no restart; the CA is
// read once.
func storeClient(o options) (*http.Client, error) {
	if !strings.HasPrefix(o.storeURL, "https://") || o.storeCA == "" || o.storeCert == "" || o.storeKey == "" {
		return nil, errors.New("-store-url must be https and goes with -store-gateway, -store-ca, -store-cert and -store-key")
	}
	if !gatewayid.ValidName(o.storeGateway) {
		return nil, errors.New("-store-gateway must be the gateway's name (namespace.name on Kubernetes), a DNS name of at most 253 characters")
	}
	pem, err := os.ReadFile(o.storeCA)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificate found", o.storeCA)
	}
	if _, err := tls.LoadX509KeyPair(o.storeCert, o.storeKey); err != nil {
		return nil, err
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				c, err := tls.LoadX509KeyPair(o.storeCert, o.storeKey)
				return &c, err
			}},
		MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
	}}, nil
}

func run(log *slog.Logger, o options) error {
	var client *kgo.Client
	if o.brokers != "" || o.topic != "" || o.storeURL == "" {
		opts, err := clientOptions(o, log)
		if err != nil {
			return err
		}
		if client, err = kgo.NewClient(opts...); err != nil {
			return err
		}
		defer client.Close()
	}
	var sink *eventship.StoreSink
	if o.storeURL != "" {
		httpClient, err := storeClient(o)
		if err != nil {
			return err
		}
		sink = &eventship.StoreSink{URL: o.storeURL, Gateway: o.storeGateway, Client: httpClient, MaxEvents: o.maxBuffered, MaxBytes: o.maxBytes,
			Linger: 200 * time.Millisecond, RetryFor: o.deliveryWait, BatchBytes: 4 << 20, BatchCount: 2000, Log: log, All: o.storeAll}
	}

	signalled, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// Receiving goes on for the drain after a stop signal: the gateway, told
	// to stop at the same time, still decides requests while it drains.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-signalled.Done()
		t := time.NewTimer(o.drain)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
		}
		cancel()
	}()

	reg := prometheus.NewRegistry()
	metrics := eventship.NewMetrics(reg)
	if client != nil {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "mxwaf_eventship_buffered",
			Help: "Events waiting for Kafka."}, func() float64 { return float64(client.BufferedProduceRecords()) }))
	}
	sinkDone := make(chan struct{})
	close(sinkDone)
	if sink != nil {
		sink.NewStoreMetrics(reg)
		// The pod's name tells this gateway's sidecars apart in the store's
		// view; the store files the report under the gateway the
		// certificate proves, whatever the name says.
		host, _ := os.Hostname()
		sink.Counts = &eventship.Reporter{Gatherer: reg, Instance: shipcounts.Instance(host), Started: time.Now(), Kafka: client != nil}
		sinkDone = make(chan struct{})
		go func() {
			defer close(sinkDone)
			sink.Run(ctx, lastChance)
		}()
	}
	if o.metrics != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
		srv := &http.Server{Addr: o.metrics, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10}
		lis, err := net.Listen("tcp", o.metrics)
		if err != nil {
			return err
		}
		go func() {
			if err := srv.Serve(lis); !errors.Is(err, http.ErrServerClosed) {
				log.Error("serving metrics", "error", err)
			}
		}()
		defer srv.Close()
	}

	conn, err := eventship.Listen(o.socket, o.gid, 8<<20)
	if err != nil {
		return err
	}
	// Removed on exit only if still ours: another instance may have bound
	// the path since.
	if mine, err := os.Lstat(o.socket); err == nil {
		defer func() {
			if now, err := os.Lstat(o.socket); err == nil && os.SameFile(mine, now) {
				os.Remove(o.socket)
			}
		}()
	}
	log.Info("mxwaf events", "version", version.Version, "socket", o.socket, "topic", o.topic, "tls", !o.plaintext, "store", o.storeURL != "")
	s := &eventship.Shipper{Conn: conn, Store: sink, Metrics: metrics, Log: log}
	if client != nil {
		s.Producer, s.TopicRecreated = client, func() { client.PurgeTopicsFromProducing(o.topic) }
		s.Buffered, s.BufferedBytes, s.StallAfter = client.BufferedProduceRecords, client.BufferedProduceBytes, o.deliveryWait
	}
	runErr := s.Run(ctx)
	cancel()
	// What is buffered gets a last chance, bounded: a stopping pod has a
	// grace period, and waiting past it only gets the process killed. The
	// sink's last chance began with cancel and takes as long, so neither
	// output waits for the other.
	if client != nil {
		flushCtx, cancelFlush := context.WithTimeout(context.Background(), lastChance)
		defer cancelFlush()
		if err := client.Flush(flushCtx); err != nil {
			log.Warn("not every event was delivered before stopping", "error", err,
				"records", client.BufferedProduceRecords(), "bytes", client.BufferedProduceBytes())
		}
	}
	<-sinkDone
	// Nothing scrapes a stopping container: its last counts go to the log.
	logCounts(log, reg)
	return runErr
}

// lastChance is what a stopping sidecar gives its outputs, together.
const lastChance = 15 * time.Second

func logCounts(log *slog.Logger, reg prometheus.Gatherer) {
	families, err := reg.Gather()
	if err != nil {
		log.Warn("gathering the final counts", "error", err)
		return
	}
	var attrs []any
	for _, f := range families {
		for _, m := range f.GetMetric() {
			name := f.GetName()
			for _, l := range m.GetLabel() {
				name += "_" + l.GetValue()
			}
			attrs = append(attrs, name, m.GetCounter().GetValue()+m.GetGauge().GetValue())
		}
	}
	log.Info("stopping", attrs...)
}
