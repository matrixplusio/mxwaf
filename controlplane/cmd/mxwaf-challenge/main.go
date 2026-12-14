// Command mxwaf-challenge serves the challenge of docs/design/challenge.md
// behind the gateway: proof-of-work challenges and, for solved ones,
// passes the WAF module accepts.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/challenge"
	"github.com/matrixplusio/mxwaf/controlplane/version"
)

// maxPassTTL is the WAF module's default challenge_max_lifetime. A longer
// pass would be refused by every gateway, sending clients round the
// challenge page for ever.
const maxPassTTL = time.Hour

func main() {
	listen := flag.String("listen", ":8080", "address to serve on; reached through the gateway only")
	keyFile := flag.String("key-file", "", "the key file the gateways read too: one \"kid base64url-key\" per line, the current key first; required")
	difficulty := flag.Int("difficulty", 18, fmt.Sprintf("leading zero bits a challenge asks for, %d to %d", challenge.MinDifficulty, challenge.MaxDifficulty))
	passTTL := flag.Duration("pass-ttl", 30*time.Minute, "how long a pass is valid, at most 1h: the gateways refuse longer ones by default")
	tlsCert := flag.String("tls-cert", "", "certificate (PEM) to serve HTTPS with, signed for this service's name; with it only clients with a certificate from -client-ca get in")
	tlsKey := flag.String("tls-key", "", "with -tls-cert: its key (PEM)")
	clientCA := flag.String("client-ca", "", "with -tls-cert: the CA of the gateways' client certificates (the xDS CA)")
	serverName := flag.String("server-name", "", "with -tls-cert: the service's name, the one and only DNS name its certificate must carry")
	healthListen := flag.String("health-listen", ":8081", "address of /healthz and /readyz alone, in plain HTTP, for the kubelet's probes; empty for none")
	appearanceFile := flag.String("appearance-file", "", "the installation's page settings (site name, colour, footer line) as the control plane keeps them, from its ConfigMap mounted here; read again when it changes. Missing or not valid, the pages keep their defaults")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if *difficulty < challenge.MinDifficulty || *difficulty > challenge.MaxDifficulty || *passTTL < time.Minute || *passTTL > maxPassTTL {
		fmt.Fprintln(os.Stderr, "mxwaf-challenge: -difficulty or -pass-ttl out of range")
		os.Exit(2)
	}
	var certs *tlsFiles
	switch {
	case *tlsCert == "" && *tlsKey == "" && *clientCA == "":
	case *tlsCert == "" || *tlsKey == "" || *clientCA == "" || *serverName == "":
		fmt.Fprintln(os.Stderr, "mxwaf-challenge: -tls-cert, -tls-key, -client-ca and -server-name go together")
		os.Exit(2)
	default:
		certs = &tlsFiles{cert: *tlsCert, key: *tlsKey, ca: *clientCA, name: *serverName, recheck: 10 * time.Second, log: log}
		if err := certs.start(); err != nil {
			fmt.Fprintln(os.Stderr, "mxwaf-challenge: reading the TLS files:", err)
			os.Exit(1)
		}
	}
	if *keyFile == "" {
		fmt.Fprintln(os.Stderr, "mxwaf-challenge: -key-file is required")
		os.Exit(2)
	}
	keys := &keyRing{path: *keyFile, log: log}
	// Without keys nothing can be issued, so the service is not ready
	// until it has them; it waits rather than exits, since right after an
	// install the control plane has yet to put the first key in, and a
	// restart loop would only delay taking it up.
	if err := keys.load(); err != nil {
		log.Warn("no usable key file yet; not ready until there is one", "error", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go keys.watch(ctx, 10*time.Second)

	opts := challenge.Options{
		Keys: keys.current, Difficulty: *difficulty, PassTTL: *passTTL, ChallengeTTL: 2 * time.Minute, Log: log,
	}
	reg := prometheus.NewRegistry()
	if *appearanceFile != "" {
		look := newLookFile(*appearanceFile, log, reg)
		look.load()
		go look.watch(ctx, 10*time.Second)
		opts.Appearance = look.current
	}
	h := challenge.Handler(opts)
	srv := &http.Server{
		Addr: *listen, Handler: routes(h),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	// The probes have a port of their own: the kubelet holds no gateway
	// certificate, and the service's port must not answer without one.
	health := http.NewServeMux()
	// Counts only, on the probes' port: no new port, nothing of a visitor.
	health.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	health.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	health.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if len(keys.current()) == 0 {
			http.Error(w, "no keys", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	healthSrv := &http.Server{Addr: *healthListen, Handler: health, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 4 << 10}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		_ = healthSrv.Shutdown(shutdown)
	}()
	if *healthListen != "" {
		go func() {
			if err := healthSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				log.Error("serving the health check", "error", err)
				os.Exit(1)
			}
		}()
	}
	log.Info("mxwaf challenge service", "version", version.Version, "listen", *listen, "tls", certs != nil)
	var err error
	if certs != nil {
		// Serving needs a certificate source of its own besides the
		// per-handshake configuration.
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: certs.current,
			GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				cfg, _ := certs.current(h)
				return &cfg.Certificates[0], nil
			}}
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	if !errors.Is(err, http.ErrServerClosed) {
		log.Error("serving", "error", err)
		os.Exit(1)
	}
}

// keyRing holds the keys and reloads them when the file changes. A file
// that has become unreadable or wrong keeps the previous keys and says so:
// the gateways read the same file and would refuse new passes anyway.
type keyRing struct {
	path string
	log  *slog.Logger
	mu   sync.RWMutex
	keys []challenge.Key
	raw  []byte
}

func (k *keyRing) load() error {
	data, err := os.ReadFile(k.path)
	if err != nil {
		return err
	}
	k.mu.RLock()
	same := bytes.Equal(data, k.raw)
	k.mu.RUnlock()
	if same {
		return nil
	}
	keys, err := challenge.ParseKeys(data)
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.keys, k.raw = keys, data
	k.mu.Unlock()
	k.log.Info("keys loaded", "current", keys[0].ID, "count", len(keys))
	return nil
}

func (k *keyRing) watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := k.load(); err != nil {
				k.log.Error("reloading the key file; keeping the previous keys, if any", "error", err)
			}
		}
	}
}

func (k *keyRing) current() []challenge.Key {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.keys
}

// lookFile holds the page settings and reads them again when the file
// changes. The ConfigMap is mounted optional and starts empty: no file is no
// setting. One that does not read gives the defaults, as the gateways' block
// page does, said once per change.
type lookFile struct {
	path string
	log  *slog.Logger
	// reloads counts each change of what the file holds, by result:
	// loaded, missing (no file, the defaults) or failed (the defaults).
	reloads *prometheus.CounterVec
	mu      sync.RWMutex
	cur     appearance.Settings
	raw     []byte
	read    bool
	// failed: the last read failed (not its content: a file that does not
	// parse is kept as raw, and is new again only when it changes).
	failed bool
}

func newLookFile(path string, log *slog.Logger, reg prometheus.Registerer) *lookFile {
	l := &lookFile{path: path, log: log, reloads: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mxwaf_challenge_appearance_reloads_total",
		Help: "Times the page settings file was read with something new in it, by result: loaded, missing (no file: the defaults), failed (not valid or not readable: the defaults)."}, []string{"result"})}
	reg.MustRegister(l.reloads)
	for _, r := range []string{"loaded", "missing", "failed"} {
		l.reloads.WithLabelValues(r)
	}
	return l
}

// maxLookFile bounds what is read: the settings are a few short texts.
const maxLookFile = 16 << 10

// load reads the file, whole, every time: the kubelet updates a mounted
// ConfigMap by swapping a symlink, so what decides is the content, never a
// time or an inode. Each change, and each failure, is logged and counted;
// a failure that repeats is logged once until it changes.
func (l *lookFile) load() {
	data, err := readBounded(l.path, maxLookFile)
	missing := errors.Is(err, fs.ErrNotExist)
	if missing {
		data, err = nil, nil
	}
	l.mu.RLock()
	// The same content, or the same failure to read, is nothing new.
	same := l.read && (err == nil && !l.failed && bytes.Equal(data, l.raw) || err != nil && l.failed)
	readErr := err != nil
	l.mu.RUnlock()
	if same {
		return
	}
	var s appearance.Settings
	if err == nil && len(data) > 0 {
		s, err = appearance.Parse(data)
	}
	sum := sha256.Sum256(data)
	switch {
	case err != nil:
		l.count("failed")
		l.log.Error("the page settings cannot be read; the pages show their defaults", "error", err, "bytes", len(data))
		s = appearance.Settings{}
	case missing || len(data) == 0:
		l.count("missing")
		l.log.Info("no page settings; the pages show their defaults")
	default:
		l.count("loaded")
		l.log.Info("page settings loaded", "sha256", hex.EncodeToString(sum[:6]), "siteName", s.SiteName != "", "brandColor", s.BrandColor, "poweredBy", s.ShowPoweredBy())
	}
	l.mu.Lock()
	l.cur, l.raw, l.read, l.failed = s, data, true, readErr
	l.mu.Unlock()
}

func (l *lookFile) count(result string) {
	if l.reloads != nil {
		l.reloads.WithLabelValues(result).Inc()
	}
}

func (l *lookFile) watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.load()
		}
	}
}

func (l *lookFile) current() appearance.Settings {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.cur
}

// readBounded reads at most limit bytes of a file, and fails past them.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

// routes gives the service's paths to h and answers 404 for any other: the
// gateway routes only these here.
func routes(h http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/.mxwaf/challenge", h)
	mux.Handle("/.mxwaf/challenge/", h)
	mux.Handle("/.mxwaf/queue", h)
	return mux
}
