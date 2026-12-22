// Command mxwaf-eventstore takes the gateways' events over mutual TLS and
// keeps them in PostgreSQL (docs/design/events.md, "The event store").
package main

import (
	"context"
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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/net/netutil"

	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/retention"
	"github.com/matrixplusio/mxwaf/controlplane/traffic"
	"github.com/matrixplusio/mxwaf/controlplane/version"
	"github.com/matrixplusio/mxwaf/controlplane/xds"
)

type options struct {
	listen, cert, key, clientCA, dsnFile, metrics, readerRole string
	retentionFile                                             string
	queueEvents, writers, batch, replicas                     int
	queueBytes, maxBytes                                      int64
	retention                                                 time.Duration
	perGateway, maxRate, blockedShare, passesStopAt           float64
	keepDetail, keepAll                                       bool
	traffic                                                   trafficFlags
}

// trafficFlags are the statistics' settings (docs/design/traffic-stats.md,
// section 7), apart from the events': neither takes from the other.
type trafficFlags struct {
	on                                 bool
	minuteRetention, hourRetention     time.Duration
	maxBytes, pendingBytes             int64
	rate, perGateway                   float64
	maxInstances, maxRoutes, maxSeries int
	mmdb                               string
}

func main() {
	var o options
	flag.StringVar(&o.listen, "listen", ":8443", "address of the mutual TLS listener gateways send to")
	flag.StringVar(&o.cert, "cert", "", "server certificate (PEM), taken up again when renewed; required")
	flag.StringVar(&o.key, "key", "", "its key (PEM); required")
	flag.StringVar(&o.clientCA, "client-ca", "", "CA (PEM) of the gateways' client certificates; required. A batch is taken only when its certificate is that of the gateway it claims, the one recorded")
	flag.StringVar(&o.dsnFile, "dsn-file", "", "file holding the database connection string, sslmode=verify-full; required (never a flag: flags show in process listings)")
	flag.StringVar(&o.metrics, "metrics-listen", ":9103", "address of /metrics, /healthz and /readyz, in plain HTTP; they hold counts only")
	flag.StringVar(&o.readerRole, "reader-role", "mxwaf_reader", "database role given read access to the events, except what signals quoted, if it exists; empty for none")
	flag.IntVar(&o.queueEvents, "queue-events", 200000, "events waiting for the database at most; beyond, senders are asked to come back")
	flag.Int64Var(&o.queueBytes, "queue-bytes", 128<<20, "bytes of events waiting at most, the bound on memory")
	flag.IntVar(&o.writers, "writers", 2, "batches written at once")
	flag.IntVar(&o.batch, "batch", 2000, "events in one write at most")
	flag.DurationVar(&o.retention, "retention", 7*24*time.Hour, "how long events are kept, in whole hours from 1h to 8760h; partitions go by the hour, so an event can stay up to about an hour longer")
	flag.StringVar(&o.retentionFile, "retention-file", "", "on a host: the control plane's retention settings file, mode 0600 and of this service's user, read at each round of deletion; a retention set there replaces -retention. While it cannot be read no event is deleted by age")
	flag.Int64Var(&o.maxBytes, "max-bytes", 16<<30, "size of the events at most; once reached, new events are dropped and counted until retention frees room. 0 for no limit, which needs -max-rate. Leave room above it in the volume")
	flag.Float64Var(&o.maxRate, "max-bytes-per-second", 0, "bytes of events per second from all gateways together; beyond, events are dropped and counted. 0 for what fills -max-bytes in -retention")
	flag.Float64Var(&o.perGateway, "per-gateway-bytes-per-second", 0, "bytes of events per second one gateway may send; 0 for half of -max-bytes-per-second")
	flag.Float64Var(&o.blockedShare, "blocked-share", 0.2, "part of each rate only blocked events may use, from 0 to below 1")
	flag.Float64Var(&o.passesStopAt, "passes-stop-at", 0.9, "part of -max-bytes after which passed events are dropped and only blocked ones written, above 0 and up to 1")
	flag.IntVar(&o.replicas, "replicas", 1, "replicas of this process: each takes its part of the rates, which it counts alone")
	flag.BoolVar(&o.keepDetail, "keep-detail", false, "also keep what signals quote from requests (events sent with event_detail full): it may hold credentials, and no API returns it")
	flag.BoolVar(&o.keepAll, "keep-all", false, "also keep ordinary events, where nothing was found about the request; the gateways' sidecars must also have -store-all. For everything, or for longer, Kafka into a store of your own is the way")
	t := &o.traffic
	flag.BoolVar(&t.on, "traffic", false, "take traffic summaries and rates (with the control plane's --traffic-stats); off, they are dropped and counted as off, and the volume need not hold them")
	flag.DurationVar(&t.minuteRetention, "summary-minute-retention", eventstore.DefaultMinuteRetention, "how long traffic summaries are kept by the minute, whole hours from 1h to 72h")
	flag.DurationVar(&t.hourRetention, "summary-hour-retention", eventstore.DefaultHourRetention, "how long traffic summaries are kept by the hour, whole days from 24h to 9600h")
	flag.Int64Var(&t.maxBytes, "summary-max-bytes", 2<<30, "size of the traffic summaries at most, apart from the events'; once reached, the oldest days of hour rows are deleted early down to 90%, and only when minute rows alone fill it are new summaries dropped")
	flag.Float64Var(&t.rate, "summary-bytes-per-second", 1<<20, "bytes of traffic summaries and rates per second from all gateways together; beyond, they are dropped and counted")
	flag.Float64Var(&t.perGateway, "summary-per-gateway-bytes-per-second", 0, "what one gateway may send of it; 0 for half")
	flag.IntVar(&t.maxInstances, "summary-max-instances-per-gateway", 64, "a gateway's instances in one minute at most; the rest are dropped")
	flag.IntVar(&t.maxRoutes, "summary-max-routes-per-gateway", 1024, "a gateway's routes in one minute at most; the rest are folded into its other routes")
	flag.IntVar(&t.maxSeries, "rate-max-series", 2048, "5-second rate series in one slot at most; the rest are folded into their gateway's other routes")
	flag.Int64Var(&t.pendingBytes, "summary-pending-bytes", 16<<20, "bytes of traffic summaries held at most while they wait to be merged in, the bound on their memory; beyond, new summaries are dropped and counted, and one gateway may hold a quarter of it at most")
	flag.StringVar(&t.mmdb, "mmdb", "", "a region database (mmdb) of your own, for where traffic and attackers come from; read with -traffic-stats, whole into memory (at most a tenth of GOMEMLIMIT and 1 GiB), and again when it changes; a regular file, not a link")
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

// logCounts tells what no scrape can: losses while stopping are counted last,
// when nothing will ask for the metrics any more.
func logCounts(log *slog.Logger, reg prometheus.Gatherer) {
	families, err := reg.Gather()
	if err != nil {
		log.Warn("gathering the final counts", "error", err)
		return
	}
	var attrs []any
	for _, f := range families {
		for _, m := range f.GetMetric() {
			if m.GetCounter().GetValue() == 0 {
				continue
			}
			name := f.GetName()
			for _, l := range m.GetLabel() {
				name += "_" + l.GetValue()
			}
			attrs = append(attrs, name, m.GetCounter().GetValue())
		}
	}
	log.Info("final counts", attrs...)
}

func run(log *slog.Logger, o options) error {
	if o.cert == "" || o.key == "" || o.clientCA == "" || o.dsnFile == "" {
		return errors.New("-cert, -key, -client-ca and -dsn-file are required")
	}
	if o.queueEvents < eventstore.MaxBatchEvents || o.queueBytes < eventstore.MaxBatchRowBytes || o.writers < 1 || o.batch < 1 || o.retention < time.Hour || o.retention > eventstore.MaxRetention || o.retention%time.Hour != 0 || o.perGateway < 0 || o.maxBytes < 0 || o.maxRate < 0 || o.replicas < 1 ||
		o.blockedShare < 0 || o.blockedShare >= 1 || o.passesStopAt <= 0 || o.passesStopAt > 1 {
		return errors.New("-queue-events and -queue-bytes must hold a whole batch, -writers, -batch and -replicas must be positive, -retention whole hours from 1 to 8760, -blocked-share from 0 to below 1, and -passes-stop-at above 0 and up to 1")
	}
	t := o.traffic
	if t.minuteRetention < eventstore.MinMinuteRetention || t.minuteRetention > eventstore.MaxMinuteRetention || t.minuteRetention%time.Hour != 0 ||
		t.hourRetention < eventstore.MinHourRetention || t.hourRetention > eventstore.MaxHourRetention || t.hourRetention%(24*time.Hour) != 0 ||
		t.maxBytes <= 0 || t.rate <= 0 || t.perGateway < 0 || t.maxInstances < 1 || t.maxRoutes < 1 || t.maxSeries < 1 || t.pendingBytes < traffic.MaxSummaryBytes {
		return errors.New("-summary-minute-retention is whole hours from 1h to 72h, -summary-hour-retention whole days from 24h to 9600h, -summary-max-bytes, -summary-bytes-per-second and the bounds positive, and -summary-pending-bytes at least 64 KiB")
	}
	if t.perGateway == 0 {
		t.perGateway = t.rate / 2
	}
	t.rate /= float64(o.replicas)
	t.perGateway /= float64(o.replicas)
	if o.retentionFile != "" && (!filepath.IsAbs(o.retentionFile) || filepath.Clean(o.retentionFile) != o.retentionFile) {
		return errors.New("-retention-file is an absolute, clean path")
	}
	if o.maxBytes == 0 && o.maxRate == 0 {
		return errors.New("-max-bytes 0 needs -max-bytes-per-second: nothing else would bound what is written")
	}
	// The rates for a retention: given ones stay, a default one fills
	// -max-bytes in the retention in effect, which a host's settings file
	// can change while the store runs.
	rates := func(keep time.Duration) (total, perGateway float64) {
		total, perGateway = o.maxRate, o.perGateway
		if total == 0 {
			total = eventstore.DefaultRate(o.maxBytes, keep)
		}
		if perGateway == 0 {
			perGateway = total / 2
		}
		return total / float64(o.replicas), perGateway / float64(o.replicas)
	}
	tlsConfig, err := xds.TLSConfig(o.cert, o.key, o.clientCA)
	if err != nil {
		return err
	}
	dsn, err := os.ReadFile(o.dsnFile)
	if err != nil {
		return fmt.Errorf("reading the connection string: %w", err)
	}
	cfg, err := eventstore.CheckDSN(strings.TrimSpace(string(dsn)))
	if err != nil {
		return err
	}
	signalled, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reg := prometheus.NewRegistry()
	metrics := eventstore.NewMetrics(reg)
	var regions *traffic.MMDB
	if t.on && t.mmdb != "" {
		regions = traffic.NewMMDB(t.mmdb)
	} else if t.mmdb != "" {
		log.Warn("-mmdb is read only with -traffic-stats; regions stay unknown")
	}
	var store atomic.Pointer[eventstore.Store]
	reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "mxwaf_eventstore_queued", Help: "Events waiting for the database."},
		func() float64 {
			if st := store.Load(); st != nil {
				return float64(st.Queued())
			}
			return 0
		}))
	// Up before the database: it starts in the same install and may take long,
	// which is no reason for the liveness probe to kill this process, and the
	// metrics have to say so in the meantime.
	ops := http.NewServeMux()
	ops.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	ops.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	ops.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		st := store.Load()
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if st == nil || st.Ping(ctx) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	opsSrv := &http.Server{Addr: o.metrics, Handler: ops, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10}
	go func() {
		if err := opsSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			log.Error("serving metrics", "error", err)
		}
	}()
	defer opsSrv.Close()
	// Read apart from the start, as the database is: a slow or odd file is no
	// reason for the liveness probe to kill this process.
	if regions != nil {
		go watchRegions(signalled, regions, store.Load, metrics, log)
	}

	var trafficOptions *eventstore.TrafficOptions
	if t.on {
		trafficOptions = &eventstore.TrafficOptions{MinuteRetention: t.minuteRetention, HourRetention: t.hourRetention, MaxBytes: t.maxBytes,
			MaxInstances: t.maxInstances, MaxRoutes: t.maxRoutes, MaxSeries: t.maxSeries, PendingBytes: t.pendingBytes,
			Resolver: traffic.NoResolver{}, EventRetention: o.retention}
		if regions != nil {
			trafficOptions.Resolver = regions
		}
	}
	// The status row's key: the pod's name. Without one, a name of this
	// process alone, so that two replicas never write the same row.
	replica, err := os.Hostname()
	if err != nil || replica == "" {
		replica = fmt.Sprintf("pid-%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	ships := eventstore.NewShips(reg)
	var retentionNow func() (time.Duration, bool)
	if o.retentionFile != "" {
		src := &retention.Source{Path: o.retentionFile, Warn: func(err error) {
			log.Warn("the retention settings cannot be read; no event is deleted by age until they can", "error", err)
		}}
		retentionNow = func() (time.Duration, bool) {
			set, ok := src.Read()
			if !ok {
				return -1, false
			}
			return set.Events()
		}
	}
	keep := o.retention
	if retentionNow != nil {
		if d, set := retentionNow(); set {
			keep = d
		}
	}
	// What the traffic API bounds queries by, from the start: written as
	// the store opens, before its first round (review L-B).
	if trafficOptions != nil {
		trafficOptions.EventRetention = keep
	}
	total, perGateway := rates(keep)
	// What the start log shows; total and perGateway are the maintenance
	// loop's after this.
	startTotal, startPerGateway := total, perGateway
	ingest := &eventstore.Ingest{Metrics: metrics, Log: log, KeepDetail: o.keepDetail, KeepAll: o.keepAll, PerGateway: perGateway, BlockedShare: o.blockedShare, Total: eventstore.NewBudget(total, o.blockedShare),
		SummaryPerGateway: t.perGateway, SummaryTotal: eventstore.NewBudget(t.rate, 0), Ships: ships}
	var onRetention func(time.Duration)
	if o.maxRate == 0 || o.perGateway == 0 {
		// Maintenance runs from more than one loop.
		var mu sync.Mutex
		onRetention = func(keep time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			if now, per := rates(keep); now != total || per != perGateway {
				ingest.SetRates(now, per)
				log.Info("event rates follow the retention", "retention", keep, "bytesPerSecond", now, "perGatewayBytesPerSecond", per)
				total, perGateway = now, per
			}
		}
	}
	var st *eventstore.Store
	for {
		open, cancel := context.WithTimeout(signalled, 30*time.Second)
		st, err = eventstore.Open(open, cfg.Copy(), eventstore.Options{QueueEvents: o.queueEvents, QueueBytes: o.queueBytes, BatchSize: o.batch,
			FlushEvery: 200 * time.Millisecond, Writers: o.writers, Retention: o.retention, RetentionNow: retentionNow, OnRetention: onRetention, MaxBytes: o.maxBytes, PassesStopAt: o.passesStopAt, MaintainTick: time.Minute, ReaderRole: o.readerRole,
			Traffic: trafficOptions, Status: reg, Replica: replica, Ships: ships}, metrics, log)
		cancel()
		if err == nil {
			break
		}
		if signalled.Err() != nil {
			return nil
		}
		log.Warn("the database is not ready", "error", err)
		select {
		case <-time.After(5 * time.Second):
		case <-signalled.Done():
			return nil
		}
	}
	defer st.Close()
	store.Store(st)

	writeCtx, stopWriting := context.WithCancel(context.Background())
	defer stopWriting()
	done := make(chan struct{})
	go func() {
		defer close(done)
		st.Run(writeCtx)
	}()

	ingest.Store = st
	srv := &http.Server{Handler: ingest,
		TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 8 << 10,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	lis, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	lis = netutil.LimitListener(lis, 4096)
	log.Info("mxwaf eventstore", "version", version.Version, "listen", o.listen, "retention", o.retention, "maxBytes", o.maxBytes, "bytesPerSecond", startTotal, "perGatewayBytesPerSecond", startPerGateway, "keepDetail", o.keepDetail)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ServeTLS(lis, "", "") }()
	select {
	case err = <-serveErr:
	case <-signalled.Done():
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err = srv.Shutdown(shut)
	}
	stopWriting()
	<-done
	logCounts(log, reg)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
