package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"github.com/jackc/pgx/v5/pgxpool"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/accesslog"
	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
	"github.com/matrixplusio/mxwaf/controlplane/geoip"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/loginsec"
	"github.com/matrixplusio/mxwaf/controlplane/mgmtapi"
	"github.com/matrixplusio/mxwaf/controlplane/retention"
)

// hostFlags are what a Linux host adds to file mode (docs/design/host.md):
// the configuration file written through the API, the UI's accounts in
// PostgreSQL, the audit log and event queries.
type hostFlags struct {
	historyDir, uploadDir                string
	configPath                           string // -config, set by main
	accountDSN, adminPassword, stateFile string
	eventStoreDSN                        string
	auditRetention                       time.Duration
	// loginSecurityFile keeps the sign-in rules; totpKeyFile the key
	// two-step secrets are sealed with.
	loginSecurityFile, totpKeyFile string

	alerting                                                  bool
	alertingFile, alertingHosts, alertingCIDRs, alertingProxy string
	alertingCA, alertingConsole                               string
	appearanceFile                                            string
	retentionFile                                             string
	// trafficFile keeps the statistics' switch, trafficKeyFile their hash
	// key; geoipDir the region database (hostdata.go).
	trafficFile, trafficKeyFile, geoipDir string
	// traffic keeps the switch in trafficFile, trafficBlocked why it has no
	// effect; set by main.
	traffic        *mgmtapi.KubeTrafficSwitch
	trafficBlocked string
	// look keeps the block page's look in appearanceFile; set by main.
	look *mgmtapi.KubeAppearance
	// xdsCert is the xDS service's certificate, watched for its expiry
	// with the API's.
	xdsCert string
	// accessLogDir keeps the gateways' access log, empty none;
	// accessLogFile what it keeps beyond its fixed fields.
	accessLogDir, accessLogFile string
	// accessLog is set by main when the access log is kept.
	accessLog *accesslog.Log
}

func (h *hostFlags) register() {
	flag.StringVar(&h.historyDir, "config-history-dir", "", "with -api-bind-address: a directory of the control plane's own where each file the API replaces is kept; with it, accounts may edit the configuration file through the API (the /host paths)")
	flag.StringVar(&h.uploadDir, "upload-dir", "", "with -config-history-dir: a directory of the control plane's own for certificates, keys and CA files uploaded through the API; a file written through the API may name paths in it, besides those the file in effect names")
	flag.StringVar(&h.accountDSN, "ui-account-dsn-file", "", "with -ui-dir: file holding the connection string of the UI's account database (a unix socket on this host, or sslmode=verify-full); without it the UI's one account signs in with the API's token")
	flag.StringVar(&h.adminPassword, "ui-admin-password-file", "", "with -ui-account-dsn-file: file holding the first administrator's password, used only while there is no account; it must be changed at the first sign-in")
	flag.StringVar(&h.stateFile, "ui-state-file", "", "with -ui-account-dsn-file: a file of the control plane's own recording that the UI's accounts were made, so that an emptied account table does not get a new first administrator; required with it")
	flag.StringVar(&h.loginSecurityFile, "login-security-file", "", "with -ui-account-dsn-file: a file of the control plane's own, mode 0600, keeping the sign-in rules (session lifetimes, sessions per account, the lock after failures, the limit per source, the shortest password, two-step verification for every account), written through the API by administrator accounts and read again every 10s; made at the first write. Empty keeps the built-in rules")
	flag.StringVar(&h.totpKeyFile, "totp-key-file", "", "with -ui-account-dsn-file: file holding the key, 32 bytes in base64, that two-step verification secrets are sealed with (install.sh makes it); read once at start. Empty, or a file that does not read, leaves two-step verification unavailable: accounts using it cannot sign in, the others sign in with their password")
	flag.StringVar(&h.eventStoreDSN, "event-store-dsn-file", "", "with -api-bind-address: file holding the read-only connection string of the event store's database; empty serves no event queries")
	flag.BoolVar(&h.alerting, "alerting", false, "send alerts to the channels set under /settings/alerting; off, the settings may still be read and written. Needs -alerting-file")
	flag.StringVar(&h.alertingFile, "alerting-file", "", "with -config-history-dir: a file of the control plane's own, mode 0600, keeping the alerting settings and the channels' URLs, keys and passwords, written through the API by administrator accounts; made at the first write")
	flag.StringVar(&h.alertingHosts, "alerting-allowed-hosts", "", "comma-separated hosts (host[:port], or *.domain[:port]; port 443 when none) alerts may be sent to, mail servers included (give their port, 465 or 587); empty allows none. Names only, never addresses")
	flag.StringVar(&h.alertingCIDRs, "alerting-allowed-cidrs", "", "comma-separated private address ranges an alert destination may resolve to (an alert gateway of your own); public addresses need none. Loopback, link-local, cloud metadata and multicast are never allowed")
	flag.StringVar(&h.alertingProxy, "alerting-proxy", "", "http(s)://host:port of an HTTPS proxy webhooks go through; empty connects directly. The environment's proxy variables are not read. Its address must be public or within -alerting-allowed-cidrs")
	flag.StringVar(&h.alertingCA, "alerting-ca-file", "", "a PEM file of CA certificates alert destinations are also checked against (an alert gateway with a private CA); the system's roots are kept")
	flag.StringVar(&h.alertingConsole, "alerting-console-url", "", "https URL of the console, linked from alert messages; empty links none")
	flag.StringVar(&h.appearanceFile, "appearance-file", "", "with -config-history-dir: a file of the control plane's own, mode 0600, keeping the block page's look (title, description, colour, site name, footer line), written through the API by administrator accounts; made at the first write. Missing or not valid, the page keeps its defaults")
	flag.StringVar(&h.retentionFile, "retention-file", "", "with -config-history-dir: a file of the control plane's own, mode 0600, keeping how long events and the audit records' copy are kept, written through the API by administrator accounts and read at each round of deletion by this service and the event store (its -retention-file); made at the first write. A retention set there replaces -audit-retention; while the file cannot be read, nothing is deleted by age")
	flag.StringVar(&h.trafficFile, "traffic-file", "", "with -config-history-dir: a file of the control plane's own, mode 0600, keeping whether the gateways keep traffic statistics, written through the API by administrator accounts and read again at each check; made at the first write. Missing or not readable, the statistics are off")
	flag.StringVar(&h.trafficKeyFile, "traffic-key-file", "", "with -traffic-file: file holding the traffic statistics' hash key, 16 bytes in base64 or raw (install.sh makes it), mode 0600 and owned by this user; read once at start. Empty, or a file that does not read, leaves the statistics off whatever the switch says")
	flag.StringVar(&h.geoipDir, "geoip-dir", "", "with -config-history-dir: a directory of the control plane's own holding the region database (current.mmdb) the event store places addresses with, replaced through the API by administrator accounts (downloaded from DB-IP or uploaded); empty serves no /settings/geoip")
	flag.StringVar(&h.accessLogDir, "access-log-dir", "", "a directory of the control plane's own, made 0700 if missing, where the gateways' access log is kept (a host passes "+accesslog.DefaultDir+"): they send every HTTP request's entry over their xDS connection, chosen fields only (-access-log-file), in hourly files bounded by -retention-file's access log settings (a week, and 4 GiB to protect the disk, by default). Empty, the default, keeps none and the gateways send none; given and not usable, the log stays off and an error is logged")
	flag.StringVar(&h.accessLogFile, "access-log-file", "", "with -access-log-dir and -config-history-dir: a file of the control plane's own, mode 0600, keeping what the access log keeps beyond its fixed fields (request headers logged, the query string's mode, parameter names redacted), written through the API by administrator accounts and read again at each check; made at the first write. Missing, the query string is kept with credential-like values redacted and no header; not readable, neither query string nor header. Ignored, with a warning, without -access-log-dir")
	flag.DurationVar(&h.auditRetention, "audit-retention", mgmtapi.DefaultAuditRetention, "with -ui-account-dsn-file: how long the copy of the audit records in the account database is kept, from 24h to 87600h; standard error keeps its own")
}

func (h hostFlags) check(api apiFlags) error {
	if h.uploadDir != "" && h.historyDir == "" {
		return errors.New("-upload-dir needs -config-history-dir")
	}
	if h.historyDir != "" && api.addr == "" {
		return errors.New("-config-history-dir needs -api-bind-address")
	}
	if h.accountDSN != "" && (api.uiDir == "" || h.stateFile == "") {
		return errors.New("-ui-account-dsn-file needs -ui-dir and -ui-state-file")
	}
	if h.accountDSN == "" && (h.adminPassword != "" || h.stateFile != "") {
		return errors.New("-ui-admin-password-file and -ui-state-file need -ui-account-dsn-file")
	}
	if h.accountDSN == "" && (h.loginSecurityFile != "" || h.totpKeyFile != "") {
		return errors.New("-login-security-file and -totp-key-file need -ui-account-dsn-file")
	}
	if h.loginSecurityFile != "" && (!filepath.IsAbs(h.loginSecurityFile) || filepath.Clean(h.loginSecurityFile) != h.loginSecurityFile) {
		return errors.New("-login-security-file is an absolute, clean path")
	}
	if h.alerting && h.alertingFile == "" {
		return errors.New("-alerting needs -alerting-file")
	}
	if h.alertingFile != "" && h.historyDir == "" {
		return errors.New("-alerting-file needs -config-history-dir")
	}
	if h.alertingFile != "" && (!filepath.IsAbs(h.alertingFile) || filepath.Clean(h.alertingFile) != h.alertingFile) {
		return errors.New("-alerting-file is an absolute, clean path")
	}
	if h.appearanceFile != "" && h.historyDir == "" {
		return errors.New("-appearance-file needs -config-history-dir")
	}
	if h.appearanceFile != "" && (!filepath.IsAbs(h.appearanceFile) || filepath.Clean(h.appearanceFile) != h.appearanceFile) {
		return errors.New("-appearance-file is an absolute, clean path")
	}
	if h.retentionFile != "" && h.historyDir == "" {
		return errors.New("-retention-file needs -config-history-dir")
	}
	if h.retentionFile != "" && (!filepath.IsAbs(h.retentionFile) || filepath.Clean(h.retentionFile) != h.retentionFile) {
		return errors.New("-retention-file is an absolute, clean path")
	}
	if h.accessLogDir != "" && (!filepath.IsAbs(h.accessLogDir) || filepath.Clean(h.accessLogDir) != h.accessLogDir) {
		return errors.New("-access-log-dir is an absolute, clean path")
	}
	// Without -access-log-dir the file is ignored (openAccessLog warns):
	// a host that turned the log off with an empty -access-log-dir in its
	// extra flags keeps starting when the unit names the file.
	if h.accessLogFile != "" && h.accessLogDir != "" && h.historyDir == "" {
		return errors.New("-access-log-file needs -config-history-dir")
	}
	if h.accessLogFile != "" && (!filepath.IsAbs(h.accessLogFile) || filepath.Clean(h.accessLogFile) != h.accessLogFile) {
		return errors.New("-access-log-file is an absolute, clean path")
	}
	if err := h.checkHostData(); err != nil {
		return err
	}
	if h.eventStoreDSN != "" && api.addr == "" {
		return errors.New("-event-store-dsn-file needs -api-bind-address")
	}
	if h.auditRetention < 24*time.Hour || h.auditRetention > 87600*time.Hour {
		return errors.New("-audit-retention is from 24h to 87600h")
	}
	for _, d := range []string{h.historyDir, h.uploadDir} {
		if d == "" {
			continue
		}
		if err := ownDir(d); err != nil {
			return err
		}
	}
	// What is in the upload directory may be named by a file written
	// through the API: the configuration and alerting files are not to be
	// among it (review L-7).
	// The settings files likewise; and no two of them may be one file, each
	// being rewritten whole under its own lock (review L-3).
	files := []string{h.configPath, h.alertingFile, h.appearanceFile, h.retentionFile, h.loginSecurityFile, h.totpKeyFile, h.trafficFile, h.trafficKeyFile, h.accessLogFile}
	for i, f := range files {
		if f == "" {
			continue
		}
		if h.uploadDir != "" && under(h.uploadDir, f) {
			return fmt.Errorf("-upload-dir holds %s: give it a directory of its own", f)
		}
		for _, g := range files[:i] {
			if g != "" && filepath.Clean(g) == filepath.Clean(f) {
				return fmt.Errorf("%s is given for two settings: each needs a file of its own", f)
			}
		}
	}
	return nil
}

// under reports whether file is in dir or below it.
func under(dir, file string) bool {
	d, err1 := filepath.Abs(dir)
	f, err2 := filepath.Abs(file)
	if err1 != nil || err2 != nil {
		return true
	}
	rel, err := filepath.Rel(d, f)
	return err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// ownDir wants a directory of this user's, which nobody else may write:
// what is kept there is written back into the configuration.
func ownDir(d string) error {
	if !filepath.IsAbs(d) || filepath.Clean(d) != d {
		return fmt.Errorf("%s: an absolute, clean path", d)
	}
	fi, err := os.Lstat(d)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", d)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by others than its owner", d)
	}
	if uid, ok := ownerOf(fi); ok && uid != os.Geteuid() {
		return fmt.Errorf("%s is not owned by this user", d)
	}
	return nil
}

// readDSN reads a connection string from a file, as eventstore checks it.
func readDSN(file, what string) (*pgxpool.Config, error) {
	dsn, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading %s's connection string: %w", what, err)
	}
	cfg, err := eventstore.CheckDSN(strings.TrimSpace(string(dsn)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return cfg, nil
}

func firstPassword(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("reading the first administrator's password: %w", err)
	}
	p := strings.TrimRight(string(b), "\r\n")
	weak, err := accounts.CheckFirstPassword(p)
	if err != nil {
		return "", fmt.Errorf("the first administrator's password: %w", err)
	}
	if weak {
		fmt.Fprintln(os.Stderr, "warning: the first administrator's password does not pass the password rules; it is used, and must be changed at the first sign-in, where the rules apply")
	}
	return p, nil
}

// stateMarker records in a file, outside the account database, that the
// UI's accounts were made: whoever reaches the database cannot empty the
// account table to get a new first administrator.
type stateMarker struct{ path string }

func (m stateMarker) initialised() (bool, error) {
	_, err := os.Lstat(m.path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	}
	return false, err
}

func (m stateMarker) mark() error {
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// openAccounts connects to the account database, creates the first
// administrator while there is no account, and hands the store over; until
// then it tries again, with a growing pause: the database may come up after
// the control plane, which must serve the proxies meanwhile.
func openAccounts(ctx context.Context, log logr.Logger, cfg *pgxpool.Config, password string, mark stateMarker, to *accounts.Deferred, audit *mgmtapi.AuditLog, setup func(*accounts.PG)) {
	wait := 2 * time.Second
	for {
		pg, err := tryAccounts(ctx, log, cfg.Copy(), password, mark)
		if err == nil {
			setup(pg)
			to.Set(pg)
			audit.SetDB(pg)
			log.Info("the account database is reached; the UI can be signed into")
			return
		}
		log.Error(err, "the account database is not usable yet; nobody can sign into the UI", "retry", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, time.Minute)
	}
}

func tryAccounts(ctx context.Context, log logr.Logger, cfg *pgxpool.Config, password string, mark stateMarker) (*accounts.PG, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	initialised, err := mark.initialised()
	if err != nil {
		return nil, err
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if password != "" {
		made, err := pg.Bootstrap(ctx, password, initialised)
		switch {
		case errors.Is(err, accounts.ErrEmptied):
			log.Error(err, "nobody can sign into the UI; once the cause is known, remove the state file and restart to make the first administrator again", "file", mark.path)
			return pg, nil
		case err != nil:
			pg.Close()
			return nil, fmt.Errorf("creating the first administrator: %w", err)
		case made:
			log.Info("created the first administrator, admin; its password is in the file given, and must be changed at the first sign-in")
		}
	}
	if !initialised {
		has, err := pg.HasAccounts(ctx)
		if err == nil && has {
			err = mark.mark()
		}
		if err != nil {
			pg.Close()
			return nil, err
		}
	}
	return pg, nil
}

func ownerOf(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// accountsCommand runs mxwaf-controlplane-file accounts ..., on the host,
// as root or the control plane's user: who may read the connection string
// may run it.
func accountsCommand(args []string, stdin io.Reader, out io.Writer) int {
	fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
	fs.SetOutput(out)
	dsnFile := fs.String("dsn-file", "/etc/mxwaf/db/ui.dsn", "the account database's connection string, as install.sh writes it")
	passwordFile := fs.String("password-file", "", "reset-password: read the new password from this file instead of standard input, ")
	fs.Usage = func() {
		fmt.Fprintln(out, `usage: mxwaf-controlplane-file accounts [-dsn-file FILE] unlock NAME
       mxwaf-controlplane-file accounts [-dsn-file FILE] [-password-file FILE] reset-password NAME
         (the new password on standard input, or in the file)
       mxwaf-controlplane-file accounts [-dsn-file FILE] reset-totp NAME

unlock ends every lock on the account and its failures; reset-password also
sets a password that must be changed at the next sign-in, and ends the
account's sessions; reset-totp turns the account's two-step verification
off, its recovery codes with it, and ends its sessions.`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 || !accounts.ValidName(fs.Arg(1)) || (fs.Arg(0) != "unlock" && fs.Arg(0) != "reset-password" && fs.Arg(0) != "reset-totp") {
		fs.Usage()
		return 2
	}
	dsn, err := os.ReadFile(*dsnFile)
	if err != nil {
		fmt.Fprintln(out, "reading the connection string:", err)
		return 1
	}
	cfg, err := eventstore.CheckDSN(strings.TrimSpace(string(dsn)))
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	defer pg.Close()
	name := fs.Arg(1)
	switch fs.Arg(0) {
	case "unlock":
		err = pg.Unlock(ctx, name)
	case "reset-totp":
		err = pg.ResetTOTP(ctx, name)
	default:
		from := stdin
		if *passwordFile != "" {
			f, ferr := os.Open(*passwordFile)
			if ferr != nil {
				fmt.Fprintln(out, "reading the password:", ferr)
				return 1
			}
			defer f.Close()
			from = f
		}
		var b []byte
		b, err = io.ReadAll(io.LimitReader(from, accounts.MaxPassword+2))
		if err == nil {
			err = pg.ResetPassword(ctx, name, strings.TrimRight(string(b), "\r\n"))
		}
	}
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	fmt.Fprintf(out, "%s: done for %s\n", fs.Arg(0), name)
	return 0
}

// setupAlerting makes, on a host, what the API serves alerting from and the
// notifier, which it starts when -alerting is on: the Kubernetes edition's
// (docs/design/alerting.md), with its settings in -alerting-file and, for
// sources, the control plane's metrics, the gateways of the file in effect
// and the certificates it names.
// lookStore is the store of the block page's look, nil without
// -appearance-file. The Kubernetes edition's store over one object kept in
// the file, so that versions and checks are the same.
func (h hostFlags) lookStore() *mgmtapi.KubeAppearance {
	if h.appearanceFile == "" {
		return nil
	}
	objects := &alerting.FileObjects{Path: h.appearanceFile, Namespace: fileconfig.Namespace, ConfigMap: "appearance", Secret: "appearance"}
	return &mgmtapi.KubeAppearance{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "appearance"}
}

// retentionStore is the store of the retentions, nil without
// -retention-file; the same object format the event store reads.
func (h hostFlags) retentionStore() *mgmtapi.KubeRetention {
	if h.retentionFile == "" {
		return nil
	}
	objects := &alerting.FileObjects{Path: h.retentionFile, Namespace: fileconfig.Namespace, ConfigMap: "retention", Secret: "retention"}
	return &mgmtapi.KubeRetention{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "retention"}
}

// auditRetention reads the audit copy's retention from the file at each
// round: negative and false when it cannot be read.
func auditRetentionSource(log *slog.Logger, path string) func() (time.Duration, bool) {
	src := &retention.Source{Path: path, Warn: func(err error) {
		log.Warn("the retention settings cannot be read; no audit record is deleted by age until they can", "error", err)
	}}
	return func() (time.Duration, bool) {
		set, ok := src.Read()
		if !ok {
			return -1, false
		}
		return set.Audit()
	}
}

// openAccessLog makes the access log, nil without -access-log-dir. It is
// off unless asked for, so that file mode run elsewhere than on a host never
// keeps one unseen (review L-4). A directory that cannot be used leaves the
// log off with an error, never the control plane down: the gateways take
// their configuration from it, and a log must not cost the site (review M-A).
func (h hostFlags) openAccessLog(log *slog.Logger) (*accesslog.Log, error) {
	if h.accessLogDir == "" {
		if h.accessLogFile != "" {
			log.Warn("-access-log-file is ignored without -access-log-dir: the access log is off", "file", h.accessLogFile)
		}
		return nil, nil
	}
	cfg := accesslog.Config{Dir: h.accessLogDir, Log: log.With("component", "access-log")}
	if h.geoipDir != "" {
		cfg.RegionFile = filepath.Join(h.geoipDir, geoip.DBFile)
	}
	if h.retentionFile != "" {
		src := &retention.Source{Path: h.retentionFile, Warn: func(err error) {
			log.Warn("the retention settings cannot be read; no access log file is deleted until they can", "error", err)
		}}
		cfg.Settings = src.Read
	}
	l, err := accesslog.New(cfg)
	if err != nil {
		log.Error("the access log is off: its directory cannot be used", "dir", h.accessLogDir, "error", err)
		return nil, nil
	}
	return l, nil
}

// accessLogSettingsStore is the store of the access log settings, nil
// without -access-log-file.
func (h hostFlags) accessLogSettingsStore() *mgmtapi.KubeAccessLogSettings {
	if h.accessLogFile == "" {
		return nil
	}
	objects := &alerting.FileObjects{Path: h.accessLogFile, Namespace: fileconfig.Namespace, ConfigMap: "access-log"}
	return &mgmtapi.KubeAccessLogSettings{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "access-log"}
}

// accessLogSettingsReader gives the runner, at each check, the headers the
// gateways send with their entries, and puts the settings in effect in the
// log. Settings that do not read keep the least: no header and no query
// string, at start as later, since what was chosen before is not known
// after a restart; a file broken by hand must not show more than before.
func accessLogSettingsReader(log *slog.Logger, store *mgmtapi.KubeAccessLogSettings, l *accesslog.Log) func() []string {
	var last string
	return func() []string {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s, _, err := store.Get(ctx)
		msg := ""
		switch {
		case errors.Is(err, mgmtapi.ErrSettingsMissing):
			s = accesslog.Settings{}
		case err != nil:
			msg = err.Error()
			s = accesslog.Unreadable
		}
		if msg != last {
			if msg != "" {
				log.Warn("the access log settings cannot be read; no header and no query string are logged", "error", msg)
			}
			last = msg
		}
		l.SetSettings(s)
		return s.Headers
	}
}

// lookReader gives the runner the look at each check: none, the defaults,
// when it cannot be read, said in the log once per distinct failure.
func lookReader(log *slog.Logger, store *mgmtapi.KubeAppearance) func() appearance.Settings {
	var last string
	return func() appearance.Settings {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s, _, err := store.Get(ctx)
		msg := ""
		if err != nil {
			msg = err.Error()
			s = appearance.Settings{}
		}
		if msg != last {
			if msg != "" {
				log.Warn("the block page look cannot be read; the page keeps its defaults", "error", msg)
			}
			last = msg
		}
		return s
	}
}

func (h hostFlags) setupAlerting(ctx context.Context, l logr.Logger, runner *filemode.Runner, certs *alerting.CertificateSource) (*mgmtapi.Alerting, error) {
	if h.alertingFile == "" {
		return nil, nil
	}
	hosts, err := kube.ParseHostAllowlist(h.alertingHosts)
	if err != nil {
		return nil, fmt.Errorf("-alerting-allowed-hosts: %w", err)
	}
	cidrs, err := alerting.ParseAllowed(h.alertingCIDRs)
	if err != nil {
		return nil, fmt.Errorf("-alerting-allowed-cidrs: %w", err)
	}
	proxy, err := alerting.ParseProxy(h.alertingProxy)
	if err != nil {
		return nil, err
	}
	if h.alertingConsole != "" {
		u, err := url.Parse(h.alertingConsole)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(h.alertingConsole) > 512 {
			return nil, errors.New("-alerting-console-url is an https URL")
		}
	}
	guard := &alerting.Guard{Hosts: hosts, Allowed: cidrs, Proxy: proxy}
	if h.alertingCA != "" {
		if guard.Roots, err = alerting.LoadRoots(h.alertingCA); err != nil {
			return nil, fmt.Errorf("-alerting-ca-file: %w", err)
		}
	}
	// The Store's two objects, kept in the file; the names are only what
	// the Store asks the file for.
	objects := &alerting.FileObjects{Path: h.alertingFile, Namespace: fileconfig.Namespace, ConfigMap: "alerting", Secret: "alerting"}
	store := &alerting.Store{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, ConfigMap: "alerting", Secret: "alerting"}
	n := &alerting.Notifier{
		Config: store, Guard: guard, Console: h.alertingConsole, Log: l.WithName("alerting"),
		Sources: []alerting.Source{
			&alerting.GatewaySource{Gatherer: crmetrics.Registry, Expected: func() []string {
				applied, _ := runner.Effect()
				out := make([]string, 0, len(applied))
				for _, a := range applied {
					out = append(out, a.Gateway.Model.Name)
				}
				return out
			}},
			certs,
		},
	}
	if h.alerting {
		go func() {
			if err := n.Start(ctx); err != nil {
				l.Error(err, "alerting stopped")
			}
		}()
	}
	// One control plane per host: it is the one sending.
	return &mgmtapi.Alerting{Store: store, Cached: store, Guard: guard, Notifier: n, Enabled: h.alerting, Sending: func() bool { return h.alerting }}, nil
}

// certificateSource reads the expiry of the control plane's own
// certificates and of those the file in effect names.
func certificateSource(apiCert, xdsCert string, runner *filemode.Runner) *alerting.CertificateSource {
	own := map[string]string{}
	if apiCert != "" {
		own["management API"] = apiCert
	}
	if xdsCert != "" {
		own["xDS"] = xdsCert
	}
	return &alerting.CertificateSource{Files: own, Listed: func() []alerting.ListedCertificate {
		applied, _ := runner.Effect()
		var out []alerting.ListedCertificate
		for _, a := range applied {
			gw := fileconfig.Namespace + "/" + a.Gateway.Model.Name
			for _, sec := range a.Gateway.Model.Secrets {
				// In effect the certificate is held, read when applied; the
				// file it came from is not named any more (it showed as "missing").
				out = append(out, alerting.ListedCertificate{Gateway: gw, Namespace: fileconfig.Namespace, Name: sec.Name, Path: sec.CertFile, PEM: sec.CertPEM})
			}
		}
		return out
	}}
}

// loadTOTPKey reads the two-step verification key, if one is named, and
// says why there is none otherwise: without it two-step verification is
// unavailable, and nothing else stops.
func loadTOTPKey(path, flagName string) (*accounts.TOTPKey, string) {
	if path == "" {
		return nil, "no two-step verification key is configured (" + flagName + ")"
	}
	k, err := accounts.LoadTOTPKey(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "two-step verification is unavailable:", err)
		return nil, "the two-step verification key file does not read: see the control plane's log"
	}
	return k, ""
}

// loginSecurityStore keeps, on a host, the sign-in rules in a file of the
// control plane's own, through the Kubernetes edition's Store.
func loginSecurityStore(path string) *loginsec.Store {
	objects := &alerting.FileObjects{Path: path, Namespace: fileconfig.Namespace, ConfigMap: "login-security"}
	return &loginsec.Store{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "login-security"}
}

// loginSecurityCommand runs mxwaf-controlplane-file login-security ..., on
// the host, as the control plane's user: the way out when two-step
// verification is required for every account and cannot be checked.
func loginSecurityCommand(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("login-security", flag.ContinueOnError)
	fs.SetOutput(out)
	file := fs.String("file", "/etc/mxwaf/login-security.json", "the sign-in rules' file, as -login-security-file names it")
	fs.Usage = func() {
		fmt.Fprintln(out, `usage: mxwaf-controlplane-file login-security [-file FILE] require-totp-off

require-totp-off stops requiring two-step verification of every account,
the other rules kept, recorded in the rules' history; the control plane
takes it up within 10s. Run it as the control plane's user (sudo -u mxwaf).`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || fs.Arg(0) != "require-totp-off" {
		fs.Usage()
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st := loginSecurityStore(*file)
	before, version, err := st.Get(ctx)
	if err != nil {
		// Not overwritten: what else it held is not known. The control
		// plane then keeps the built-in rules, which do not require it,
		// once restarted.
		fmt.Fprintln(out, err, "- fix or remove the file, then restart mxwaf-controlplane")
		return 1
	}
	if !before.RequireTOTP {
		fmt.Fprintln(out, "require-totp-off: two-step verification is not required; nothing changed")
		return 0
	}
	after := before
	after.RequireTOTP = false
	rev := loginsec.Revision{Time: time.Now().UTC().Truncate(time.Second), By: "command line (login-security require-totp-off)", Before: before, After: after,
		Relaxations: loginsec.Relaxations(before.Limits(), after.Limits()), Reason: "turned off from the command line"}
	if _, err := st.Put(ctx, after, version, rev); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	fmt.Fprintln(out, "require-totp-off: done")
	return 0
}
