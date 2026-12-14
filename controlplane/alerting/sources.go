package alerting

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// Gateways lists the Gateways of the classes a controller serves.
func Gateways(ctx context.Context, rd client.Reader, controllerName string) ([]gatewayv1.Gateway, error) {
	var classes gatewayv1.GatewayClassList
	if err := rd.List(ctx, &classes); err != nil {
		return nil, err
	}
	served := map[string]bool{}
	for _, c := range classes.Items {
		if string(c.Spec.ControllerName) == controllerName {
			served[c.Name] = true
		}
	}
	var gws gatewayv1.GatewayList
	if err := rd.List(ctx, &gws); err != nil {
		return nil, err
	}
	var out []gatewayv1.Gateway
	for _, g := range gws.Items {
		if served[string(g.Spec.GatewayClassName)] {
			out = append(out, g)
		}
	}
	return out, nil
}

// GatewaySource finds gateways in trouble, as the Prometheus rules would
// from the same metrics (deploy/helm/mxwaf/templates/alerts.yaml), and
// Gateways not Programmed.
type GatewaySource struct {
	Reader         client.Reader
	ControllerName string
	// PlatformNamespace is the control plane's: its gateways' alerts are the
	// platform's (review M-1).
	PlatformNamespace string
	// Gatherer is the control plane's own metrics (metrics.Registry).
	Gatherer prometheus.Gatherer

	mu      sync.Mutex
	samples map[string][]sample
}

type sample struct {
	at    time.Time
	value float64
}

// counterWindow is how far back a counter's increase is looked at.
const counterWindow = 5 * time.Minute

func (s *GatewaySource) Category() string { return CategoryGateway }

// gauges are the route gauges looked at, as the rules of the same names.
var gauges = []struct {
	metric, summary string
	severity        string
}{
	{"mxwaf_controlplane_uninspected_routes", "%v 条路由不检查放行 / %v routes served uninspected", SeverityCritical},
	{"mxwaf_controlplane_degraded_routes", "%v 条路由少了策略要求的设置 / %v routes on less than their policies ask", SeverityCritical},
	{"mxwaf_controlplane_rejected_routes", "%v 条路由按设置回 503 / %v routes answering 503 as set", SeverityCritical},
}

// counters are looked at for an increase within counterWindow.
var counters = []struct {
	metric, summary string
	severity        string
}{
	{"mxwaf_xds_rejected_total", "代理拒收配置（NACK）%v 次，仍用旧配置 / proxies refused the configuration %v times, keeping the old one", SeverityWarning},
	{"mxwaf_config_refused_total", "配置构建失败 %v 次 / the configuration failed to build %v times", SeverityCritical},
}

func (s *GatewaySource) Check(ctx context.Context, now time.Time, _ Rules) ([]Condition, error) {
	var out []Condition
	gws, err := Gateways(ctx, s.Reader, s.ControllerName)
	if err != nil {
		return nil, err
	}
	for _, g := range gws {
		c := meta.FindStatusCondition(g.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		if c != nil && c.Status == "True" {
			continue
		}
		why := "状态未知 / no status yet"
		if c != nil {
			why = clean(c.Reason+": "+c.Message, 200)
		}
		out = append(out, Condition{Category: CategoryGateway, Scope: g.Namespace + "/" + g.Name + " (programmed)", Severity: SeverityCritical,
			Summary: "网关未就绪 / not Programmed — " + why, For: 2 * time.Minute, Platform: g.Namespace == s.PlatformNamespace, Kind: KindProgrammed})
	}
	if s.Gatherer == nil {
		return out, nil
	}
	fams, err := s.Gatherer.Gather()
	if err != nil {
		return nil, err
	}
	byName := map[string]*dto.MetricFamily{}
	for _, f := range fams {
		byName[f.GetName()] = f
	}
	for _, g := range gauges {
		for gw, v := range byGateway(byName[g.metric], false) {
			if v > 0 {
				out = append(out, Condition{Category: CategoryGateway, Scope: gw + " (" + shortName(g.metric) + ")", Severity: g.severity,
					Summary: fmt.Sprintf(g.summary, v, v), Metric: g.metric, For: 5 * time.Minute, Platform: s.platformKey(gw), Kind: shortName(g.metric)})
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.samples == nil {
		s.samples = map[string][]sample{}
	}
	seen := map[string]bool{}
	for _, c := range counters {
		for gw, v := range byGateway(byName[c.metric], true) {
			k := c.metric + "\x00" + gw
			seen[k] = true
			inc := s.increase(k, now, v)
			if inc > 0 {
				out = append(out, Condition{Category: CategoryGateway, Scope: gw + " (" + shortName(c.metric) + ")", Severity: c.severity,
					Summary: fmt.Sprintf(c.summary, inc, inc), Metric: c.metric, Platform: s.platformKey(gw), Kind: shortName(c.metric)})
			}
		}
	}
	for k := range s.samples {
		if !seen[k] {
			delete(s.samples, k)
		}
	}
	return out, nil
}

// increase records a counter's value and gives how much it grew within
// counterWindow; a counter that went down started again from 0.
func (s *GatewaySource) increase(k string, now time.Time, v float64) float64 {
	list := append(s.samples[k], sample{now, v})
	for len(list) > 1 && now.Sub(list[1].at) >= counterWindow {
		list = list[1:]
	}
	s.samples[k] = list
	inc := 0.0
	for i := 1; i < len(list); i++ {
		d := list[i].value - list[i-1].value
		if d < 0 {
			d = list[i].value
		}
		inc += d
	}
	return inc
}

// platformKey says whether a gateway as the metrics name it, namespace.name
// or namespace/name, is in the platform's namespace.
func (s *GatewaySource) platformKey(gw string) bool {
	if s.PlatformNamespace == "" {
		return false
	}
	return strings.HasPrefix(gw, s.PlatformNamespace+".") || strings.HasPrefix(gw, s.PlatformNamespace+"/")
}

func shortName(metric string) string {
	m := strings.TrimPrefix(strings.TrimPrefix(metric, "mxwaf_controlplane_"), "mxwaf_")
	return strings.TrimSuffix(m, "_total")
}

// byGateway reads a family by its gateway label: the largest of a gauge's
// series, the sum of a counter's.
func byGateway(f *dto.MetricFamily, sum bool) map[string]float64 {
	out := map[string]float64{}
	if f == nil {
		return out
	}
	for _, m := range f.GetMetric() {
		gw := ""
		for _, l := range m.GetLabel() {
			if l.GetName() == "gateway" {
				gw = l.GetValue()
			}
		}
		if gw == "" {
			continue
		}
		v := m.GetGauge().GetValue()
		if m.GetCounter() != nil {
			v = m.GetCounter().GetValue()
		}
		if sum {
			out[gw] += v
		} else if v > out[gw] {
			out[gw] = v
		}
	}
	return out
}

// CertificateSource finds certificates near their end: those of the TLS
// Secrets the Gateways' listeners name, and the control plane's own files.
// It reads them at most every Every (10 minutes), the answer kept between.
type CertificateSource struct {
	Reader         client.Reader
	ControllerName string
	// PlatformNamespace is the control plane's: its Secrets, with the
	// control plane's own files, are the platform's (review M-1).
	PlatformNamespace string
	// Files are the control plane's own certificates (xDS, API), by name.
	Files map[string]string
	Every time.Duration

	mu     sync.Mutex
	at     time.Time
	last   *CertificateList
	failed time.Time
	err    error
}

// CertificateList is what one read found: the certificates, those each
// Gateway may use, and when it was read.
type CertificateList struct {
	Items []Certificate
	// byGateway gives, by namespace/name, the Items a Gateway's listeners
	// may use: its namespace's or granted, and Secrets (kube.SecretRefs).
	byGateway map[string][]int
	At        time.Time
	// Stale: the read due since failed, and Items are older than Every.
	Stale bool
}

// ForGateway are the certificates a Gateway may use, as the read found
// them; others' never (review 2 H-A).
func (l CertificateList) ForGateway(gw string) []Certificate {
	out := make([]Certificate, 0, len(l.byGateway[gw]))
	for _, i := range l.byGateway[gw] {
		out = append(out, l.Items[i])
	}
	return out
}

// Certificate is one certificate in use and when it expires: of a TLS
// Secret a listener names, or one of the control plane's own. Only the leaf
// of tls.crt is read, for its expiry and DNS names; the key is never read.
type Certificate struct {
	// Namespace and Name are the Secret's; File is the control plane's
	// own certificate's name instead (xDS, management API).
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	File      string `json:"file,omitempty"`
	// Gateways are those whose listeners name the Secret, namespace/name,
	// the first MaxCertificateGateways of GatewaysTotal.
	Gateways      []string `json:"gateways,omitempty"`
	GatewaysTotal int      `json:"gatewaysTotal,omitempty"`
	// NotAfter is when the leaf expires; zero when it does not read.
	NotAfter time.Time `json:"notAfter,omitzero"`
	DNSNames []string  `json:"dnsNames,omitempty"`
	// Problem is missing (no such Secret) or unreadable (no certificate in
	// tls.crt that parses); empty when NotAfter is known.
	Problem  string `json:"problem,omitempty"`
	Platform bool   `json:"platform"`
}

// The problems of a certificate.
const (
	CertificateMissing    = "missing"
	CertificateUnreadable = "unreadable"
)

// maxDNSNames, maxDNSName and maxDNSBytes bound the names kept of a
// certificate: what a tenant writes into its own certificate must not grow
// the answers that show it (review H-2). A name is kept only in the
// characters of a host name, so that its size as JSON is its length
// (review 2 L-C).
const (
	maxDNSNames = 10
	maxDNSName  = 253
	maxDNSBytes = 1024
)

// MaxCertificateGateways bounds the Gateways listed of a certificate; the
// count is kept in GatewaysTotal (review 2 L-D).
const MaxCertificateGateways = 32

// hostChars says whether a name holds only what a host name or a wildcard
// one does.
func hostChars(n string) bool {
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '*' || c == '_') {
			return false
		}
	}
	return n != ""
}

// failedFor is how long a failed read is not tried again: every caller
// would otherwise queue on the lock for a read of its own (review L-3).
const failedFor = 30 * time.Second

func (c Certificate) scope() string {
	if c.File != "" {
		return "控制面 control plane: " + c.File
	}
	return "Secret " + c.Namespace + "/" + c.Name
}

func (s *CertificateSource) Category() string { return CategoryCertificate }

func (s *CertificateSource) Check(ctx context.Context, now time.Time, r Rules) ([]Condition, error) {
	l, err := s.List(ctx, now)
	if err != nil {
		return nil, err
	}
	// An alert says what is true now: an old list is an error, not news
	// (review 2 M-A).
	if l.Stale {
		return nil, fmt.Errorf("the certificates could not be read again: %w", s.lastErr())
	}
	list := l.Items
	warn := time.Duration(r.Certificate.WarnDays) * 24 * time.Hour
	crit := time.Duration(r.Certificate.CriticalDays) * 24 * time.Hour
	var out []Condition
	for _, c := range list {
		if c.Problem != "" {
			continue
		}
		left := c.NotAfter.Sub(now)
		if left > warn {
			continue
		}
		sev := SeverityWarning
		if left <= crit {
			sev = SeverityCritical
		}
		summary := fmt.Sprintf("%d 天后到期（%s）/ expires in %d days", int(left.Hours()/24), c.NotAfter.UTC().Format("2006-01-02"), int(left.Hours()/24))
		if left <= 0 {
			summary = "已过期（" + c.NotAfter.UTC().Format("2006-01-02") + "）/ expired"
		}
		out = append(out, Condition{Category: CategoryCertificate, Scope: c.scope(), Severity: sev, Summary: summary, Platform: c.Platform, Kind: KindCertificate})
	}
	return out, nil
}

// DefaultCertificateEvery is how often the certificates are read again:
// the window, past a grant or a certificate taken away, in which a view may
// still show it (review 2 L-B). The reads are of the control plane's cache.
const DefaultCertificateEvery = time.Minute

// List is the certificates in use, read at most every Every and shared by
// the alerts and the management API; read only. When a read due fails, the
// list read before is given, Stale and with its time, rather than nothing;
// before any read succeeded, the error.
func (s *CertificateSource) List(ctx context.Context, now time.Time) (CertificateList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	every := s.Every
	if every == 0 {
		every = DefaultCertificateEvery
	}
	if s.last != nil && now.Sub(s.at) < every && !now.Before(s.at) {
		return *s.last, nil
	}
	// A failed read is not tried again for a while (review L-3).
	if s.failed.IsZero() || now.Sub(s.failed) >= failedFor || now.Before(s.failed) {
		list, err := s.read(ctx)
		if err == nil {
			list.At = now
			s.last, s.at, s.failed, s.err = &list, now, time.Time{}, nil
			return list, nil
		}
		s.failed, s.err = now, err
	}
	if s.last == nil {
		return CertificateList{}, s.err
	}
	l := *s.last
	l.Stale = true
	return l, nil
}

func (s *CertificateSource) lastErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		return errors.New("no reason given")
	}
	return s.err
}

func (s *CertificateSource) read(ctx context.Context) (CertificateList, error) {
	out := []Certificate{}
	by := map[string][]int{}
	names := make([]string, 0, len(s.Files))
	for n := range s.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := Certificate{File: n, Platform: true}
		b, err := os.ReadFile(s.Files[n])
		if err != nil {
			c.Problem = CertificateMissing
		} else {
			c.leaf(b)
		}
		out = append(out, c)
	}
	if s.Reader == nil {
		return CertificateList{Items: out, byGateway: by}, nil
	}
	gws, err := Gateways(ctx, s.Reader, s.ControllerName)
	if err != nil {
		return CertificateList{}, err
	}
	var grants gatewayv1.ReferenceGrantList
	if err := s.Reader.List(ctx, &grants); err != nil {
		return CertificateList{}, err
	}
	var gs []kube.Grant
	for i := range grants.Items {
		gs = append(gs, kube.GrantsOf(&grants.Items[i])...)
	}
	at := map[string]int{}
	for i := range gws {
		gw := gws[i].Namespace + "/" + gws[i].Name
		for _, ref := range kube.SecretRefs(&gws[i], gs) {
			key := ref.Namespace + "/" + ref.Name
			if k, ok := at[key]; ok {
				if !slices.Contains(by[gw], k) {
					by[gw] = append(by[gw], k)
					out[k].GatewaysTotal++
					if len(out[k].Gateways) < MaxCertificateGateways {
						out[k].Gateways = append(out[k].Gateways, gw)
					}
				}
				continue
			}
			c := Certificate{Namespace: ref.Namespace, Name: ref.Name, Gateways: []string{gw}, GatewaysTotal: 1, Platform: ref.Namespace == s.PlatformNamespace}
			var sec corev1.Secret
			if err := s.Reader.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &sec); err != nil {
				if !apierrors.IsNotFound(err) {
					return CertificateList{}, err
				}
				c.Problem = CertificateMissing
			} else {
				// tls.crt alone: the key is not looked at.
				c.leaf(sec.Data[corev1.TLSCertKey])
			}
			at[key] = len(out)
			by[gw] = append(by[gw], len(out))
			out = append(out, c)
		}
	}
	return CertificateList{Items: out, byGateway: by}, nil
}

// leaf reads the first certificate of tls.crt, as Envoy serves it (review 2
// L-A): its expiry and DNS names, at most maxDNSNames of at most 253
// characters of a host name's, maxDNSBytes in all (reviews H-2, 2 L-C).
func (c *Certificate) leaf(b []byte) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			c.Problem = CertificateUnreadable
			return
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		x, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			c.Problem = CertificateUnreadable
			return
		}
		c.NotAfter = x.NotAfter
		size := 0
		for _, n := range x.DNSNames {
			if len(n) > maxDNSName || !hostChars(n) || size+len(n) > maxDNSBytes || len(c.DNSNames) == maxDNSNames {
				continue
			}
			c.DNSNames = append(c.DNSNames, n)
			size += len(n)
		}
		return
	}
}

// BlockedCounter counts blocked requests (the event store's reader).
type BlockedCounter interface {
	BlockedByNamespace(ctx context.Context, since, until time.Time, limit int) (map[string]int64, int64, error)
}

// AttackSource finds attacks rising: the blocked requests of the last five
// minutes at least the rule's Min, and at least Factor times the
// five-minute average of the hour before; for the installation and for each
// namespace. It asks the event store at most once a minute.
type AttackSource struct {
	Counter BlockedCounter

	mu   sync.Mutex
	at   time.Time
	last []Condition
}

// attackNamespaces bounds the namespaces looked at, the most blocked first.
const attackNamespaces = 200

func (s *AttackSource) Category() string { return CategoryAttack }

func (s *AttackSource) Check(ctx context.Context, now time.Time, r Rules) ([]Condition, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last != nil && now.Sub(s.at) < time.Minute {
		return s.last, nil
	}
	recent, total, err := s.Counter.BlockedByNamespace(ctx, now.Add(-5*time.Minute), now, attackNamespaces)
	if err != nil {
		return nil, err
	}
	before, beforeTotal, err := s.Counter.BlockedByNamespace(ctx, now.Add(-65*time.Minute), now.Add(-5*time.Minute), 10*attackNamespaces)
	if err != nil {
		return nil, err
	}
	out := []Condition{}
	judge := func(scope string, n, prev int64, platform bool) {
		avg := float64(prev) / 12
		if n < r.Attack.Min || float64(n) < float64(r.Attack.Factor)*avg {
			return
		}
		out = append(out, Condition{Category: CategoryAttack, Scope: scope, Severity: SeverityWarning, Platform: platform, Kind: KindAttack,
			Summary: fmt.Sprintf("5 分钟拦截 %d 次，前一小时平均每 5 分钟 %.0f 次 / %d blocked in 5 minutes, %.0f per 5 minutes in the hour before", n, avg, n, avg)})
	}
	judge("全部 all namespaces", total, beforeTotal, true)
	names := make([]string, 0, len(recent))
	for ns := range recent {
		names = append(names, ns)
	}
	slices.Sort(names)
	for _, ns := range names {
		judge("命名空间 namespace "+ns, recent[ns], before[ns], false)
	}
	s.last, s.at = out, now
	return out, nil
}

// LossProblem is a problem code of /settings/event-output, and the gateway
// it is of when it is one gateway's.
type LossProblem struct {
	Code, Gateway string
}

// EventLossSource finds events being lost, from the problems of
// /settings/event-output: the event store's, and each gateway's sidecar
// apart.
type EventLossSource struct {
	// Problems gives the problems of the event store and forwarding now.
	Problems func(ctx context.Context) ([]LossProblem, error)
}

// lossCodes are those alerted on. ship-silent is not: a sidecar sends only
// when it has events, so a quiet installation would alert all night.
var lossCodes = map[string]struct {
	severity, summary string
}{
	"store-full":         {SeverityCritical, "事件存储已满，新事件被丢弃 / the event store is full: new events are dropped"},
	"store-nearly-full":  {SeverityWarning, "事件存储将满，放行事件被丢弃 / the event store is nearly full: passed events are dropped"},
	"store-size-unknown": {SeverityWarning, "事件存储大小未知，放行事件被丢弃 / the event store's size is unknown: passed events are dropped"},
	"store-no-database":  {SeverityCritical, "事件存储连不上数据库 / an event store replica does not reach its database"},
	"store-down":         {SeverityCritical, "事件存储没有在运行的副本 / no event store replica is running"},
	"ship-dropped":       {SeverityWarning, "网关边车丢弃了事件 / a gateway's sidecar dropped events"},
}

func (s *EventLossSource) Category() string { return CategoryEvents }

func (s *EventLossSource) Check(ctx context.Context, _ time.Time, _ Rules) ([]Condition, error) {
	problems, err := s.Problems(ctx)
	if err != nil {
		return nil, err
	}
	var out []Condition
	for _, p := range problems {
		l, ok := lossCodes[p.Code]
		if !ok {
			continue
		}
		scope := "事件存储 event store (" + p.Code + ")"
		if p.Gateway != "" {
			scope = "网关 gateway " + p.Gateway + " (" + p.Code + ")"
		}
		out = append(out, Condition{Category: CategoryEvents, Scope: scope, Severity: l.severity, Summary: l.summary, For: 10 * time.Minute, Platform: p.Gateway == "", Kind: p.Code})
	}
	return out, nil
}
