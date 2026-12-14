// Package provision makes the proxies of each Gateway: a Deployment of
// Envoy with the WAF module, a Service for its listeners, a client
// certificate for xDS and a PodDisruptionBudget, all in the control plane's
// own namespace, and removes them when the Gateway goes (see
// docs/design/provisioning.md).
package provision

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/render"
)

// Defaults are the proxies' parameters, the same for every Gateway: the
// chart writes them from its values into a file read once at start. Nothing
// here comes from a Gateway, whose owner cannot change any of it.
type Defaults struct {
	// Release is the installation's name, the instance label of every
	// object, by which the chart's PodMonitor finds the proxies.
	Release string `json:"release"`
	// NamePrefix starts every generated object's name.
	NamePrefix string `json:"namePrefix"`
	Images     struct {
		Gateway      string            `json:"gateway"`
		ControlPlane string            `json:"controlplane"`
		PullPolicy   corev1.PullPolicy `json:"pullPolicy"`
	} `json:"images"`
	Replicas       int32                       `json:"replicas"`
	Concurrency    int32                       `json:"concurrency"`
	MaxConnections int64                       `json:"maxConnections"`
	MemoryGuard    bool                        `json:"memoryGuard"`
	Resources      corev1.ResourceRequirements `json:"resources"`
	Service        struct {
		Type corev1.ServiceType `json:"type"`
		// SessionAffinity and its timeout are the proxies' Service's
		// (Affinity): a waiting room on more than one proxy needs a visitor
		// kept on one, and the platform decides it for every tenant of the
		// gateway, not a route's policy.
		SessionAffinity               corev1.ServiceAffinity `json:"sessionAffinity"`
		SessionAffinityTimeoutSeconds int32                  `json:"sessionAffinityTimeoutSeconds"`
	} `json:"service"`
	Metrics struct {
		Enabled bool  `json:"enabled"`
		Port    int32 `json:"port"`
		// ScraperNamespace is the namespace whose pods may reach the stats
		// and the events sidecar's metrics; empty lets none.
		ScraperNamespace string `json:"scraperNamespace"`
	} `json:"metrics"`
	// NetworkPolicy: each Gateway's proxies get one (see NetworkPolicy in
	// objects.go).
	NetworkPolicy       bool `json:"networkPolicy"`
	PodDisruptionBudget bool `json:"podDisruptionBudget"`
	GracefulShutdown    struct {
		DelaySeconds int64 `json:"delaySeconds"`
		DrainSeconds int64 `json:"drainSeconds"`
	} `json:"gracefulShutdown"`
	XDS struct {
		// Host is the control plane's xDS name, as its certificate carries it.
		Host      string    `json:"host"`
		Port      int32     `json:"port"`
		IssuerRef IssuerRef `json:"issuerRef"`
		// Duration and RenewBefore of the client certificates, as
		// cert-manager reads them.
		Duration    string `json:"duration"`
		RenewBefore string `json:"renewBefore"`
	} `json:"xds"`
	// OpenAPIConfigMaps are the interface definition ConfigMaps of this
	// namespace that may be mounted; each goes to the Gateways its
	// annotation names.
	OpenAPIConfigMaps []string `json:"openapiConfigMaps"`
	Events            Events   `json:"events"`
	// The operational settings of every Gateway's proxies, all off by
	// default (docs/design/provisioning.md, "Operations").
	AccessLog     AccessLog     `json:"accessLog"`
	Tracing       Tracing       `json:"tracing"`
	Compression   Compression   `json:"compression"`
	ProxyProtocol ProxyProtocol `json:"proxyProtocol"`
	Autoscaling   Autoscaling   `json:"autoscaling"`
	// Listener is the install's layer of listener parameters, under each
	// class's and each Gateway's GatewayPolicy, within the same bounds
	// (kube.ListenerSettings). Unset keeps the hardened defaults.
	Listener *v1alpha1.ListenerSpec `json:"listener"`
	listener policy.GatewaySettings
}

// ListenerSettings is Listener, read; the zero value without it.
func (d *Defaults) ListenerSettings() policy.GatewaySettings { return d.listener }

// AccessLog: one JSON line per request on the proxy's stdout, with fixed
// fields (envoycfg.Operations).
type AccessLog struct {
	Enabled bool `json:"enabled"`
}

// Tracing sends spans to an OpenTelemetry collector inside the cluster.
type Tracing struct {
	Enabled bool `json:"enabled"`
	OTLP    struct {
		// Service is namespace/name:port of the collector's Service: never
		// a URL, so the proxies cannot be pointed outside the cluster.
		Service string `json:"service"`
		TLS     struct {
			// CAConfigMap, in this namespace, holds ca.crt, mounted into the
			// proxies.
			CAConfigMap string `json:"caConfigMap"`
		} `json:"tls"`
		// Plaintext must be said: without a CA there is no TLS, and that is
		// never assumed.
		Plaintext bool `json:"plaintext"`
	} `json:"otlp"`
	SamplingPercent float64 `json:"samplingPercent"`
}

// Compression gzips responses of the listed types (see envoycfg's
// compressorFilter, and the BREACH entry of docs/known-limits.md).
type Compression struct {
	Enabled      bool     `json:"enabled"`
	MinBytes     uint32   `json:"minBytes"`
	ContentTypes []string `json:"contentTypes"`
}

// ProxyProtocol makes the listeners take a PROXY protocol header, from the
// load balancers in TrustedProxies only: the per-Gateway NetworkPolicy then
// admits the listener ports from those ranges alone.
type ProxyProtocol struct {
	Enabled        bool     `json:"enabled"`
	TrustedProxies []string `json:"trustedProxies"`
}

// Autoscaling gives each Gateway's proxies a HorizontalPodAutoscaler on the
// proxy container's CPU, and their Deployment no replica count.
type Autoscaling struct {
	Enabled              bool  `json:"enabled"`
	MinReplicas          int32 `json:"minReplicas"`
	MaxReplicas          int32 `json:"maxReplicas"`
	TargetCPUUtilization int32 `json:"targetCPUUtilization"`
}

// MaxAutoscaleReplicas bounds autoscaling.maxReplicas: with --max-gateways it
// bounds the proxies an installation may run.
const MaxAutoscaleReplicas = 64

// maxConcurrency bounds the proxies' worker threads.
const maxConcurrency = 1024

// TracingCAConfigMap is the ConfigMap, in this namespace, whose ca.crt the
// control plane reads and inlines for the collector's TLS; "" with plain
// text or tracing off.
func (d *Defaults) TracingCAConfigMap() string {
	if !d.Tracing.Enabled {
		return ""
	}
	return d.Tracing.OTLP.TLS.CAConfigMap
}

// tracingService splits namespace/name:port.
func tracingService(s string) (namespace, name string, port uint32, ok bool) {
	ref, p, found := strings.Cut(s, ":")
	ns, n, slash := strings.Cut(ref, "/")
	if !found || !slash || len(validation.IsDNS1123Label(ns)) > 0 || len(validation.IsDNS1035Label(n)) > 0 {
		return "", "", 0, false
	}
	v, err := strconv.ParseUint(p, 10, 16)
	if err != nil || v == 0 || strconv.FormatUint(v, 10) != p {
		return "", "", 0, false
	}
	return ns, n, uint32(v), true
}

// ProxyRanges are the trusted load balancers' ranges, canonical; nil unless
// the PROXY protocol is on.
func (d *Defaults) ProxyRanges() []netip.Prefix {
	if !d.ProxyProtocol.Enabled {
		return nil
	}
	var out []netip.Prefix
	for _, s := range d.ProxyProtocol.TrustedProxies {
		if p, ok := proxyRange(s); ok {
			out = append(out, p)
		}
	}
	return out
}

// proxyRange accepts an address or a canonical prefix, never /0, as the
// Gateway's trusted-proxies annotation does, and none that can only be the
// proxy's own host or no load balancer at all (loopback, link-local,
// multicast, unspecified). The cluster's pod and node ranges cannot be
// told from here and are for the installer to keep out.
func proxyRange(s string) (netip.Prefix, bool) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, false
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return p, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	a := p.Addr()
	if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return p, false
	}
	return p, p.Masked() == p && p.Bits() > 0 && !a.Is4In6() && a.Zone() == ""
}

// Operations are what the proxies' Envoy configuration takes of these
// settings, or nil when none is on. With a CA ConfigMap the tracing CA is
// left for the caller to fill (Tracing.CAPEM), which reads it.
func (d *Defaults) Operations() *envoycfg.Operations {
	o := &envoycfg.Operations{AccessLog: d.AccessLog.Enabled, ProxyProtocol: d.ProxyProtocol.Enabled, ProxyProtocolFrom: d.ProxyRanges()}
	if t := d.Tracing; t.Enabled {
		ns, name, port, _ := tracingService(t.OTLP.Service)
		o.Tracing = &envoycfg.Tracing{Host: name + "." + ns + ".svc", Port: port, Plaintext: t.OTLP.Plaintext, SamplingPercent: t.SamplingPercent}
	}
	if c := d.Compression; c.Enabled {
		o.Compression = &envoycfg.Compression{MinBytes: c.MinBytes, ContentTypes: slices.Clone(c.ContentTypes)}
	}
	if !o.AccessLog && !o.ProxyProtocol && o.Tracing == nil && o.Compression == nil {
		return nil
	}
	return o
}

func (d *Defaults) validateOperations() []error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	t := d.Tracing
	if t.Enabled {
		if _, _, _, ok := tracingService(t.OTLP.Service); !ok {
			bad("tracing.otlp.service %q: namespace/name:port of a Service", t.OTLP.Service)
		}
		if ca := t.OTLP.TLS.CAConfigMap; (ca == "") == !t.OTLP.Plaintext {
			bad("tracing.otlp: tls.caConfigMap or plaintext: true, one of the two")
		} else if ca != "" && len(validation.IsDNS1123Subdomain(ca)) > 0 {
			bad("tracing.otlp.tls.caConfigMap %q is not a ConfigMap name", ca)
		}
	}
	if d.Compression.Enabled && len(d.Compression.ContentTypes) == 0 {
		bad("compression.contentTypes: at least one")
	}
	// The rest of tracing and compression as the generator checks them, so
	// that defaults it would refuse never start.
	if o := d.Operations(); o != nil {
		// The CA is read later; what it is checked against here is the rest.
		if o.Tracing != nil && d.TracingCAConfigMap() != "" {
			o.Tracing.Plaintext = true
		}
		for _, p := range envoycfg.CheckOperations(o) {
			bad("%s", p)
		}
	}
	if p := d.ProxyProtocol; p.Enabled {
		// The header is believed from any peer; only the NetworkPolicy keeps
		// others from writing one, so neither may be missing.
		if len(p.TrustedProxies) == 0 || len(p.TrustedProxies) > envoycfg.MaxTrustedProxies {
			bad("proxyProtocol needs trustedProxies: 1 to %d address ranges of the load balancers", envoycfg.MaxTrustedProxies)
		}
		for _, s := range p.TrustedProxies {
			if _, ok := proxyRange(s); !ok {
				bad("proxyProtocol.trustedProxies: %q is not an address or a canonical range other than /0, loopback, link-local or multicast", s)
			}
		}
		// Through a node port the source is the node's (or a pod's); the peer
		// check could not tell a load balancer from them. A load balancer
		// Service keeps its address with externalTrafficPolicy Local.
		if d.Service.Type == corev1.ServiceTypeNodePort {
			bad("proxyProtocol cannot be used with service.type NodePort")
		}
		if !d.NetworkPolicy {
			bad("proxyProtocol needs networkPolicy: without it anyone who reaches a proxy can claim any client address")
		}
	}
	if a := d.Autoscaling; a.Enabled {
		if a.MinReplicas < 1 || a.MaxReplicas < a.MinReplicas || a.MaxReplicas > MaxAutoscaleReplicas {
			bad("autoscaling: 1 <= minReplicas <= maxReplicas <= %d", MaxAutoscaleReplicas)
		}
		if a.TargetCPUUtilization < 1 || a.TargetCPUUtilization > 100 {
			bad("autoscaling.targetCPUUtilization %d: 1 to 100 percent of the CPU request", a.TargetCPUUtilization)
		}
		// Utilization is of the request: without one the autoscaler has
		// nothing to compare with.
		if _, ok := d.Resources.Requests[corev1.ResourceCPU]; !ok {
			bad("autoscaling needs resources.requests.cpu")
		}
	}
	return errs
}

// IssuerRef is cert-manager's reference to the Issuer of the client
// certificates: a namespaced one, of a CA that signs nothing else.
type IssuerRef struct {
	Name  string `json:"name"`
	Kind  string `json:"kind,omitempty"`
	Group string `json:"group,omitempty"`
}

// Events is the events sidecar: on when either output is.
type Events struct {
	// Socket is where the module sends events, as the control plane's
	// --event-log names it.
	Socket string `json:"socket"`
	Kafka  struct {
		Enabled   bool   `json:"enabled"`
		Brokers   string `json:"brokers"`
		Topic     string `json:"topic"`
		Plaintext bool   `json:"plaintext"`
		TLS       struct {
			SecretName        string `json:"secretName"`
			ServerName        string `json:"serverName"`
			ClientCertificate bool   `json:"clientCertificate"`
		} `json:"tls"`
		SASL struct {
			Mechanism  string `json:"mechanism"`
			SecretName string `json:"secretName"`
		} `json:"sasl"`
	} `json:"kafka"`
	Store struct {
		Enabled bool   `json:"enabled"`
		URL     string `json:"url"`
		// All is whether every event goes to the store, worked out by the
		// chart.
		All bool `json:"all"`
	} `json:"store"`
	// The sidecar's own settings, shared by both outputs.
	MaxBuffered      int64                       `json:"maxBuffered"`
	MaxBufferedBytes int64                       `json:"maxBufferedBytes"`
	DeliveryTimeout  string                      `json:"deliveryTimeout"`
	MetricsPort      int32                       `json:"metricsPort"`
	MaxDatagramQueue int32                       `json:"maxDatagramQueue"`
	Resources        corev1.ResourceRequirements `json:"resources"`
}

// Sidecar says whether the proxies run the events sidecar.
func (e Events) Sidecar() bool { return e.Kafka.Enabled || e.Store.Enabled }

// MaxDefaultsBytes bounds the file: it is a few kilobytes.
const MaxDefaultsBytes = 1 << 20

// Load reads the defaults file. Anything unknown, missing or out of range
// refuses the whole file: proxies are not made from part of it.
func Load(file string) (*Defaults, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxDefaultsBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse reads the defaults from JSON.
func Parse(data []byte) (*Defaults, error) {
	if len(data) > MaxDefaultsBytes {
		return nil, errors.New("the proxy defaults are larger than 1 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var d Defaults
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("the proxy defaults: %w", err)
	}
	if dec.More() {
		return nil, errors.New("the proxy defaults: more than one JSON value")
	}
	if err := d.validate(); err != nil {
		return nil, fmt.Errorf("the proxy defaults: %w", err)
	}
	return &d, nil
}

var (
	// A prefix leaves room in a 63-character name for the Gateway's own
	// part and its digest, and starts with a letter as a Service name must.
	prefixPattern = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,28}[a-z0-9])?$`)
	// As the sidecar's own flag and the chart's schema take them.
	brokersPattern  = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]+:[0-9]{1,5}(,[A-Za-z0-9.\-\[\]:]+:[0-9]{1,5})*$`)
	topicPattern    = regexp.MustCompile(`^[A-Za-z0-9._\-]{1,249}$`)
	durationPattern = regexp.MustCompile(`^([0-9]+(\.[0-9]+)?(ms|s|m|h))+$`)
)

// plain is a value that goes into a command line or a name: printable,
// without blanks.
func plain(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f })
}

func validPort(p int32) bool { return p >= 1 && p <= 65535 }

// Connection limits from the proxy's memory limit (docs/design/controlplane.md,
// "Limits"). An HTTP/1.1 connection stalled mid-body measured about 1.2 MiB
// of the container, most of it kernel socket buffers that fill once Envoy
// stops reading and that its own accounting does not see; rounded up. The
// WAF module takes a tenth of the limit for the bodies it holds, about twice
// that with what it derives from them, a quarter of that tenth on top for
// bodies collected before they go on (a fortieth of the limit), and another
// quarter for copies kept for a later rule, twice over as the module derives
// from them too (two fortieths); half the limit less those three fortieths
// goes to connections, which leaves the memory guard's margin.
const (
	connectionBytes       = 1280 << 10
	connectionShare       = 17 // seventeen fortieths of the limit
	connectionShareOf     = 40
	minDerivedConnections = 64
	maxDerivedConnections = 50000
)

// connectionsFor is how many connections a proxy with this memory limit takes.
func connectionsFor(memory int64) int64 {
	n := memory / connectionShareOf * connectionShare / connectionBytes
	return min(max(n, minDerivedConnections), maxDerivedConnections)
}

// ConnectionLimit is maxConnections, or what the memory limit allows when it
// is 0. Without a memory limit there is nothing to derive it from: the old
// default stands.
func (d *Defaults) ConnectionLimit() int64 {
	if d.MaxConnections > 0 {
		return d.MaxConnections
	}
	if mem, ok := d.Resources.Limits[corev1.ResourceMemory]; ok {
		return connectionsFor(mem.Value())
	}
	return maxDerivedConnections
}

// Warnings are settings the control plane runs with but should say something
// about at start.
func (d *Defaults) Warnings() []string {
	var out []string
	// Not refused: a number set before the limit was derived must not stop
	// an upgrade. Past this the memory guard is what keeps the proxy alive.
	if mem, ok := d.Resources.Limits[corev1.ResourceMemory]; ok && d.MaxConnections > 0 {
		if most := connectionsFor(mem.Value()); d.MaxConnections > most {
			out = append(out, fmt.Sprintf("maxConnections %d is more than resources.limits.memory %s holds (about %d); a flood of held connections can reach the memory guard; 0 derives the limit", d.MaxConnections, mem.String(), most))
		}
	}
	return out
}

func (d *Defaults) validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if d.Listener != nil {
		s, why := kube.ListenerSettings(*d.Listener)
		if len(why) > 0 {
			bad("listener: %s", strings.Join(why, "; "))
		}
		d.listener = s
	}
	if len(validation.IsDNS1123Label(d.Release)) > 0 {
		bad("release %q is not a DNS label", d.Release)
	}
	if !prefixPattern.MatchString(d.NamePrefix) {
		bad("namePrefix %q: a DNS label of at most 30 characters starting with a letter", d.NamePrefix)
	}
	if !plain(d.Images.Gateway, 512) || !plain(d.Images.ControlPlane, 512) {
		bad("images.gateway and images.controlplane are required, without blanks")
	}
	if !slices.Contains([]corev1.PullPolicy{corev1.PullAlways, corev1.PullIfNotPresent, corev1.PullNever}, d.Images.PullPolicy) {
		bad("images.pullPolicy %q", d.Images.PullPolicy)
	}
	if d.Replicas < 1 || d.Replicas > 256 {
		bad("replicas %d: 1 to 256", d.Replicas)
	}
	if d.Concurrency < 0 || d.Concurrency > maxConcurrency {
		bad("concurrency %d: 0 (from the CPU limit, else one per CPU) to %d", d.Concurrency, maxConcurrency)
	}
	if d.MaxConnections < 0 || d.MaxConnections > 10_000_000 {
		bad("maxConnections %d: 0 (from the memory limit) or 1 to 10000000", d.MaxConnections)
	}

	if err := checkResources(d.Resources); err != nil {
		bad("resources: %v", err)
	}
	// The guard reads the container's limit; without one it does nothing.
	// Compared as quantities: Value() of one past int64 is not to be trusted.
	if mem, ok := d.Resources.Limits[corev1.ResourceMemory]; d.MemoryGuard &&
		(!ok || mem.Cmp(*resource.NewQuantity(render.MinMemoryLimit, resource.BinarySI)) < 0 || mem.Cmp(*resource.NewQuantity(render.MaxMemoryLimit, resource.BinarySI)) > 0) {
		bad("memoryGuard needs resources.limits.memory from 256Mi to 1Ti")
	}
	if !slices.Contains([]corev1.ServiceType{corev1.ServiceTypeClusterIP, corev1.ServiceTypeNodePort, corev1.ServiceTypeLoadBalancer}, d.Service.Type) {
		bad("service.type %q: ClusterIP, NodePort or LoadBalancer", d.Service.Type)
	}
	if err := checkAffinity(d.Service.SessionAffinity, d.Service.SessionAffinityTimeoutSeconds); err != nil {
		bad("service.%v", err)
	}
	if s := d.Metrics.ScraperNamespace; s != "" && len(validation.IsDNS1123Label(s)) > 0 {
		bad("metrics.scraperNamespace %q is not a namespace name", s)
	}
	if d.Metrics.Enabled && !validPort(d.Metrics.Port) {
		bad("metrics.port %d", d.Metrics.Port)
	}
	g := d.GracefulShutdown
	if g.DelaySeconds < 0 || g.DelaySeconds > 3600 || g.DrainSeconds < 0 || g.DrainSeconds > 3600 {
		bad("gracefulShutdown: seconds from 0 to 3600")
	}
	x := d.XDS
	if len(validation.IsDNS1123Subdomain(x.Host)) > 0 {
		bad("xds.host %q is not a DNS name", x.Host)
	}
	if !validPort(x.Port) {
		bad("xds.port %d", x.Port)
	}
	// A ClusterIssuer is refused, as the chart does: anyone who may request
	// certificates from it could claim any Gateway.
	if len(validation.IsDNS1123Subdomain(x.IssuerRef.Name)) > 0 || (x.IssuerRef.Kind != "" && x.IssuerRef.Kind != "Issuer") ||
		(x.IssuerRef.Group != "" && x.IssuerRef.Group != "cert-manager.io") {
		bad("xds.issuerRef must name a namespaced cert-manager Issuer")
	}
	for _, f := range [][2]string{{"xds.duration", x.Duration}, {"xds.renewBefore", x.RenewBefore}} {
		if dur, err := time.ParseDuration(f[1]); err != nil || dur < time.Hour || dur > 87600*time.Hour {
			bad("%s %q: a duration from 1h to 87600h", f[0], f[1])
		}
	}
	if a, errA := time.ParseDuration(x.Duration); errA == nil {
		if b, errB := time.ParseDuration(x.RenewBefore); errB == nil && b >= a {
			bad("xds.renewBefore must be shorter than xds.duration")
		}
	}
	seen := map[string]bool{}
	for _, cm := range d.OpenAPIConfigMaps {
		if len(validation.IsDNS1123Subdomain(cm)) > 0 || seen[cm] {
			bad("openapiConfigMaps: %q is not a ConfigMap name, or is listed twice", cm)
		}
		seen[cm] = true
	}
	if len(d.OpenAPIConfigMaps) > maxDefinitionMounts {
		bad("openapiConfigMaps: at most %d", maxDefinitionMounts)
	}
	errs = append(errs, d.Events.validate(d)...)
	errs = append(errs, d.validateOperations()...)
	return errors.Join(errs...)
}

// maxDefinitionMounts bounds the definition ConfigMaps a pod mounts.
const maxDefinitionMounts = 64

func (e Events) validate(d *Defaults) []error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf("events: "+format, args...)) }
	if !e.Sidecar() {
		return nil
	}
	// The sidecar makes the socket's directory, inside the shared volume.
	if p := e.Socket; !plain(p, 100) || path.Clean(p) != p || !strings.HasPrefix(p, eventsMount+"/") || strings.Count(strings.TrimPrefix(p, eventsMount+"/"), "/") != 1 {
		bad("socket %q must be a file in a directory of its own under %s", e.Socket, eventsMount)
	}
	k := e.Kafka
	if k.Enabled {
		if !brokersPattern.MatchString(k.Brokers) || !topicPattern.MatchString(k.Topic) {
			bad("kafka needs brokers (host:port, comma separated) and a topic")
		}
		if (k.SASL.Mechanism == "") != (k.SASL.SecretName == "") || !slices.Contains([]string{"", "plain", "scram-sha-256", "scram-sha-512"}, k.SASL.Mechanism) {
			bad("kafka.sasl: a mechanism (plain, scram-sha-256, scram-sha-512) and a secretName, or neither")
		}
		if k.TLS.ClientCertificate && k.TLS.SecretName == "" {
			bad("kafka.tls.clientCertificate needs tls.secretName")
		}
		if k.Plaintext && (k.TLS.SecretName != "" || k.TLS.ServerName != "" || k.TLS.ClientCertificate || k.SASL.Mechanism != "") {
			bad("kafka.plaintext excludes the tls and sasl settings")
		}
		for _, s := range []string{k.TLS.SecretName, k.SASL.SecretName} {
			if s != "" && len(validation.IsDNS1123Subdomain(s)) > 0 {
				bad("kafka: %q is not a Secret name", s)
			}
		}
		if k.TLS.ServerName != "" && !plain(k.TLS.ServerName, 253) {
			bad("kafka.tls.serverName")
		}
	}
	if e.Store.Enabled && (!plain(e.Store.URL, 2048) || !strings.HasPrefix(e.Store.URL, "https://")) {
		bad("store.url must be an https URL")
	}
	if e.MaxBuffered < 1 || e.MaxBuffered > 1_000_000 || e.MaxBufferedBytes < 65507 || e.MaxBufferedBytes > 1<<30 {
		bad("maxBuffered 1 to 1000000, maxBufferedBytes 65507 to 1073741824")
	}
	if dur, err := time.ParseDuration(e.DeliveryTimeout); !durationPattern.MatchString(e.DeliveryTimeout) || err != nil || dur <= 0 {
		bad("deliveryTimeout %q must be a duration above zero", e.DeliveryTimeout)
	}
	if !validPort(e.MetricsPort) || (d.Metrics.Enabled && e.MetricsPort == d.Metrics.Port) {
		bad("metricsPort %d: a port, other than the proxy's metrics port", e.MetricsPort)
	}
	if e.MaxDatagramQueue < 0 || e.MaxDatagramQueue > 65535 {
		bad("maxDatagramQueue %d", e.MaxDatagramQueue)
	}
	if err := checkResources(e.Resources); err != nil {
		bad("resources: %v", err)
	}
	// GOMEMLIMIT is set from it, and a sidecar without a limit would let
	// its buffer take the node's memory.
	if q, ok := e.Resources.Limits[corev1.ResourceMemory]; !ok || q.Value() < 32<<20 {
		bad("resources.limits.memory is required, at least 32Mi")
	}
	return errs
}

func checkResources(r corev1.ResourceRequirements) error {
	for _, list := range []corev1.ResourceList{r.Requests, r.Limits} {
		for name, q := range list {
			if name != corev1.ResourceCPU && name != corev1.ResourceMemory && name != corev1.ResourceEphemeralStorage {
				return fmt.Errorf("%s: only cpu, memory and ephemeral-storage", name)
			}
			if q.Sign() <= 0 {
				return fmt.Errorf("%s must be above zero", name)
			}
		}
	}
	if len(r.Claims) > 0 {
		return errors.New("claims are not supported")
	}
	for name, limit := range r.Limits {
		if req, ok := r.Requests[name]; ok && req.Cmp(limit) > 0 {
			return fmt.Errorf("%s: the request is above the limit", name)
		}
	}
	return nil
}

// ReservedPorts are the ports the proxies use for themselves, which no
// Gateway listener may take.
func (d *Defaults) ReservedPorts() map[int32]string {
	out := map[int32]string{}
	if d.Metrics.Enabled {
		out[d.Metrics.Port] = "statistics"
	}
	if d.Events.Sidecar() {
		out[d.Events.MetricsPort] = "the events sidecar's metrics"
	}
	return out
}

// goMemLimit is 85% of the sidecar's memory limit: the collector then works
// harder before the kernel kills the process; the buffer bound does the
// dropping.
func goMemLimit(q resource.Quantity) int64 { return q.Value() * 85 / 100 }
