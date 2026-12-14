package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	kptr "k8s.io/utils/ptr"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
)

// Labels and annotations of what this package makes.
const (
	LabelName      = "app.kubernetes.io/name"
	LabelInstance  = "app.kubernetes.io/instance"
	LabelComponent = "app.kubernetes.io/component"
	LabelManagedBy = "app.kubernetes.io/managed-by"
	// LabelGateway carries the digest of the Gateway's namespace/name: a
	// label value cannot hold the name itself.
	LabelGateway = "mxwaf.matrixplus.io/gateway"
	// ManagedBy marks every object made here; only those are ever deleted.
	ManagedBy = "mxwaf-controlplane"
	// AnnotationGatewayRef is the Gateway an object belongs to, as
	// namespace/name; the digest alone could be two Gateways'.
	AnnotationGatewayRef = "mxwaf.matrixplus.io/gateway-ref"
	// AnnotationSpecHash is the digest of what was written, so that an
	// object is rewritten only when what it should be changes, not each time
	// the API server's defaults make it differ.
	AnnotationSpecHash = "mxwaf.matrixplus.io/spec-hash"
	// AnnotationGatewayClass is the class the Gateway was of when the
	// object was made: what of it may be removed depends on the class, also
	// once the Gateway is gone. On the objects only, never the pod template.
	AnnotationGatewayClass = "mxwaf.matrixplus.io/gateway-class"
	// AnnotationConfigDigest, on the pod template, changes with the
	// proxies' configuration and rolls them.
	AnnotationConfigDigest = "mxwaf.matrixplus.io/config-digest"
)

// Paths inside the proxies' containers.
const (
	bootstrapDir = "/etc/mxwaf/bootstrap"
	xdsDir       = "/etc/mxwaf/xds"
	adminDir     = "/run/mxwaf/admin"
	adminSocket  = adminDir + "/admin.sock"
	eventsMount  = "/run/mxwaf-events"
	kafkaTLSDir  = "/etc/mxwaf/kafka-tls"
	kafkaSASLDir = "/etc/mxwaf/kafka-sasl"
	// DefinitionDir is where interface definitions are mounted, one
	// directory per ConfigMap; the control plane names files under it.
	DefinitionDir = "/etc/mxwaf/openapi"
	// Probe is the readiness probe in the gateway image (crates/probe), and
	// the preStop hook's drain. It asks the admin socket from inside the
	// container, so no port serves readiness, and nothing in the cluster can
	// hold the probe's connections.
	Probe = "/usr/local/bin/mxwaf-probe"
	// The proxy's user and group, and the sidecar's user.
	proxyUser   = 101
	sidecarUser = 65532
)

// Config is what every Gateway's objects are made from.
type Config struct {
	Defaults *Defaults
	// Namespace is the control plane's, where everything is made.
	Namespace string
	// KeysSecret, in Namespace, holds the challenge keys, mounted at
	// KeysFile in the pods of the Gateways given them.
	KeysSecret, KeysFile string
}

// Gateway is what one Gateway's objects depend on.
type Gateway struct {
	Namespace, Name string
	// Key is the Gateway's xDS identity: its snapshot's name, and the common
	// name of its client certificate.
	Key string
	// Ports are the distinct ports of its accepted listeners.
	Ports []Port
	// ChallengeKeys: its pods mount the challenge keys.
	ChallengeKeys bool
	// Definitions are the definition ConfigMaps its pods mount, by name.
	Definitions []string
	// Parameters are its GatewayClass's, or nil.
	Parameters *Parameters
	// Class is its GatewayClass's name.
	Class string
	// Addresses are those it asks for by value (RequestedAddresses), which
	// the class allows (AddressProblem).
	Addresses []netip.Addr
	// MaxConnections is its GatewayPolicy's connection cap, or 0. The proxies
	// take the lower of it and the installation's (Defaults.ConnectionLimit),
	// so a Gateway's owner can lower its proxies' cap and never raise it past
	// what their memory limit holds.
	MaxConnections int64
}

// Port is one port of a Gateway's listeners.
type Port struct {
	Port int32
	// Protocol is the listener's, in lower case (http, https, tls, tcp);
	// empty is http.
	Protocol string
}

// Ref is the Gateway as namespace/name.
func (g Gateway) Ref() string { return g.Namespace + "/" + g.Name }

// ConnectionLimit is the connection cap of the Gateway's proxies: the
// installation's, lowered by the Gateway's own when that is lower.
func (g Gateway) ConnectionLimit(d *Defaults) int64 {
	limit := d.ConnectionLimit()
	if g.MaxConnections > 0 {
		limit = min(limit, g.MaxConnections)
	}
	return limit
}

// Objects are one Gateway's objects. Service is nil while no listener is
// accepted (a Service needs a port), PDB while one would block every drain.
type Objects struct {
	Name        string
	Hash        string
	Certificate *Certificate
	Deployment  *appsv1.Deployment
	Service     *corev1.Service
	PDB         *policyv1.PodDisruptionBudget
	// NetworkPolicy is nil when the installation turns them off.
	NetworkPolicy *networkingv1.NetworkPolicy
	// HPA is nil unless the installation turns autoscaling on.
	HPA *autoscalingv2.HorizontalPodAutoscaler
}

// maxName is the longest name made: a Service's, a DNS label.
const maxName = 63

// GatewayHash is the label value standing for a Gateway; see gatewayid.Hash.
func GatewayHash(namespace, name string) string { return gatewayid.Hash(namespace, name) }

// ObjectName is <prefix>-<namespace-name, cut to fit>-<hash>: readable,
// within 63 characters, starting with the prefix's letter. Dots of the
// Gateway's name become dashes; the hash keeps names apart that this makes
// alike.
func ObjectName(prefix, namespace, name string) string {
	hash := GatewayHash(namespace, name)
	room := maxName - len(prefix) - len(hash) - 2
	mid := strings.ReplaceAll(namespace+"-"+name, ".", "-")
	if len(mid) > room {
		mid = mid[:max(room, 0)]
	}
	mid = strings.Trim(mid, "-")
	if mid == "" {
		return prefix + "-" + hash
	}
	return prefix + "-" + mid + "-" + hash
}

// SecretName is the client certificate's Secret.
func SecretName(object string) string { return object + "-xds" }

// labels are every object's; selector, the pods'.
func (c *Config) labels(hash string) map[string]string {
	return map[string]string{
		LabelName:      "mxwaf",
		LabelInstance:  c.Defaults.Release,
		LabelComponent: "gateway",
		LabelManagedBy: ManagedBy,
		LabelGateway:   hash,
	}
}

func (c *Config) selector(hash string) map[string]string {
	return map[string]string{LabelInstance: c.Defaults.Release, LabelComponent: "gateway", LabelGateway: hash}
}

// ManagedSelector selects everything this installation made.
func (c *Config) ManagedSelector() map[string]string {
	return map[string]string{LabelInstance: c.Defaults.Release, LabelManagedBy: ManagedBy}
}

func (c *Config) meta(name, hash string, g Gateway) metav1.ObjectMeta {
	a := map[string]string{AnnotationGatewayRef: g.Ref()}
	if g.Class != "" {
		a[AnnotationGatewayClass] = g.Class
	}
	return metav1.ObjectMeta{Name: name, Namespace: c.Namespace, Labels: c.labels(hash), Annotations: a}
}

// Build makes a Gateway's objects.
func (c *Config) Build(g Gateway) (*Objects, error) {
	d := c.Defaults
	hash := GatewayHash(g.Namespace, g.Name)
	name := ObjectName(d.NamePrefix, g.Namespace, g.Name)
	o := &Objects{Name: name, Hash: hash}

	dur, err := time.ParseDuration(d.XDS.Duration)
	if err != nil {
		return nil, err
	}
	renew, err := time.ParseDuration(d.XDS.RenewBefore)
	if err != nil {
		return nil, err
	}
	o.Certificate = &Certificate{
		ObjectMeta: c.meta(name, hash, g),
		Spec: CertificateSpec{
			SecretName: SecretName(name),
			// So that a Secret left behind can be found by label.
			SecretTemplate: &CertificateSecretMeta{Labels: c.labels(hash)},
			// The one Gateway these proxies may receive or report for.
			CommonName: gatewayid.CommonName(g.Namespace, g.Name),
			Usages:     []string{"client auth"},
			PrivateKey: &CertificatePrivateKey{Algorithm: "ECDSA", Size: 256, RotationPolicy: "Always"},
			Duration:   &metav1.Duration{Duration: dur}, RenewBefore: &metav1.Duration{Duration: renew},
			IssuerRef: CertificateIssuerRefObj{Name: d.XDS.IssuerRef.Name, Kind: d.XDS.IssuerRef.Kind, Group: d.XDS.IssuerRef.Group},
		},
	}
	o.Certificate.SetGroupVersionKind(CertificateGVK)

	dep, err := c.deployment(name, hash, g)
	if err != nil {
		return nil, err
	}
	o.Deployment = dep
	if ports := servicePorts(g.Ports); len(ports) > 0 {
		o.Service = &corev1.Service{
			ObjectMeta: c.meta(name, hash, g),
			Spec:       corev1.ServiceSpec{Type: g.Parameters.serviceType(d.Service.Type), Selector: c.selector(hash), Ports: ports},
		}
		o.Service.Spec.SessionAffinity, o.Service.Spec.SessionAffinityConfig = g.Parameters.Affinity(d.Service.SessionAffinity, d.Service.SessionAffinityTimeoutSeconds)
		if o.Service.Spec.Type == corev1.ServiceTypeLoadBalancer {
			// Written out, the API server's default. With the PROXY protocol
			// Local: under Cluster a node forwarding the connection replaces
			// its source with the node's address, so the proxies' peer check
			// would have to trust the nodes, and through them any pod that
			// can reach a node port. Local keeps the load balancer's address,
			// and sends to nodes with a ready proxy only (the load balancer's
			// health check on healthCheckNodePort says which).
			o.Service.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyCluster
			if d.ProxyProtocol.Enabled {
				o.Service.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
			}
		}
		g.Parameters.requestAddresses(o.Service, g.Addresses)
	}
	// With one replica at the least a budget of one unavailable would block
	// every node drain.
	if lo, _, _ := c.scale(g); d.PodDisruptionBudget && lo > 1 {
		o.PDB = &policyv1.PodDisruptionBudget{
			ObjectMeta: c.meta(name, hash, g),
			Spec: policyv1.PodDisruptionBudgetSpec{
				MaxUnavailable: kptr.To(intstr.FromInt32(1)),
				Selector:       &metav1.LabelSelector{MatchLabels: c.selector(hash)},
			},
		}
	}
	if d.NetworkPolicy {
		o.NetworkPolicy = c.networkPolicy(name, hash, g)
	}
	if lo, hi, auto := c.scale(g); auto {
		o.HPA = &autoscalingv2.HorizontalPodAutoscaler{
			ObjectMeta: c.meta(name, hash, g),
			Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
				ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: name},
				MinReplicas:    kptr.To(lo), MaxReplicas: hi,
				// The proxy container's CPU alone: the events sidecar and the
				// init container have requests of their own, or none, and are
				// not what the load is.
				Metrics: []autoscalingv2.MetricSpec{{
					Type: autoscalingv2.ContainerResourceMetricSourceType,
					ContainerResource: &autoscalingv2.ContainerResourceMetricSource{
						Name: corev1.ResourceCPU, Container: "envoy",
						Target: autoscalingv2.MetricTarget{Type: autoscalingv2.UtilizationMetricType, AverageUtilization: kptr.To(d.Autoscaling.TargetCPUUtilization)},
					},
				}},
			},
		}
	}
	return o, nil
}

// scale is the replicas of a Gateway's proxies: a fixed count, or with
// autoscaling the autoscaler's bounds, where the class's replicas stand for
// the minimum. A class minimum above the installation's maximum is cut to
// it: the platform's bound wins.
func (c *Config) scale(g Gateway) (lo, hi int32, auto bool) {
	d := c.Defaults
	if !d.Autoscaling.Enabled {
		n := g.Parameters.replicas(d.Replicas)
		return n, n, false
	}
	hi = d.Autoscaling.MaxReplicas
	return min(g.Parameters.replicas(d.Autoscaling.MinReplicas), hi), hi, true
}

// networkPolicy admits to the proxies their listener ports from anywhere,
// or with the PROXY protocol from the trusted load balancers only, and the
// statistics and events metrics from the scraper's namespace only; nothing
// else. The readiness probe needs no port (see Probe). One per
// Gateway: its ports are the Gateway's, and it comes and
// goes with the other objects. Egress is left open: backends are anywhere.
func (c *Config) networkPolicy(name, hash string, g Gateway) *networkingv1.NetworkPolicy {
	d := c.Defaults
	tcp := corev1.ProtocolTCP
	port := func(p int32) networkingv1.NetworkPolicyPort {
		return networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: kptr.To(intstr.FromInt32(p))}
	}
	var rules []networkingv1.NetworkPolicyIngressRule
	var listeners []networkingv1.NetworkPolicyPort
	for _, p := range servicePorts(g.Ports) {
		listeners = append(listeners, port(p.Port))
	}
	if len(listeners) > 0 {
		rule := networkingv1.NetworkPolicyIngressRule{Ports: listeners}
		// Envoy believes a PROXY header from any peer: this is what keeps
		// anyone but the load balancers from naming the client address.
		for _, p := range d.ProxyRanges() {
			rule.From = append(rule.From, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: p.String()}})
		}
		rules = append(rules, rule)
	}
	var scrape []networkingv1.NetworkPolicyPort
	if d.Metrics.Enabled {
		scrape = append(scrape, port(d.Metrics.Port))
	}
	if d.Events.Sidecar() {
		scrape = append(scrape, port(d.Events.MetricsPort))
	}
	if ns := d.Metrics.ScraperNamespace; ns != "" && len(scrape) > 0 {
		rules = append(rules, networkingv1.NetworkPolicyIngressRule{
			From:  []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": ns}}}},
			Ports: scrape,
		})
	}
	return &networkingv1.NetworkPolicy{
		ObjectMeta: c.meta(name, hash, g),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: c.selector(hash)},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			// Never nil: an empty list denies all ingress, which is what is
			// meant while nothing is to be reached.
			Ingress: append([]networkingv1.NetworkPolicyIngressRule{}, rules...),
		},
	}
}

// servicePorts maps the Gateway's ports to the Service: the one place a
// listener port becomes a port of the proxies. The proxy listens on the
// listener's own port, which the pod's sysctl lets it bind below 1024
// without privileges; the target is the number, so that a new listener
// port changes the Service alone and no pod.
func servicePorts(ports []Port) []corev1.ServicePort {
	var out []corev1.ServicePort
	seen := map[int32]bool{}
	for _, p := range ports {
		if seen[p.Port] || !validPort(p.Port) {
			continue
		}
		seen[p.Port] = true
		scheme := "http"
		switch p.Protocol {
		case "https", "tls", "tcp":
			scheme = p.Protocol
		}
		out = append(out, corev1.ServicePort{
			Name: scheme + "-" + strconv.Itoa(int(p.Port)), Protocol: corev1.ProtocolTCP,
			Port: p.Port, TargetPort: intstr.FromInt32(p.Port),
		})
	}
	slices.SortFunc(out, func(a, b corev1.ServicePort) int { return int(a.Port - b.Port) })
	return out
}

func restricted() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: kptr.To(false),
		ReadOnlyRootFilesystem:   kptr.To(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
}

func (c *Config) deployment(name, hash string, g Gateway) (*appsv1.Deployment, error) {
	d := c.Defaults
	ev := d.Events
	sidecar := ev.Sidecar()
	serving := d.GracefulShutdown.DelaySeconds + d.GracefulShutdown.DrainSeconds
	// With the events sidecar: it keeps receiving while the proxy still
	// decides requests, then has 15 seconds to send what it holds.
	grace := serving + 5
	if sidecar {
		grace = serving + 20
	}
	sysctls := []corev1.Sysctl{
		// Lets the unprivileged proxy bind the Gateway's ports, 80 and 443
		// among them, without any capability; a namespaced, safe sysctl.
		// Clusters that forbid it cannot run listeners below 1024.
		{Name: "net.ipv4.ip_unprivileged_port_start", Value: "0"},
	}
	if sidecar && ev.MaxDatagramQueue > 0 {
		// Unsafe: the kubelet must allow it (--allowed-unsafe-sysctls).
		sysctls = append(sysctls, corev1.Sysctl{Name: "net.unix.max_dgram_qlen", Value: strconv.Itoa(int(ev.MaxDatagramQueue))})
	}

	renderCmd := []string{
		"/usr/local/bin/mxwaf-render",
		"-ads-gateway=" + g.Key,
		"-ads-node=$(POD_NAME)",
		"-ads-host=" + d.XDS.Host,
		"-ads-port=" + strconv.Itoa(int(d.XDS.Port)),
		"-ads-cert=" + xdsDir + "/tls.crt",
		"-ads-key=" + xdsDir + "/tls.key",
		"-ads-ca=" + xdsDir + "/ca.crt",
		"-max-connections=" + strconv.FormatInt(g.ConnectionLimit(d), 10),
	}
	// Validate refuses the guard without a memory limit. The limit goes in as
	// a number because a heap monitor needs it, and the bootstrap is rendered
	// in another container than the proxy's, with another cgroup.
	if mem, ok := d.Resources.Limits[corev1.ResourceMemory]; d.MemoryGuard && ok && mem.Value() > 0 {
		renderCmd = append(renderCmd, "-memory-guard", "-memory-limit="+strconv.FormatInt(mem.Value(), 10))
	}
	// Always: the readiness probe asks it.
	renderCmd = append(renderCmd, "-admin-socket="+adminSocket)
	if d.Metrics.Enabled {
		renderCmd = append(renderCmd, "-stats-port="+strconv.Itoa(int(d.Metrics.Port)))
	}
	renderCmd = append(renderCmd, "-o="+bootstrapDir+"/bootstrap.json")

	envoyCmd := []string{"envoy", "--config-path", bootstrapDir + "/bootstrap.json", "--drain-time-s", strconv.FormatInt(d.GracefulShutdown.DrainSeconds, 10)}
	if n := workers(d); n > 0 {
		envoyCmd = append(envoyCmd, "--concurrency", strconv.Itoa(int(n)))
	}
	// Informational: listener ports are not listed, so that they change the
	// Service alone. These are the proxy's own, named for the PodMonitor.
	var ports []corev1.ContainerPort
	if d.Metrics.Enabled {
		ports = append(ports, corev1.ContainerPort{Name: "stats", ContainerPort: d.Metrics.Port, Protocol: corev1.ProtocolTCP})
	}
	mounts := []corev1.VolumeMount{
		{Name: "bootstrap", MountPath: bootstrapDir, ReadOnly: true},
		{Name: "xds", MountPath: xdsDir, ReadOnly: true},
	}
	if sidecar {
		// Sending to a socket needs no write access to the mount.
		mounts = append(mounts, corev1.VolumeMount{Name: "events", MountPath: eventsMount, ReadOnly: true})
	}
	// The admin socket's own directory, in this container only: the admin
	// interface can dump keys and stop the proxy.
	mounts = append(mounts, corev1.VolumeMount{Name: "admin", MountPath: adminDir})
	if g.ChallengeKeys {
		mounts = append(mounts, corev1.VolumeMount{Name: "challenge-keys", MountPath: path.Dir(c.KeysFile), ReadOnly: true})
	}
	defs := slices.Clone(g.Definitions)
	slices.Sort(defs)
	defs = slices.Compact(defs)
	for i, cm := range defs {
		// Numbered: a ConfigMap's name may hold dots.
		mounts = append(mounts, corev1.VolumeMount{Name: "openapi-" + strconv.Itoa(i), MountPath: DefinitionDir + "/" + cm, ReadOnly: true})
	}

	containers := []corev1.Container{{
		Name: "envoy", Image: d.Images.Gateway, ImagePullPolicy: d.Images.PullPolicy,
		Command: envoyCmd, Ports: ports,
		// The admin interface's /ready, by mxwaf-probe over the admin
		// socket, run in this container as this container's user (the
		// socket is 0600). Up once the first configuration is in, down while
		// draining. The timeout is above the probe's own 2 seconds; the
		// admin interface answers one request at a time, so a stats scrape
		// in flight delays a probe by as long as it takes.
		ReadinessProbe: &corev1.Probe{
			ProbeHandler:  corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{Probe, adminSocket}}},
			PeriodSeconds: 10, TimeoutSeconds: 3, FailureThreshold: 3, SuccessThreshold: 1,
		},
		Lifecycle: &corev1.Lifecycle{
			// Keep serving while load balancers take the pod out, then drain
			// over the admin socket and wait out the drain. Envoy does not
			// drain on SIGTERM: it exits at once and requests in flight on
			// keep-alive connections are cut (measured on Envoy 1.39.4).
			// The grace period covers both waits.
			PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{
				Probe, "drain", adminSocket,
				strconv.FormatInt(d.GracefulShutdown.DelaySeconds, 10),
				strconv.FormatInt(d.GracefulShutdown.DrainSeconds, 10),
			}}},
		},
		Resources:       *d.Resources.DeepCopy(),
		SecurityContext: restricted(),
		VolumeMounts:    mounts,
	}}
	if sidecar {
		containers = append(containers, c.eventsSidecar(serving, g.Key))
	}

	volumes := []corev1.Volume{
		{Name: "bootstrap", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: kptr.To(mustQuantity("1Mi"))}}},
		{Name: "xds", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: SecretName(name)}}},
		{Name: "admin", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory, SizeLimit: kptr.To(mustQuantity("1Mi"))}}},
	}
	if g.ChallengeKeys {
		// Optional: a gateway must not wait for the keys to start; the
		// control plane names the file only once it holds keys. The
		// default mode: a tighter one needs an fsGroup, which would also
		// make the events socket's directory writable by the proxy.
		volumes = append(volumes, corev1.Volume{Name: "challenge-keys", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: c.KeysSecret, Optional: kptr.To(true),
			Items: []corev1.KeyToPath{{Key: keysDataKey, Path: path.Base(c.KeysFile)}},
		}}})
	}
	for i, cm := range defs {
		volumes = append(volumes, corev1.Volume{Name: "openapi-" + strconv.Itoa(i), VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: cm},
		}}})
	}
	if sidecar {
		volumes = append(volumes, corev1.Volume{Name: "events", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory, SizeLimit: kptr.To(mustQuantity("1Mi"))}}})
		if s := ev.Kafka.TLS.SecretName; ev.Kafka.Enabled && s != "" {
			volumes = append(volumes, corev1.Volume{Name: "kafka-tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: s}}})
		}
		if s := ev.Kafka.SASL.SecretName; ev.Kafka.Enabled && s != "" {
			volumes = append(volumes, corev1.Volume{Name: "kafka-sasl", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: s}}})
		}
	}

	pod := corev1.PodSpec{
		AutomountServiceAccountToken:  kptr.To(false),
		TerminationGracePeriodSeconds: kptr.To(grace),
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot:   kptr.To(true),
			RunAsUser:      kptr.To(int64(proxyUser)),
			RunAsGroup:     kptr.To(int64(proxyUser)),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			Sysctls:        sysctls,
		},
		InitContainers: []corev1.Container{{
			// The bootstrap is written by the control plane's own code.
			Name: "bootstrap", Image: d.Images.ControlPlane, ImagePullPolicy: d.Images.PullPolicy,
			Command: renderCmd,
			Env: []corev1.EnvVar{
				{Name: "POD_NAME", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}},
			},
			Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceCPU: mustQuantity("10m"), corev1.ResourceMemory: mustQuantity("16Mi")},
				Limits:   corev1.ResourceList{corev1.ResourceMemory: mustQuantity("64Mi")},
			},
			SecurityContext: restricted(),
			VolumeMounts:    []corev1.VolumeMount{{Name: "bootstrap", MountPath: bootstrapDir}},
		}},
		Containers: containers,
		Volumes:    volumes,
	}
	digest, err := configDigest(d, g, defs)
	if err != nil {
		return nil, err
	}
	labels := c.labels(hash)
	// The class's, if it says; outside the pod template, so a change scales
	// and rolls nothing. With autoscaling none: the autoscaler sets it, and
	// an update keeps what it set (setSpec).
	var replicas *int32
	if n, _, auto := c.scale(g); !auto {
		replicas = kptr.To(n)
	}
	return &appsv1.Deployment{
		ObjectMeta: c.meta(name, hash, g),
		Spec: appsv1.DeploymentSpec{
			Replicas: replicas,
			// A new proxy is ready before an old one stops, so that a single
			// replica is never gone during a rollout.
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RollingUpdateDeploymentStrategyType, RollingUpdate: &appsv1.RollingUpdateDeployment{
				MaxUnavailable: kptr.To(intstr.FromInt32(0)), MaxSurge: kptr.To(intstr.FromInt32(1)),
			}},
			Selector: &metav1.LabelSelector{MatchLabels: c.selector(hash)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: map[string]string{AnnotationGatewayRef: g.Ref(), AnnotationConfigDigest: digest}},
				Spec:       pod,
			},
		},
	}, nil
}

func mustQuantity(s string) resource.Quantity { return resource.MustParse(s) }

// keysDataKey is the key file's entry in the key Secret (keyrotation.DataKey).
const keysDataKey = "keys"

func (c *Config) eventsSidecar(serving int64, key string) corev1.Container {
	ev := c.Defaults.Events
	k := ev.Kafka
	args := []string{"/usr/local/bin/mxwaf-events", "-socket=" + ev.Socket}
	if k.Enabled {
		args = append(args, "-brokers="+k.Brokers, "-topic="+k.Topic)
		if k.Plaintext {
			args = append(args, "-plaintext")
		}
		if k.TLS.SecretName != "" {
			args = append(args, "-tls-ca="+kafkaTLSDir+"/ca.crt")
			if k.TLS.ClientCertificate {
				args = append(args, "-tls-cert="+kafkaTLSDir+"/tls.crt", "-tls-key="+kafkaTLSDir+"/tls.key")
			}
		}
		if k.TLS.ServerName != "" {
			args = append(args, "-tls-server-name="+k.TLS.ServerName)
		}
		if k.SASL.Mechanism != "" {
			args = append(args, "-sasl="+k.SASL.Mechanism, "-sasl-user-file="+kafkaSASLDir+"/username", "-sasl-password-file="+kafkaSASLDir+"/password")
		}
	}
	if ev.Store.Enabled {
		// The Gateway's own client certificate: the store records the
		// gateway claimed only when the certificate's common name is its.
		args = append(args, "-store-url="+ev.Store.URL, "-store-gateway="+key, "-store-ca="+xdsDir+"/ca.crt", "-store-cert="+xdsDir+"/tls.crt", "-store-key="+xdsDir+"/tls.key")
		if ev.Store.All {
			args = append(args, "-store-all")
		}
	}
	args = append(args,
		"-max-buffered="+strconv.FormatInt(ev.MaxBuffered, 10),
		"-max-buffered-bytes="+strconv.FormatInt(ev.MaxBufferedBytes, 10),
		"-delivery-timeout="+ev.DeliveryTimeout,
		"-drain="+strconv.FormatInt(serving, 10)+"s",
		"-metrics-listen=:"+strconv.Itoa(int(ev.MetricsPort)),
	)
	mounts := []corev1.VolumeMount{
		// Not under /run/mxwaf: the admin socket's directory is mounted
		// there in the proxy's container alone.
		{Name: "events", MountPath: eventsMount},
	}
	if ev.Store.Enabled {
		mounts = append(mounts, corev1.VolumeMount{Name: "xds", MountPath: xdsDir, ReadOnly: true})
	}
	if k.Enabled && k.TLS.SecretName != "" {
		mounts = append(mounts, corev1.VolumeMount{Name: "kafka-tls", MountPath: kafkaTLSDir, ReadOnly: true})
	}
	if k.Enabled && k.SASL.SecretName != "" {
		mounts = append(mounts, corev1.VolumeMount{Name: "kafka-sasl", MountPath: kafkaSASLDir, ReadOnly: true})
	}
	sc := restricted()
	// Its own user, so that the socket's directory is writable by it alone;
	// the proxy's group, so that the proxy may send.
	sc.RunAsUser, sc.RunAsGroup = kptr.To(int64(sidecarUser)), kptr.To(int64(proxyUser))
	limit := ev.Resources.Limits[corev1.ResourceMemory]
	return corev1.Container{
		Name: "events", Image: c.Defaults.Images.ControlPlane, ImagePullPolicy: c.Defaults.Images.PullPolicy,
		Command:         args,
		Env:             []corev1.EnvVar{{Name: "GOMEMLIMIT", Value: strconv.FormatInt(goMemLimit(limit), 10)}},
		Ports:           []corev1.ContainerPort{{Name: "events-metrics", ContainerPort: ev.MetricsPort, Protocol: corev1.ProtocolTCP}},
		Resources:       *ev.Resources.DeepCopy(),
		SecurityContext: sc,
		VolumeMounts:    mounts,
	}
}

// configDigest stands for everything the pods are made from: the defaults,
// the definitions mounted, and whether the keys are. Listener ports are
// not part of it: they change the Service, not the pods. Nor are the
// settings that reach the proxies over xDS or other objects alone (access
// log, tracing with its CA, compression, PROXY protocol, autoscaling, the
// Service's session affinity): turning one on rolls no pod and closes no
// connection.
func configDigest(d *Defaults, g Gateway, defs []string) (string, error) {
	pods := *d
	pods.AccessLog, pods.Compression, pods.ProxyProtocol, pods.Autoscaling = AccessLog{}, Compression{}, ProxyProtocol{}, Autoscaling{}
	pods.Tracing = Tracing{}
	pods.Service.SessionAffinity, pods.Service.SessionAffinityTimeoutSeconds = "", 0
	data, err := json.Marshal(struct {
		Defaults    *Defaults `json:"defaults"`
		Gateway     string    `json:"gateway"`
		Definitions []string  `json:"definitions"`
		Keys        bool      `json:"keys"`
	}{&pods, g.Key, defs, g.ChallengeKeys})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16]), nil
}

// SpecHash is the digest an object is written with; see AnnotationSpecHash.
func SpecHash(labels, annotations map[string]string, spec any) (string, error) {
	data, err := json.Marshal(struct {
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
		Spec        any               `json:"spec"`
	}{labels, annotations, spec})
	if err != nil {
		return "", fmt.Errorf("digesting: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16]), nil
}

// workers is the proxy's worker thread count: Concurrency when set, else
// the container's CPU limit rounded down, at least 1. Envoy's own default
// is one per CPU of the node, which a CPU limit does not change: on a large
// node the workers would outnumber the cores the container may use, and
// contend for them. Without a limit it stays Envoy's choice (0).
func workers(d *Defaults) int32 {
	if d.Concurrency > 0 {
		return d.Concurrency
	}
	limit, ok := d.Resources.Limits[corev1.ResourceCPU]
	if !ok {
		return 0
	}
	return int32(min(max(limit.MilliValue()/1000, 1), maxConcurrency))
}
