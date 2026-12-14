package provision

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
)

func config(t *testing.T) *Config {
	return &Config{Defaults: sample(t), Namespace: "mxwaf-system", KeysSecret: "mxwaf-challenge-keys", KeysFile: "/etc/mxwaf/challenge/keys"}
}

func edge() Gateway {
	return Gateway{Namespace: "infra", Name: "edge", Key: "infra.edge", Ports: []Port{{Port: 443, Protocol: "https"}, {Port: 80}}}
}

func TestObjectName(t *testing.T) {
	label := regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)
	long := strings.Repeat("n", 63)
	for _, c := range [][2]string{{"infra", "edge"}, {long, strings.Repeat("g", 253)}, {"a", "b.c.d"}, {"x", "-"}} {
		// The longest prefix the defaults take, too.
		if n := ObjectName("p"+strings.Repeat("x", 29), c[0], c[1]); len(n) > 63 || !label.MatchString(n) {
			t.Errorf("long prefix %v: %q", c, n)
		}
		n := ObjectName("mxwaf-gw", c[0], c[1])
		if len(n) > 63 || !label.MatchString(n) || len(validation.IsDNS1035Label(n)) > 0 {
			t.Errorf("%v: %q", c, n)
		}
		if !strings.HasSuffix(n, "-"+GatewayHash(c[0], c[1])) {
			t.Errorf("%q has no hash", n)
		}
	}
	if got := ObjectName("mxwaf-gw", "infra", "edge"); got != "mxwaf-gw-infra-edge-"+GatewayHash("infra", "edge") {
		t.Errorf("%q", got)
	}
	// Alike once joined, told apart by the hash of namespace/name.
	if ObjectName("p", "a-b", "c") == ObjectName("p", "a", "b-c") || ObjectName("p", "a", "b.c") == ObjectName("p", "a", "b-c") {
		t.Error("names collide")
	}
	if h := GatewayHash("infra", "edge"); len(h) != 16 || GatewayHash("infra", "edge") != h || GatewayHash("infra", "edgf") == h {
		t.Errorf("hash %q", h)
	}
}

func TestBuildCertificate(t *testing.T) {
	c := config(t)
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	cert := o.Certificate
	s := cert.Spec
	if cert.Namespace != "mxwaf-system" || s.CommonName != gatewayid.CommonName("infra", "edge") || o.Name != "mxwaf-gw-infra-edge-e138d4a8adfc86a1" || !slices.Equal(s.Usages, []string{"client auth"}) ||
		*s.PrivateKey != (CertificatePrivateKey{Algorithm: "ECDSA", Size: 256, RotationPolicy: "Always"}) ||
		s.IssuerRef != (CertificateIssuerRefObj{Name: "mxwaf-xds-ca", Kind: "Issuer", Group: "cert-manager.io"}) ||
		s.SecretName != o.Name+"-xds" || s.Duration.Hours() != 2160 || s.RenewBefore.Hours() != 360 {
		t.Errorf("certificate %+v", s)
	}
	if cert.GroupVersionKind() != CertificateGVK || s.SecretTemplate.Labels[LabelManagedBy] != ManagedBy {
		t.Errorf("certificate kind or secret labels %v %v", cert.GroupVersionKind(), s.SecretTemplate)
	}
	for _, obj := range []map[string]string{cert.Labels, o.Deployment.Labels, o.Service.Labels, o.PDB.Labels} {
		if obj[LabelManagedBy] != ManagedBy || obj[LabelComponent] != "gateway" || obj[LabelName] != "mxwaf" || obj[LabelInstance] != "mxwaf" || obj[LabelGateway] != o.Hash {
			t.Errorf("labels %v", obj)
		}
	}
	if cert.Annotations[AnnotationGatewayRef] != "infra/edge" || o.Deployment.Annotations[AnnotationGatewayRef] != "infra/edge" {
		t.Error("no gateway reference")
	}
}

func container(t *testing.T, pod corev1.PodSpec, name string) corev1.Container {
	t.Helper()
	for _, c := range pod.Containers {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no container %s", name)
	return corev1.Container{}
}

func volume(pod corev1.PodSpec, name string) *corev1.Volume {
	for i := range pod.Volumes {
		if pod.Volumes[i].Name == name {
			return &pod.Volumes[i]
		}
	}
	return nil
}

func checkRestricted(t *testing.T, name string, sc *corev1.SecurityContext) {
	t.Helper()
	if sc == nil || !*sc.ReadOnlyRootFilesystem || *sc.AllowPrivilegeEscalation || !slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(sc.Capabilities.Add) != 0 || sc.Privileged != nil {
		t.Errorf("%s: security context %+v", name, sc)
	}
}

func TestBuildDeployment(t *testing.T) {
	c := config(t)
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	dep := o.Deployment
	pod := dep.Spec.Template.Spec
	if *dep.Spec.Replicas != 2 || dep.Namespace != "mxwaf-system" || dep.Spec.Selector.MatchLabels[LabelGateway] != o.Hash ||
		dep.Spec.Template.Labels[LabelGateway] != o.Hash || dep.Spec.Template.Labels[LabelComponent] != "gateway" {
		t.Errorf("deployment %+v", dep.ObjectMeta)
	}
	psc := pod.SecurityContext
	if *pod.AutomountServiceAccountToken || !*psc.RunAsNonRoot || *psc.RunAsUser != 101 || *psc.RunAsGroup != 101 ||
		psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault || psc.FSGroup != nil || pod.HostNetwork || pod.ServiceAccountName != "" {
		t.Errorf("pod security %+v", psc)
	}
	if !slices.Equal(psc.Sysctls, []corev1.Sysctl{{Name: "net.ipv4.ip_unprivileged_port_start", Value: "0"}}) {
		t.Errorf("sysctls %v", psc.Sysctls)
	}
	// delay + drain, and 20 seconds for the events sidecar.
	if *pod.TerminationGracePeriodSeconds != 50 {
		t.Errorf("grace %d", *pod.TerminationGracePeriodSeconds)
	}
	init := pod.InitContainers[0]
	want := []string{"/usr/local/bin/mxwaf-render", "-ads-gateway=infra.edge", "-ads-node=$(POD_NAME)", "-ads-host=mxwaf-controlplane.mxwaf-system.svc", "-ads-port=18000",
		"-ads-cert=/etc/mxwaf/xds/tls.crt", "-ads-key=/etc/mxwaf/xds/tls.key", "-ads-ca=/etc/mxwaf/xds/ca.crt", "-max-connections=696", "-memory-guard", "-memory-limit=2147483648",
		"-admin-socket=/run/mxwaf/admin/admin.sock", "-stats-port=19001", "-o=/etc/mxwaf/bootstrap/bootstrap.json"}
	if !slices.Equal(init.Command, want) || init.Image != "mxwaf-controlplane:0.1.0" || init.Env[0].ValueFrom.FieldRef.FieldPath != "metadata.name" || len(init.Env) != 1 {
		t.Errorf("init %v", init.Command)
	}
	checkRestricted(t, "init", init.SecurityContext)
	envoy := container(t, pod, "envoy")
	if !slices.Equal(envoy.Command, []string{"envoy", "--config-path", "/etc/mxwaf/bootstrap/bootstrap.json", "--drain-time-s", "20"}) || envoy.Image != "mxwaf-gateway:0.1.0" {
		t.Errorf("envoy %v", envoy.Command)
	}
	checkRestricted(t, "envoy", envoy.SecurityContext)
	if envoy.SecurityContext.RunAsUser != nil {
		t.Error("envoy runs as another user than the pod's")
	}
	// The listeners' ports are not the container's: they change the Service only.
	for _, p := range envoy.Ports {
		if p.ContainerPort == 80 || p.ContainerPort == 443 {
			t.Errorf("listener port %d on the container", p.ContainerPort)
		}
	}
	// The probe goes through the admin socket, not a port; its timeout is
	// above the binary's own 2 seconds.
	rp := envoy.ReadinessProbe
	if rp.Exec == nil || !slices.Equal(rp.Exec.Command, []string{"/usr/local/bin/mxwaf-probe", "/run/mxwaf/admin/admin.sock"}) || rp.HTTPGet != nil || rp.TCPSocket != nil ||
		rp.TimeoutSeconds != 3 || rp.FailureThreshold != 3 || rp.PeriodSeconds != 10 {
		t.Errorf("probe %+v", rp)
	}
	if len(envoy.Ports) != 1 || envoy.Ports[0].Name != "stats" {
		t.Errorf("ports %+v", envoy.Ports)
	}
	// Envoy does not drain on SIGTERM; the hook drains it after the delay.
	pre := envoy.Lifecycle.PreStop
	if pre.Sleep != nil || pre.Exec == nil || !slices.Equal(pre.Exec.Command, []string{"/usr/local/bin/mxwaf-probe", "drain", "/run/mxwaf/admin/admin.sock", "10", "20"}) ||
		envoy.Resources.Limits.Memory().String() != "2Gi" {
		t.Errorf("preStop or resources %+v", envoy)
	}
	mounts := map[string]corev1.VolumeMount{}
	for _, m := range envoy.VolumeMounts {
		mounts[m.Name] = m
	}
	if !mounts["bootstrap"].ReadOnly || !mounts["xds"].ReadOnly || !mounts["events"].ReadOnly || mounts["admin"].MountPath != "/run/mxwaf/admin" {
		t.Errorf("envoy mounts %v", mounts)
	}
	if _, ok := mounts["challenge-keys"]; ok || volume(pod, "challenge-keys") != nil {
		t.Error("keys mounted for a Gateway not given them")
	}
	if v := volume(pod, "xds"); v.Secret.SecretName != o.Name+"-xds" {
		t.Errorf("xds volume %+v", v)
	}
	if v := volume(pod, "admin"); v.EmptyDir.Medium != corev1.StorageMediumMemory {
		t.Errorf("admin volume %+v", v)
	}
	// The admin socket is in the proxy's container only.
	ev := container(t, pod, "events")
	for _, m := range ev.VolumeMounts {
		if m.Name == "admin" || strings.HasPrefix(m.MountPath, "/run/mxwaf/") {
			t.Errorf("sidecar mounts %v", m)
		}
	}
	checkRestricted(t, "events", ev.SecurityContext)
	if *ev.SecurityContext.RunAsUser != 65532 || *ev.SecurityContext.RunAsGroup != 101 {
		t.Errorf("sidecar user %+v", ev.SecurityContext)
	}
	args := strings.Join(ev.Command, " ")
	for _, a := range []string{"-socket=/run/mxwaf-events/events/events.sock", "-brokers=kafka-0:9093,kafka-1:9093", "-topic=mxwaf-events", "-tls-ca=/etc/mxwaf/kafka-tls/ca.crt",
		"-tls-cert=/etc/mxwaf/kafka-tls/tls.crt", "-sasl=scram-sha-512", "-sasl-password-file=/etc/mxwaf/kafka-sasl/password",
		"-store-url=https://mxwaf-eventstore.mxwaf-system.svc:8443/v1/events", "-store-gateway=infra.edge", "-store-cert=/etc/mxwaf/xds/tls.crt", "-drain=30s", "-metrics-listen=:9102", "-delivery-timeout=2m"} {
		if !strings.Contains(args, a) {
			t.Errorf("sidecar lacks %s: %s", a, args)
		}
	}
	if strings.Contains(args, "-plaintext") || strings.Contains(args, "-store-all") {
		t.Errorf("sidecar %s", args)
	}
	if ev.Env[0].Name != "GOMEMLIMIT" || ev.Env[0].Value != "456340275" {
		t.Errorf("GOMEMLIMIT %v", ev.Env)
	}
	if v := volume(pod, "kafka-sasl"); v == nil || v.Secret.SecretName != "kafka-sasl" {
		t.Error("no SASL volume")
	}
	if v := volume(pod, "openapi-0"); v != nil {
		t.Error("a definition mounted that the Gateway was not given")
	}
}

func TestBuildKeysAndDefinitions(t *testing.T) {
	c := config(t)
	g := edge()
	g.ChallengeKeys = true
	g.Definitions = []string{"shop.api", "billing"}
	o, err := c.Build(g)
	if err != nil {
		t.Fatal(err)
	}
	pod := o.Deployment.Spec.Template.Spec
	v := volume(pod, "challenge-keys")
	if v == nil || v.Secret.SecretName != "mxwaf-challenge-keys" || !*v.Secret.Optional || len(v.Secret.Items) != 1 ||
		v.Secret.Items[0] != (corev1.KeyToPath{Key: "keys", Path: "keys"}) || v.Secret.DefaultMode != nil {
		t.Errorf("keys volume %+v", v)
	}
	envoy := container(t, pod, "envoy")
	paths := map[string]string{}
	for _, m := range envoy.VolumeMounts {
		paths[m.Name] = m.MountPath
	}
	if paths["challenge-keys"] != "/etc/mxwaf/challenge" || paths["openapi-0"] != "/etc/mxwaf/openapi/billing" || paths["openapi-1"] != "/etc/mxwaf/openapi/shop.api" {
		t.Errorf("mounts %v", paths)
	}
	if v := volume(pod, "openapi-1"); v.ConfigMap.Name != "shop.api" {
		t.Errorf("definition volume %+v", v)
	}
	for _, c := range pod.Containers {
		if c.Name != "envoy" {
			for _, m := range c.VolumeMounts {
				if m.Name == "challenge-keys" {
					t.Error("keys mounted in the sidecar")
				}
			}
		}
	}
}

func TestBuildDigestAndPorts(t *testing.T) {
	c := config(t)
	base, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	digest := func(g Gateway) string {
		o, err := c.Build(g)
		if err != nil {
			t.Fatal(err)
		}
		return o.Deployment.Spec.Template.Annotations[AnnotationConfigDigest]
	}
	first := base.Deployment.Spec.Template.Annotations[AnnotationConfigDigest]
	g := edge()
	g.Ports = []Port{{Port: 8080}}
	if digest(g) != first {
		t.Error("a listener port change rolls the pods")
	}
	g = edge()
	g.ChallengeKeys = true
	if digest(g) == first {
		t.Error("the keys do not roll the pods")
	}
	g = edge()
	g.Definitions = []string{"a"}
	if digest(g) == first {
		t.Error("a definition does not roll the pods")
	}
	ports := base.Service.Spec.Ports
	if len(ports) != 2 || ports[0].Name != "http-80" || ports[0].TargetPort.IntValue() != 80 || ports[1].Name != "https-443" || ports[1].Port != 443 ||
		ports[0].Protocol != corev1.ProtocolTCP || base.Service.Spec.Type != corev1.ServiceTypeLoadBalancer {
		t.Errorf("service %+v", base.Service.Spec)
	}
	if base.Service.Spec.Selector[LabelGateway] != base.Hash || len(base.Service.Spec.Selector) != 3 {
		t.Errorf("selector %v", base.Service.Spec.Selector)
	}
	if base.PDB.Spec.MaxUnavailable.IntValue() != 1 {
		t.Error("PDB")
	}
	g = edge()
	g.Ports = nil
	if o, _ := c.Build(g); o.Service != nil {
		t.Error("a Service without ports")
	}
	c.Defaults.Replicas = 1
	if o, _ := c.Build(edge()); o.PDB != nil {
		t.Error("a PDB for one replica would block every drain")
	}
}

func TestBuildWithoutSidecar(t *testing.T) {
	c := config(t)
	c.Defaults.Events.Kafka.Enabled, c.Defaults.Events.Store.Enabled = false, false
	c.Defaults.Metrics.Enabled = false
	c.Defaults.Events.MaxDatagramQueue = 64
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	pod := o.Deployment.Spec.Template.Spec
	if len(pod.Containers) != 1 || volume(pod, "events") != nil || *pod.TerminationGracePeriodSeconds != 35 || len(pod.SecurityContext.Sysctls) != 1 {
		t.Errorf("pod %+v", pod)
	}
	if slices.Contains(pod.InitContainers[0].Command, "-stats-port=19001") {
		t.Error("stats without metrics")
	}
}

func TestBuildNetworkPolicy(t *testing.T) {
	c := config(t)
	c.Defaults.NetworkPolicy = true
	c.Defaults.Metrics.ScraperNamespace = "monitoring"
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	np := o.NetworkPolicy
	if np == nil || np.Namespace != "mxwaf-system" || np.Name != o.Name || np.Spec.PodSelector.MatchLabels[LabelGateway] != o.Hash ||
		!slices.Equal(np.Spec.PolicyTypes, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}) || len(np.Spec.Egress) != 0 {
		t.Fatalf("%+v", np)
	}
	if len(np.Spec.Ingress) != 2 {
		t.Fatalf("rules %+v", np.Spec.Ingress)
	}
	open := np.Spec.Ingress[0]
	if len(open.From) != 0 || len(open.Ports) != 2 || open.Ports[0].Port.IntValue() != 80 || open.Ports[1].Port.IntValue() != 443 || *open.Ports[0].Protocol != corev1.ProtocolTCP {
		t.Errorf("listener rule %+v", open)
	}
	scrape := np.Spec.Ingress[1]
	if len(scrape.From) != 1 || scrape.From[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "monitoring" || scrape.From[0].PodSelector != nil ||
		len(scrape.Ports) != 2 || scrape.Ports[0].Port.IntValue() != 19001 || scrape.Ports[1].Port.IntValue() != 9102 {
		t.Errorf("scrape rule %+v", scrape)
	}
	// No scraper: no metrics rule. No listener: no rule at all, so nothing gets in.
	c.Defaults.Metrics.ScraperNamespace = ""
	g := edge()
	g.Ports = nil
	o, _ = c.Build(g)
	if len(o.NetworkPolicy.Spec.Ingress) != 0 {
		t.Errorf("%+v", o.NetworkPolicy.Spec.Ingress)
	}
	c.Defaults.NetworkPolicy = false
	if o, _ := c.Build(edge()); o.NetworkPolicy != nil {
		t.Error("a policy while they are off")
	}
}

func TestParseParameters(t *testing.T) {
	cm := func(data map[string]string) *corev1.ConfigMap { return &corev1.ConfigMap{Data: data} }
	p, err := ParseParameters(cm(map[string]string{ParametersKey: `{"service":{"type":"ClusterIP"},"replicas":1}`}))
	if err != nil || *p.Service.Type != corev1.ServiceTypeClusterIP || *p.Replicas != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := ParseParameters(cm(map[string]string{ParametersKey: `{}`})); err != nil || p.Service != nil || p.Replicas != nil ||
		len(p.AddressCIDRs) != 0 || len(p.External.Hosts) != 0 || len(p.External.CIDRs) != 0 {
		t.Errorf("empty: %+v %v", p, err)
	}
	p, err = ParseParameters(cm(map[string]string{ParametersKey: `{"service":{"loadBalancerIPAnnotation":"lb.example/ips"},` +
		`"addresses":{"cidrs":["192.0.2.0/24"]},"externalBackends":{"hosts":["api.example.com","*.corp.example:5432"],"cidrs":["203.0.113.0/24","2001:db8::/32"],"endpointCIDRs":["198.51.100.0/24"]}}`}))
	if err != nil || p.Service.LoadBalancerIPAnnotation != "lb.example/ips" || len(p.AddressCIDRs) != 1 || len(p.External.Hosts) != 2 ||
		!p.External.Hosts.Allows("api.example.com", 443) || !p.External.Hosts.Allows("db.corp.example", 5432) || len(p.External.CIDRs) != 2 || len(p.External.EndpointCIDRs) != 1 {
		t.Errorf("addresses and external backends: %+v %v", p, err)
	}
	for name, c := range map[string]*corev1.ConfigMap{
		"unknown field":      cm(map[string]string{ParametersKey: `{"replicas":1,"image":"x"}`}),
		"unknown nested":     cm(map[string]string{ParametersKey: `{"service":{"type":"ClusterIP","annotations":{}}}`}),
		"other key":          cm(map[string]string{ParametersKey: `{}`, "extra": "1"}),
		"no key":             cm(map[string]string{}),
		"binary":             {Data: map[string]string{ParametersKey: `{}`}, BinaryData: map[string][]byte{"x": nil}},
		"replicas 0":         cm(map[string]string{ParametersKey: `{"replicas":0}`}),
		"replicas 33":        cm(map[string]string{ParametersKey: `{"replicas":33}`}),
		"replicas string":    cm(map[string]string{ParametersKey: `{"replicas":"2"}`}),
		"replicas float":     cm(map[string]string{ParametersKey: `{"replicas":1.5}`}),
		"type":               cm(map[string]string{ParametersKey: `{"service":{"type":"ExternalName"}}`}),
		"type missing":       cm(map[string]string{ParametersKey: `{"service":{}}`}),
		"type number":        cm(map[string]string{ParametersKey: `{"service":{"type":1}}`}),
		"two values":         cm(map[string]string{ParametersKey: `{}{}`}),
		"not json":           cm(map[string]string{ParametersKey: `replicas: 1`}),
		"too large":          cm(map[string]string{ParametersKey: `{"replicas":1` + strings.Repeat(" ", 17000) + `}`}),
		"trace":              cm(map[string]string{ParametersKey: `{"http":{"extraMethods":["TRACE"]}}`}),
		"connect":            cm(map[string]string{ParametersKey: `{"http":{"extraMethods":["CONNECT"]}}`}),
		"custom method":      cm(map[string]string{ParametersKey: `{"http":{"extraMethods":["PURGE"]}}`}),
		"http unknown":       cm(map[string]string{ParametersKey: `{"http":{"defaultHost":"x"}}`}),
		"page 403":           cm(map[string]string{ParametersKey: `{}`, "errorPage.403.html": "x"}),
		"page 401":           cm(map[string]string{ParametersKey: `{}`, "errorPage.401.html": "x"}),
		"page type":          cm(map[string]string{ParametersKey: `{}`, "errorPage.503.svg": "x"}),
		"page twice":         cm(map[string]string{ParametersKey: `{}`, "errorPage.503.html": "x", "errorPage.503.txt": "y"}),
		"page oversized":     cm(map[string]string{ParametersKey: `{}`, "errorPage.503.html": strings.Repeat("a", envoycfg.MaxErrorPageBody+1)}),
		"page status":        cm(map[string]string{ParametersKey: `{}`, "errorPage.0503.html": "x"}),
		"cidr host bits":     cm(map[string]string{ParametersKey: `{"addresses":{"cidrs":["10.0.0.3/8"]}}`}),
		"cidr all v4":        cm(map[string]string{ParametersKey: `{"addresses":{"cidrs":["0.0.0.0/0"]}}`}),
		"cidr wide v6":       cm(map[string]string{ParametersKey: `{"externalBackends":{"cidrs":["2000::/3"]}}`}),
		"cidr mapped":        cm(map[string]string{ParametersKey: `{"externalBackends":{"cidrs":["::ffff:10.0.0.0/104"]}}`}),
		"endpoint cidr wide": cm(map[string]string{ParametersKey: `{"externalBackends":{"endpointCIDRs":["0.0.0.0/0"]}}`}),
		"cidr not one":       cm(map[string]string{ParametersKey: `{"externalBackends":{"cidrs":["10.0.0.1"]}}`}),
		"cidrs too many":     cm(map[string]string{ParametersKey: `{"externalBackends":{"cidrs":[` + strings.TrimSuffix(strings.Repeat(`"10.0.0.0/8",`, 65), ",") + `]}}`}),
		"host address":       cm(map[string]string{ParametersKey: `{"externalBackends":{"hosts":["203.0.113.7"]}}`}),
		"host one label":     cm(map[string]string{ParametersKey: `{"externalBackends":{"hosts":["kubernetes"]}}`}),
		"host comma":         cm(map[string]string{ParametersKey: `{"externalBackends":{"hosts":["a.example.com,b.example.com"]}}`}),
		"host empty":         cm(map[string]string{ParametersKey: `{"externalBackends":{"hosts":[""]}}`}),
		"annotation ours":    cm(map[string]string{ParametersKey: `{"service":{"loadBalancerIPAnnotation":"mxwaf.matrixplus.io/x"}}`}),
		"annotation bad":     cm(map[string]string{ParametersKey: `{"service":{"loadBalancerIPAnnotation":"a b"}}`}),
		"affinity unknown":   cm(map[string]string{ParametersKey: `{"service":{"sessionAffinity":"Cookie"}}`}),
		"affinity empty":     cm(map[string]string{ParametersKey: `{"service":{"sessionAffinity":""}}`}),
		"timeout alone":      cm(map[string]string{ParametersKey: `{"service":{"type":"ClusterIP","sessionAffinityTimeoutSeconds":60}}`}),
		"timeout with None":  cm(map[string]string{ParametersKey: `{"service":{"sessionAffinity":"None","sessionAffinityTimeoutSeconds":60}}`}),
		"timeout over a day": cm(map[string]string{ParametersKey: `{"service":{"sessionAffinity":"ClientIP","sessionAffinityTimeoutSeconds":86401}}`}),
	} {
		if _, err := ParseParameters(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A session affinity alone is a service parameter of its own; the class's
// replaces the install's, timeout and all.
func TestParametersAffinity(t *testing.T) {
	cm := func(raw string) *corev1.ConfigMap {
		return &corev1.ConfigMap{Data: map[string]string{ParametersKey: raw}}
	}
	p, err := ParseParameters(cm(`{"service":{"sessionAffinity":"ClientIP","sessionAffinityTimeoutSeconds":600}}`))
	if err != nil || *p.Service.SessionAffinity != corev1.ServiceAffinityClientIP || p.Service.Type != nil {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := ParseParameters(cm(`{"service":{"sessionAffinity":"None"}}`)); err != nil {
		t.Errorf("None alone: %v", err)
	}
	seconds := func(c *corev1.SessionAffinityConfig) int32 {
		if c == nil || c.ClientIP == nil || c.ClientIP.TimeoutSeconds == nil {
			return -1
		}
		return *c.ClientIP.TimeoutSeconds
	}
	ip, none := corev1.ServiceAffinityClientIP, corev1.ServiceAffinityNone
	for name, c := range map[string]struct {
		install corev1.ServiceAffinity
		timeout int32
		class   *ServiceParameters
		want    corev1.ServiceAffinity
		seconds int32
	}{
		"unset":                  {"", 0, nil, none, -1},
		"install None":           {none, 0, nil, none, -1},
		"install ClientIP":       {ip, 0, nil, ip, corev1.DefaultClientIPServiceAffinitySeconds},
		"install ClientIP 600":   {ip, 600, nil, ip, 600},
		"class over install":     {none, 0, &ServiceParameters{SessionAffinity: &ip, SessionAffinityTimeoutSeconds: 60}, ip, 60},
		"class None over IP":     {ip, 600, &ServiceParameters{SessionAffinity: &none}, none, -1},
		"class without affinity": {ip, 600, &ServiceParameters{LoadBalancerIPAnnotation: "lb.example/ips"}, ip, 600},
	} {
		c0 := config(t)
		c0.Defaults.Service.SessionAffinity, c0.Defaults.Service.SessionAffinityTimeoutSeconds = c.install, c.timeout
		g := edge()
		if c.class != nil {
			g.Parameters = &Parameters{Service: c.class}
		}
		o, err := c0.Build(g)
		if err != nil {
			t.Fatal(err)
		}
		if o.Service.Spec.SessionAffinity != c.want || seconds(o.Service.Spec.SessionAffinityConfig) != c.seconds {
			t.Errorf("%s: %v %d", name, o.Service.Spec.SessionAffinity, seconds(o.Service.Spec.SessionAffinityConfig))
		}
	}
	// It is the Service's alone: the pods do not roll for it.
	c0 := config(t)
	base, err := c0.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	g := edge()
	g.Parameters = &Parameters{Service: &ServiceParameters{SessionAffinity: &ip}}
	o, err := c0.Build(g)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base.Deployment.Spec.Template, o.Deployment.Spec.Template) {
		t.Error("the affinity changed the pod template")
	}
	// Nor for the install's.
	c0.Defaults.Service.SessionAffinity, c0.Defaults.Service.SessionAffinityTimeoutSeconds = ip, 600
	o, err = c0.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base.Deployment.Spec.Template, o.Deployment.Spec.Template) {
		t.Error("the install's affinity changed the pod template")
	}
}

// The HTTP openings and error pages reach the proxies' configuration only.
func TestParametersHTTP(t *testing.T) {
	var none *Parameters
	if o := none.HTTPOptions(); len(o.ExtraMethods) != 0 || o.HTTP10 || len(o.ErrorPages) != 0 {
		t.Errorf("no parameters: %+v", o)
	}
	p, err := ParseParameters(&corev1.ConfigMap{Data: map[string]string{
		ParametersKey:        `{"http":{"extraMethods":["PROPFIND","MKCOL"],"http10":true}}`,
		"errorPage.503.html": "<p>later</p>",
		"errorPage.404.json": `{"error":"not found"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	o := p.HTTPOptions()
	if strings.Join(o.ExtraMethods, ",") != "PROPFIND,MKCOL" || !o.HTTP10 || len(o.ErrorPages) != 2 ||
		o.ErrorPages[0] != (envoycfg.Response{Status: 404, ContentType: "application/json", Body: `{"error":"not found"}`}) ||
		o.ErrorPages[1] != (envoycfg.Response{Status: 503, ContentType: "text/html", Body: "<p>later</p>"}) {
		t.Errorf("%+v", o)
	}
	c := config(t)
	base, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	g := edge()
	g.Parameters = p
	with, err := c.Build(g)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base, with) {
		t.Error("HTTP parameters changed the proxies' objects")
	}
}

// A class's parameters change the Service and the Deployment's replicas,
// and nothing in the pod template: no pod rolls.
func TestBuildWithParameters(t *testing.T) {
	c := config(t)
	base, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	g := edge()
	typ, one := corev1.ServiceTypeClusterIP, int32(1)
	g.Parameters = &Parameters{Replicas: &one}
	g.Parameters.Service = &ServiceParameters{Type: &typ}
	o, err := c.Build(g)
	if err != nil {
		t.Fatal(err)
	}
	if o.Service.Spec.Type != corev1.ServiceTypeClusterIP || *o.Deployment.Spec.Replicas != 1 || o.PDB != nil {
		t.Errorf("overrides: %v %d %v", o.Service.Spec.Type, *o.Deployment.Spec.Replicas, o.PDB)
	}
	if !reflect.DeepEqual(base.Deployment.Spec.Template, o.Deployment.Spec.Template) {
		t.Error("the parameters changed the pod template")
	}
	if base.Service.Spec.Type != corev1.ServiceTypeLoadBalancer || *base.Deployment.Spec.Replicas != 2 {
		t.Error("the defaults are not the defaults without parameters")
	}
}

// Without a concurrency, the workers follow the CPU limit, rounded down and
// at least 1; a concurrency set stays as it is; without either Envoy picks.
func TestWorkersFollowTheCPULimit(t *testing.T) {
	for _, c := range []struct {
		concurrency int32
		limit       string
		want        []string
	}{
		{0, "", nil},
		{0, "1", []string{"--concurrency", "1"}},
		{0, "2500m", []string{"--concurrency", "2"}},
		{0, "300m", []string{"--concurrency", "1"}},
		{3, "1", []string{"--concurrency", "3"}},
		{4, "", []string{"--concurrency", "4"}},
	} {
		cfg := config(t)
		cfg.Defaults.Concurrency = c.concurrency
		if c.limit != "" {
			cfg.Defaults.Resources.Limits[corev1.ResourceCPU] = resource.MustParse(c.limit)
		}
		o, err := cfg.Build(edge())
		if err != nil {
			t.Fatal(err)
		}
		cmd := container(t, o.Deployment.Spec.Template.Spec, "envoy").Command
		want := append([]string{"envoy", "--config-path", "/etc/mxwaf/bootstrap/bootstrap.json", "--drain-time-s", "20"}, c.want...)
		if !slices.Equal(cmd, want) {
			t.Errorf("concurrency %d, limit %q: %v", c.concurrency, c.limit, cmd)
		}
	}
}
