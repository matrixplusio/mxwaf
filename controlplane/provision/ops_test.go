package provision

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	kptr "k8s.io/utils/ptr"
)

func TestOperationsDefaultsRefused(t *testing.T) {
	tracing := func(m map[string]any, otlp map[string]any) {
		m["tracing"] = map[string]any{"enabled": true, "otlp": otlp, "samplingPercent": 1}
	}
	cases := map[string]func(m map[string]any){
		"tracing to a URL": func(m map[string]any) {
			tracing(m, map[string]any{"service": "https://collector.example.com:4317", "plaintext": true})
		},
		"tracing without a port": func(m map[string]any) { tracing(m, map[string]any{"service": "obs/collector", "plaintext": true}) },
		"tracing port 0":         func(m map[string]any) { tracing(m, map[string]any{"service": "obs/collector:0", "plaintext": true}) },
		"tracing neither TLS nor plain text": func(m map[string]any) {
			tracing(m, map[string]any{"service": "obs/collector:4317"})
		},
		"tracing both": func(m map[string]any) {
			tracing(m, map[string]any{"service": "obs/collector:4317", "plaintext": true, "tls": map[string]any{"caConfigMap": "otel-ca"}})
		},
		"tracing sampling over 100": func(m map[string]any) {
			m["tracing"] = map[string]any{"enabled": true, "otlp": map[string]any{"service": "obs/collector:4317", "plaintext": true}, "samplingPercent": 101}
		},
		"tracing unknown field": func(m map[string]any) {
			tracing(m, map[string]any{"service": "obs/collector:4317", "plaintext": true, "url": "x"})
		},
		"compression without types": func(m map[string]any) {
			m["compression"] = map[string]any{"enabled": true, "minBytes": 1024}
		},
		"compression type with parameters": func(m map[string]any) {
			m["compression"] = map[string]any{"enabled": true, "minBytes": 1024, "contentTypes": []string{"text/css;q=1"}}
		},
		"proxy protocol without trusted proxies": func(m map[string]any) { m["proxyProtocol"] = map[string]any{"enabled": true} },
		"proxy protocol trusting everyone": func(m map[string]any) {
			m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"0.0.0.0/0"}}
		},
		"proxy protocol host bits": func(m map[string]any) {
			m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"10.0.0.1/8"}}
		},
		"proxy protocol without network policy": func(m map[string]any) {
			m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"10.0.0.0/8"}}
			m["networkPolicy"] = false
		},
		"autoscaling max over 64": func(m map[string]any) {
			m["autoscaling"] = map[string]any{"enabled": true, "minReplicas": 2, "maxReplicas": 65, "targetCPUUtilization": 70}
		},
		"autoscaling min over max": func(m map[string]any) {
			m["autoscaling"] = map[string]any{"enabled": true, "minReplicas": 5, "maxReplicas": 4, "targetCPUUtilization": 70}
		},
		"autoscaling no target": func(m map[string]any) {
			m["autoscaling"] = map[string]any{"enabled": true, "minReplicas": 1, "maxReplicas": 4}
		},
		"autoscaling without a CPU request": func(m map[string]any) {
			m["autoscaling"] = map[string]any{"enabled": true, "minReplicas": 1, "maxReplicas": 4, "targetCPUUtilization": 70}
			delete(sub(m, "resources", "requests"), "cpu")
		},
	}
	for name, change := range cases {
		if err := mutate(t, change); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Off, nothing of them is looked at.
	if err := mutate(t, func(m map[string]any) {
		m["tracing"] = map[string]any{"enabled": false, "otlp": map[string]any{"service": "nonsense"}}
		m["proxyProtocol"] = map[string]any{"enabled": false}
		m["autoscaling"] = map[string]any{"enabled": false}
		m["compression"] = map[string]any{"enabled": false}
	}); err != nil {
		t.Errorf("off: %v", err)
	}
	if d := sample(t); d.Operations() != nil {
		t.Errorf("operations while all are off: %+v", d.Operations())
	}
}

func TestOperationsFromDefaults(t *testing.T) {
	d := sample(t)
	d.AccessLog.Enabled = true
	d.Tracing.Enabled = true
	d.Tracing.OTLP.Service = "observability/otel-collector:4317"
	d.Tracing.OTLP.TLS.CAConfigMap = "otel-ca"
	d.Tracing.SamplingPercent = 5
	d.Compression = Compression{Enabled: true, MinBytes: 1024, ContentTypes: []string{"text/css"}}
	d.ProxyProtocol = ProxyProtocol{Enabled: true, TrustedProxies: []string{"10.1.0.0/16", "192.0.2.7"}}
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
	o := d.Operations()
	if !o.AccessLog || !o.ProxyProtocol || o.Tracing.Host != "otel-collector.observability.svc" || o.Tracing.Port != 4317 ||
		o.Tracing.CAPEM != nil || d.TracingCAConfigMap() != "otel-ca" || o.Tracing.Plaintext || o.Tracing.SamplingPercent != 5 || o.Compression.MinBytes != 1024 {
		t.Errorf("%+v %+v", o, o.Tracing)
	}
	if len(o.ProxyProtocolFrom) != 2 || o.ProxyProtocolFrom[0].String() != "10.1.0.0/16" {
		t.Errorf("PROXY peers %v", o.ProxyProtocolFrom)
	}
	if got := d.ProxyRanges(); len(got) != 2 || got[1].String() != "192.0.2.7/32" {
		t.Errorf("ranges %v", got)
	}
}

// With the PROXY protocol the listener ports are open to the trusted load
// balancers alone; without it, to anyone, as before.
func TestNetworkPolicyWithProxyProtocol(t *testing.T) {
	c := config(t)
	c.Defaults.ProxyProtocol = ProxyProtocol{Enabled: true, TrustedProxies: []string{"10.1.0.0/16", "2001:db8::/32"}}
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	listeners := o.NetworkPolicy.Spec.Ingress[0]
	if len(listeners.Ports) != 2 || len(listeners.From) != 2 || listeners.From[0].IPBlock.CIDR != "10.1.0.0/16" ||
		listeners.From[1].IPBlock.CIDR != "2001:db8::/32" || len(listeners.From[0].IPBlock.Except) != 0 ||
		listeners.From[0].NamespaceSelector != nil || listeners.From[0].PodSelector != nil {
		t.Fatalf("listener rule %+v", listeners)
	}
	// The metrics rule is not widened or narrowed by it.
	if scrape := o.NetworkPolicy.Spec.Ingress[1]; len(scrape.From) != 1 || scrape.From[0].NamespaceSelector == nil {
		t.Errorf("scrape rule %+v", scrape)
	}
	c.Defaults.ProxyProtocol.Enabled = false
	o, _ = c.Build(edge())
	if from := o.NetworkPolicy.Spec.Ingress[0].From; len(from) != 0 {
		t.Errorf("without the PROXY protocol: %+v", from)
	}
}

func TestRolloutKeepsCapacity(t *testing.T) {
	for _, sidecar := range []bool{true, false} {
		c := config(t)
		if !sidecar {
			c.Defaults.Events.Kafka.Enabled, c.Defaults.Events.Store.Enabled = false, false
		}
		o, err := c.Build(edge())
		if err != nil {
			t.Fatal(err)
		}
		s := o.Deployment.Spec.Strategy
		if s.Type != appsv1.RollingUpdateDeploymentStrategyType || s.RollingUpdate.MaxUnavailable.IntValue() != 0 || s.RollingUpdate.MaxSurge.IntValue() != 1 {
			t.Errorf("strategy %+v", s)
		}
		// Long enough for the preStop wait and the drain, with room after.
		g := c.Defaults.GracefulShutdown
		if grace := *o.Deployment.Spec.Template.Spec.TerminationGracePeriodSeconds; grace <= g.DelaySeconds+g.DrainSeconds {
			t.Errorf("sidecar %v: grace %d, preStop %d + drain %d", sidecar, grace, g.DelaySeconds, g.DrainSeconds)
		}
	}
}

// The collector's CA is inlined by the control plane, never mounted: a
// snapshot could otherwise name a file the pods do not have yet.
func TestTracingCAIsNotMounted(t *testing.T) {
	c := config(t)
	c.Defaults.Tracing.Enabled = true
	c.Defaults.Tracing.OTLP.Service = "observability/otel-collector:4317"
	c.Defaults.Tracing.OTLP.TLS.CAConfigMap = "otel-ca"
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range o.Deployment.Spec.Template.Spec.Volumes {
		if v.ConfigMap != nil && v.ConfigMap.Name == "otel-ca" {
			t.Errorf("CA mounted: %+v", v)
		}
	}
}

// Settings that reach the proxies by xDS or other objects roll no pod.
func TestOperationsRollNoPods(t *testing.T) {
	c := config(t)
	o, _ := c.Build(edge())
	before := o.Deployment.Spec.Template.Annotations[AnnotationConfigDigest]
	c.Defaults.AccessLog.Enabled = true
	c.Defaults.Compression = Compression{Enabled: true, MinBytes: 100, ContentTypes: []string{"text/css"}}
	c.Defaults.ProxyProtocol = ProxyProtocol{Enabled: true, TrustedProxies: []string{"10.0.0.0/8"}}
	c.Defaults.Autoscaling = Autoscaling{Enabled: true, MinReplicas: 2, MaxReplicas: 8, TargetCPUUtilization: 70}
	c.Defaults.Tracing.Enabled = true
	c.Defaults.Tracing.OTLP.Service = "observability/otel-collector:4317"
	c.Defaults.Tracing.OTLP.Plaintext = true
	o, _ = c.Build(edge())
	if got := o.Deployment.Spec.Template.Annotations[AnnotationConfigDigest]; got != before {
		t.Error("the pods roll")
	}
	// Nor does the CA, which goes over xDS.
	c.Defaults.Tracing.OTLP.Plaintext, c.Defaults.Tracing.OTLP.TLS.CAConfigMap = false, "otel-ca"
	o, _ = c.Build(edge())
	if got := o.Deployment.Spec.Template.Annotations[AnnotationConfigDigest]; got != before {
		t.Error("the CA rolls the pods")
	}
}

func autoscaled(t *testing.T, min, max int32) *Config {
	c := config(t)
	c.Defaults.Autoscaling = Autoscaling{Enabled: true, MinReplicas: min, MaxReplicas: max, TargetCPUUtilization: 70}
	return c
}

func TestBuildAutoscaling(t *testing.T) {
	c := autoscaled(t, 2, 10)
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	if o.Deployment.Spec.Replicas != nil {
		t.Errorf("replicas %d with an autoscaler", *o.Deployment.Spec.Replicas)
	}
	h := o.HPA
	if h == nil || h.Name != o.Name || h.Namespace != "mxwaf-system" || h.Spec.ScaleTargetRef != (autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: o.Name}) ||
		*h.Spec.MinReplicas != 2 || h.Spec.MaxReplicas != 10 || len(h.Spec.Metrics) != 1 {
		t.Fatalf("%+v", h)
	}
	m := h.Spec.Metrics[0]
	if m.Type != autoscalingv2.ContainerResourceMetricSourceType || m.ContainerResource.Container != "envoy" || m.ContainerResource.Name != corev1.ResourceCPU ||
		m.ContainerResource.Target.Type != autoscalingv2.UtilizationMetricType || *m.ContainerResource.Target.AverageUtilization != 70 {
		t.Errorf("metric %+v", m)
	}
	if h.Labels[LabelManagedBy] != ManagedBy || h.Annotations[AnnotationGatewayRef] != "infra/edge" {
		t.Errorf("meta %+v", h.ObjectMeta)
	}
	// A minimum of 2 keeps the budget; the class's replicas are the minimum.
	if o.PDB == nil {
		t.Error("no PDB at minimum 2")
	}
	g := edge()
	g.Parameters = &Parameters{Replicas: kptr.To(int32(4))}
	o, _ = c.Build(g)
	if *o.HPA.Spec.MinReplicas != 4 || o.HPA.Spec.MaxReplicas != 10 {
		t.Errorf("class minimum: %d..%d", *o.HPA.Spec.MinReplicas, o.HPA.Spec.MaxReplicas)
	}
	// Above the installation's maximum it is cut to it.
	g.Parameters = &Parameters{Replicas: kptr.To(int32(20))}
	o, _ = c.Build(g)
	if *o.HPA.Spec.MinReplicas != 10 {
		t.Errorf("class minimum above the maximum: %d", *o.HPA.Spec.MinReplicas)
	}
	// Off: a fixed count and no autoscaler.
	c.Defaults.Autoscaling.Enabled = false
	o, _ = c.Build(edge())
	if o.HPA != nil || o.Deployment.Spec.Replicas == nil || *o.Deployment.Spec.Replicas != 2 {
		t.Errorf("off: %+v %v", o.HPA, o.Deployment.Spec.Replicas)
	}
}

// One replica at the least, with maxSurge 1: no budget, which would block
// every drain; rollouts still keep one proxy up (maxUnavailable 0).
func TestAutoscalingBudgetAndSurge(t *testing.T) {
	c := autoscaled(t, 1, 4)
	o, err := c.Build(edge())
	if err != nil {
		t.Fatal(err)
	}
	if o.PDB != nil {
		t.Errorf("PDB at minimum 1: %+v", o.PDB.Spec)
	}
	if s := o.Deployment.Spec.Strategy.RollingUpdate; s.MaxUnavailable.IntValue() != 0 || s.MaxSurge.IntValue() != 1 {
		t.Errorf("strategy %+v", s)
	}
	// The class asking for 3 gives a minimum of 3, and with it a budget.
	g := edge()
	g.Parameters = &Parameters{Replicas: kptr.To(int32(3))}
	if o, _ = c.Build(g); o.PDB == nil || o.PDB.Spec.MaxUnavailable.IntValue() != 1 {
		t.Errorf("minimum 3: %+v", o.PDB)
	}
}

// Turned on, the autoscaler is made and the count it sets survives updates;
// turned off, the count comes back and the autoscaler goes; a Gateway gone
// takes its autoscaler along.
func TestEnsureAutoscaling(t *testing.T) {
	p, c := newProvisioner(t)
	ctx := context.Background()
	g := edge()
	adm := admitted(p, g)
	p.Defaults.Autoscaling = Autoscaling{Enabled: true, MinReplicas: 2, MaxReplicas: 8, TargetCPUUtilization: 70}
	if _, err := p.Ensure(ctx, g, adm); err != nil {
		t.Fatal(err)
	}
	key := types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", "infra", "edge")}
	var hpa autoscalingv2.HorizontalPodAutoscaler
	if err := c.Get(ctx, key, &hpa); err != nil {
		t.Fatal(err)
	}
	// The autoscaler scales to 5; a change of the Deployment keeps it.
	var dep appsv1.Deployment
	if err := c.Get(ctx, key, &dep); err != nil {
		t.Fatal(err)
	}
	dep.Spec.Replicas = kptr.To(int32(5))
	if err := c.Update(ctx, &dep); err != nil {
		t.Fatal(err)
	}
	p.Defaults.GracefulShutdown.DelaySeconds++
	if _, err := p.Ensure(ctx, g, adm); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, &dep); err != nil {
		t.Fatal(err)
	}
	if dep.Spec.Replicas == nil || *dep.Spec.Replicas != 5 {
		t.Errorf("replicas after an update: %v", dep.Spec.Replicas)
	}
	// Off.
	p.Defaults.Autoscaling.Enabled = false
	if _, err := p.Ensure(ctx, g, adm); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, &dep); err != nil || *dep.Spec.Replicas != p.Defaults.Replicas {
		t.Errorf("replicas when off: %v %v", dep.Spec.Replicas, err)
	}
	if err := c.Get(ctx, key, &autoscalingv2.HorizontalPodAutoscaler{}); !apierrors.IsNotFound(err) {
		t.Errorf("autoscaler kept: %v", err)
	}
	// On again, then the Gateway goes: collected with the rest.
	p.Defaults.Autoscaling.Enabled = true
	if _, err := p.Ensure(ctx, g, adm); err != nil {
		t.Fatal(err)
	}
	if err := p.Collect(ctx, admitted(p)); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, &autoscalingv2.HorizontalPodAutoscaler{}); !apierrors.IsNotFound(err) {
		t.Errorf("autoscaler of a Gateway gone kept: %v", err)
	}
}

// With the PROXY protocol a load balancer Service keeps the client's source
// (Local): under Cluster the peer would be a node.
func TestServiceTrafficPolicy(t *testing.T) {
	c := config(t)
	o, _ := c.Build(edge())
	if o.Service.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyCluster {
		t.Errorf("without PROXY: %q", o.Service.Spec.ExternalTrafficPolicy)
	}
	c.Defaults.ProxyProtocol = ProxyProtocol{Enabled: true, TrustedProxies: []string{"203.0.113.0/28"}}
	o, _ = c.Build(edge())
	if o.Service.Spec.ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
		t.Errorf("with PROXY: %q", o.Service.Spec.ExternalTrafficPolicy)
	}
	// ClusterIP takes none.
	g := edge()
	ip := corev1.ServiceTypeClusterIP
	g.Parameters = &Parameters{Service: &ServiceParameters{Type: &ip}}
	o, _ = c.Build(g)
	if o.Service.Spec.ExternalTrafficPolicy != "" {
		t.Errorf("ClusterIP: %q", o.Service.Spec.ExternalTrafficPolicy)
	}
}

// Turning the PROXY protocol on changes the Service in place; off again, it
// goes back to Cluster.
func TestEnsureTrafficPolicy(t *testing.T) {
	p, c := newProvisioner(t)
	ctx := context.Background()
	g := edge()
	adm := admitted(p, g)
	key := types.NamespacedName{Namespace: "mxwaf-system", Name: ObjectName("mxwaf-gw", "infra", "edge")}
	var svc corev1.Service
	for _, want := range []corev1.ServiceExternalTrafficPolicy{corev1.ServiceExternalTrafficPolicyCluster, corev1.ServiceExternalTrafficPolicyLocal, corev1.ServiceExternalTrafficPolicyCluster} {
		p.Defaults.ProxyProtocol = ProxyProtocol{Enabled: want == corev1.ServiceExternalTrafficPolicyLocal, TrustedProxies: []string{"203.0.113.0/28"}}
		if _, err := p.Ensure(ctx, g, adm); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(ctx, key, &svc); err != nil || svc.Spec.ExternalTrafficPolicy != want {
			t.Errorf("want %s: %v %q", want, err, svc.Spec.ExternalTrafficPolicy)
		}
	}
}

func TestProxyProtocolRefusals(t *testing.T) {
	for name, change := range map[string]func(m map[string]any){
		"node port": func(m map[string]any) {
			m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"203.0.113.0/28"}}
			sub(m, "service")["type"] = "NodePort"
		},
		"loopback": func(m map[string]any) {
			m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"127.0.0.0/8"}}
		},
		"link-local": func(m map[string]any) {
			m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"169.254.0.0/16"}}
		},
		"IPv6 loopback": func(m map[string]any) {
			m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"::1"}}
		},
	} {
		if err := mutate(t, change); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := mutate(t, func(m map[string]any) {
		m["proxyProtocol"] = map[string]any{"enabled": true, "trustedProxies": []string{"203.0.113.0/28", "2001:db8::/32"}}
	}); err != nil {
		t.Errorf("load balancer ranges: %v", err)
	}
}
