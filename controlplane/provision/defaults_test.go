package provision

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// sampleJSON is what the chart renders with its own defaults, the events
// sidecar on.
const sampleJSON = `{
  "release": "mxwaf",
  "namePrefix": "mxwaf-gw",
  "images": {"gateway": "mxwaf-gateway:0.1.0", "controlplane": "mxwaf-controlplane:0.1.0", "pullPolicy": "IfNotPresent"},
  "replicas": 2, "concurrency": 0, "maxConnections": 0, "memoryGuard": true,
  "resources": {"requests": {"cpu": "500m", "memory": "512Mi"}, "limits": {"memory": "2Gi"}},
  "service": {"type": "LoadBalancer"},
  "metrics": {"enabled": true, "port": 19001, "scraperNamespace": "monitoring"},
  "networkPolicy": true,
  "podDisruptionBudget": true,
  "gracefulShutdown": {"delaySeconds": 10, "drainSeconds": 20},
  "xds": {"host": "mxwaf-controlplane.mxwaf-system.svc", "port": 18000,
    "issuerRef": {"name": "mxwaf-xds-ca", "kind": "Issuer", "group": "cert-manager.io"},
    "duration": "2160h", "renewBefore": "360h"},
  "openapiConfigMaps": ["shop-api"],
  "events": {
    "socket": "/run/mxwaf-events/events/events.sock",
    "kafka": {"enabled": true, "brokers": "kafka-0:9093,kafka-1:9093", "topic": "mxwaf-events", "plaintext": false,
      "tls": {"secretName": "kafka-tls", "serverName": "", "clientCertificate": true},
      "sasl": {"mechanism": "scram-sha-512", "secretName": "kafka-sasl"}},
    "store": {"enabled": true, "url": "https://mxwaf-eventstore.mxwaf-system.svc:8443/v1/events", "all": false},
    "maxBuffered": 100000, "maxBufferedBytes": 67108864, "deliveryTimeout": "2m", "metricsPort": 9102,
    "maxDatagramQueue": 0,
    "resources": {"requests": {"cpu": "20m", "memory": "64Mi"}, "limits": {"memory": "512Mi"}}
  }
}`

func sample(t *testing.T) *Defaults {
	t.Helper()
	d, err := Parse([]byte(sampleJSON))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// mutate parses the sample with one field changed, by path.
func mutate(t *testing.T, change func(m map[string]any)) error {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(sampleJSON), &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Parse(data)
	return err
}

func sub(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		m = m[k].(map[string]any)
	}
	return m
}

func TestDefaultsParse(t *testing.T) {
	d := sample(t)
	if d.Replicas != 2 || d.XDS.Port != 18000 || !d.Events.Sidecar() || d.Events.Kafka.SASL.Mechanism != "scram-sha-512" {
		t.Errorf("%+v", d)
	}
	if got := d.ReservedPorts(); len(got) != 2 || got[19001] == "" || got[9102] == "" {
		t.Errorf("reserved ports %v", got)
	}
}

func TestConnectionLimit(t *testing.T) {
	for _, c := range []struct {
		max    int64
		memory string
		want   int64
	}{
		{0, "2Gi", 696},
		{0, "1Gi", 348},
		{0, "16Mi", 64},
		{0, "100Gi", 34816},
		{0, "200Gi", 50000},
		{0, "", 50000},
		{256, "1Gi", 256},
	} {
		d := Defaults{MaxConnections: c.max}
		if c.memory != "" {
			d.Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(c.memory)}
		}
		if got := d.ConnectionLimit(); got != c.want {
			t.Errorf("%d with %q: %d, want %d", c.max, c.memory, got, c.want)
		}
	}
}

func TestConnectionWarnings(t *testing.T) {
	d := Defaults{MaxConnections: 50000}
	d.Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("2Gi")}
	// Kept, not refused: an upgrade with a number set must not stop.
	if w := d.Warnings(); len(w) != 1 || !strings.Contains(w[0], "about 696") {
		t.Errorf("warnings: %q", w)
	}
	d.MaxConnections = 600
	if w := d.Warnings(); len(w) != 0 {
		t.Errorf("within the memory: %q", w)
	}
}

// With the guard on, the proxy's memory limit is one it can work with; a
// number that overflows is refused rather than read as 0, which left the
// guard off.
func TestMemoryGuardLimitRefused(t *testing.T) {
	for limit, ok := range map[string]bool{
		"1": false, "255Mi": false, "256Mi": true, "1Ti": true, "1099511627777": false, "1e19": false,
	} {
		err := mutate(t, func(m map[string]any) {
			m["resources"] = map[string]any{"requests": map[string]any{"cpu": "1"}, "limits": map[string]any{"memory": limit}}
		})
		if (err == nil) != ok || (err != nil && !strings.Contains(err.Error(), "memoryGuard needs")) {
			t.Errorf("limit %s: %v", limit, err)
		}
	}
	// Without the guard the limit is not looked at for it.
	if err := mutate(t, func(m map[string]any) {
		m["memoryGuard"] = false
		m["resources"] = map[string]any{"requests": map[string]any{"cpu": "1"}, "limits": map[string]any{"memory": "128Mi"}}
	}); err != nil {
		t.Errorf("guard off: %v", err)
	}
}

func TestDefaultsRefused(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"unknown field":        func(m map[string]any) { m["hostNetwork"] = true },
		"no release":           func(m map[string]any) { m["release"] = "" },
		"prefix with a digit":  func(m map[string]any) { m["namePrefix"] = "1gw" },
		"prefix too long":      func(m map[string]any) { m["namePrefix"] = strings.Repeat("a", 31) },
		"image with a blank":   func(m map[string]any) { sub(m, "images")["gateway"] = "a b" },
		"pull policy":          func(m map[string]any) { sub(m, "images")["pullPolicy"] = "Sometimes" },
		"no replicas":          func(m map[string]any) { m["replicas"] = 0 },
		"replicas a string":    func(m map[string]any) { m["replicas"] = "2" },
		"connections negative": func(m map[string]any) { m["maxConnections"] = -1 },
		"guard without limit":  func(m map[string]any) { m["resources"] = map[string]any{"requests": map[string]any{"cpu": "1"}} },
		"request over limit":   func(m map[string]any) { sub(m, "resources", "requests")["memory"] = "4Gi" },
		"gpu":                  func(m map[string]any) { sub(m, "resources", "limits")["nvidia.com/gpu"] = "1" },
		"service type":         func(m map[string]any) { sub(m, "service")["type"] = "ExternalName" },
		"affinity unknown":     func(m map[string]any) { sub(m, "service")["sessionAffinity"] = "Cookie" },
		"timeout without IP": func(m map[string]any) {
			sub(m, "service")["sessionAffinity"] = "None"
			sub(m, "service")["sessionAffinityTimeoutSeconds"] = 60
		},
		"timeout over a day": func(m map[string]any) {
			sub(m, "service")["sessionAffinity"] = "ClientIP"
			sub(m, "service")["sessionAffinityTimeoutSeconds"] = 86401
		},
		"timeout negative": func(m map[string]any) {
			sub(m, "service")["sessionAffinity"] = "ClientIP"
			sub(m, "service")["sessionAffinityTimeoutSeconds"] = -1
		},
		"drain":               func(m map[string]any) { sub(m, "gracefulShutdown")["drainSeconds"] = -1 },
		"cluster issuer":      func(m map[string]any) { sub(m, "xds", "issuerRef")["kind"] = "ClusterIssuer" },
		"other issuer group":  func(m map[string]any) { sub(m, "xds", "issuerRef")["group"] = "example.com" },
		"renew after expiry":  func(m map[string]any) { sub(m, "xds")["renewBefore"] = "3000h" },
		"xds host":            func(m map[string]any) { sub(m, "xds")["host"] = "a b" },
		"definition twice":    func(m map[string]any) { m["openapiConfigMaps"] = []string{"a", "a"} },
		"socket elsewhere":    func(m map[string]any) { sub(m, "events")["socket"] = "/tmp/events.sock" },
		"socket not in a dir": func(m map[string]any) { sub(m, "events")["socket"] = "/run/mxwaf-events/events.sock" },
		"brokers":             func(m map[string]any) { sub(m, "events", "kafka")["brokers"] = "kafka" },
		"sasl without secret": func(m map[string]any) { sub(m, "events", "kafka", "sasl")["secretName"] = "" },
		"plaintext with sasl": func(m map[string]any) { sub(m, "events", "kafka")["plaintext"] = true },
		"store over http":     func(m map[string]any) { sub(m, "events", "store")["url"] = "http://store/v1/events" },
		"zero delivery":       func(m map[string]any) { sub(m, "events")["deliveryTimeout"] = "0s" },
		"sidecar on stats":    func(m map[string]any) { sub(m, "events")["metricsPort"] = 19001 },
		"sidecar unlimited":   func(m map[string]any) { delete(sub(m, "events", "resources"), "limits") },
		"two documents":       nil,
	}
	for name, change := range cases {
		var err error
		if change == nil {
			_, err = Parse([]byte(sampleJSON + "{}"))
		} else {
			err = mutate(t, change)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The sidecar's settings are not looked at while it is off.
	if err := mutate(t, func(m map[string]any) {
		sub(m, "events", "kafka")["enabled"] = false
		sub(m, "events", "store")["enabled"] = false
		sub(m, "events")["socket"] = ""
	}); err != nil {
		t.Errorf("sidecar off: %v", err)
	}
}
