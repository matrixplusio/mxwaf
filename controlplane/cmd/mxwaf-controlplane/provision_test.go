package main

import (
	corev1 "k8s.io/api/core/v1"
	"os"
	"path/filepath"
	"testing"

	"k8s.io/apimachinery/pkg/types"
)

func TestParseChallengeKeys(t *testing.T) {
	k, err := parseChallengeKeys([]string{"infra/edge", "shop/gw", "infra/edge"}, "mxwaf/keys", "/etc/mxwaf/challenge/keys")
	if err != nil || len(k.Gateways) != 2 || k.Gateways[1] != (types.NamespacedName{Namespace: "shop", Name: "gw"}) {
		t.Fatalf("%+v %v", k, err)
	}
	for name, c := range map[string]struct {
		gws          []string
		secret, file string
	}{
		"no slash":      {[]string{"edge"}, "mxwaf/keys", "/etc/mxwaf/challenge/keys"},
		"bad namespace": {[]string{"In fra/edge"}, "mxwaf/keys", "/etc/mxwaf/challenge/keys"},
		"no secret":     {[]string{"infra/edge"}, "", "/etc/mxwaf/challenge/keys"},
		"file at root":  {[]string{"infra/edge"}, "mxwaf/keys", "/keys"},
		"relative file": {[]string{"infra/edge"}, "mxwaf/keys", "keys"},
		"secret alone":  {nil, "mxwaf/keys", "/etc/mxwaf/challenge/keys"},
	} {
		if _, err := parseChallengeKeys(c.gws, c.secret, c.file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if k, err := parseChallengeKeys(nil, "", "/etc/mxwaf/challenge/keys"); k != nil || err != nil {
		t.Errorf("none: %v %v", k, err)
	}
}

func TestProvisionerKeysInOwnNamespace(t *testing.T) {
	file := filepath.Join(t.TempDir(), "defaults.json")
	data := `{"release":"mxwaf","namePrefix":"mxwaf-gw","images":{"gateway":"g:1","controlplane":"c:1","pullPolicy":"IfNotPresent"},
"replicas":1,"concurrency":0,"maxConnections":10,"memoryGuard":false,"resources":{},"service":{"type":"ClusterIP"},
"metrics":{"enabled":false,"port":0},"podDisruptionBudget":true,"gracefulShutdown":{"delaySeconds":1,"drainSeconds":1},
"xds":{"host":"cp.mxwaf.svc","port":18000,"issuerRef":{"name":"ca"},"duration":"2160h","renewBefore":"360h"},
"openapiConfigMaps":[],"events":{"socket":"","kafka":{"enabled":false,"brokers":"","topic":"","plaintext":false,
"tls":{"secretName":"","serverName":"","clientCertificate":false},"sasl":{"mechanism":"","secretName":""}},
"store":{"enabled":false,"url":"","all":false},"maxBuffered":0,"maxBufferedBytes":0,"deliveryTimeout":"","metricsPort":0,"maxDatagramQueue":0,"resources":{}}}`
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := parseChallengeKeys([]string{"infra/edge"}, "elsewhere/keys", "/etc/mxwaf/challenge/keys")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provisioner(file, 32, 4, "mxwaf", keys); err == nil {
		t.Error("a key Secret outside the control plane's namespace accepted")
	}
	keys.Secret.Namespace = "mxwaf"
	p, err := provisioner(file, 32, 4, "mxwaf", keys)
	if err != nil || p.KeysSecret != "keys" || p.KeysFile != "/etc/mxwaf/challenge/keys" || p.Namespace != "mxwaf" {
		t.Errorf("%+v %v", p, err)
	}
	if _, err := provisioner(file, 0, 1, "mxwaf", nil); err == nil {
		t.Error("--max-gateways 0 accepted")
	}
}

func TestCheckParameterNames(t *testing.T) {
	reserved := map[string]string{"mxwaf-controlplane-behavior-releases": "--behavior-release-configmap", "shop-api": "an interface definition", "": "--ui-state-configmap"}
	if err := checkParameterNames([]string{"mxwaf-gatewayclass-parameters", "mxwaf-conformance-parameters"}, reserved); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"mxwaf-controlplane-behavior-releases", "shop-api", "Upper", "a/b", ""} {
		if err := checkParameterNames([]string{bad}, reserved); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Each cache may see one ConfigMap: one namespace, a field selector on its
// name, and no other type.
func TestParameterCacheOptions(t *testing.T) {
	o := parameterCacheOptions(nil, nil, "mxwaf", "params")
	if len(o.ByObject) != 1 || len(o.DefaultNamespaces) != 1 {
		t.Fatalf("%+v", o)
	}
	for obj, by := range o.ByObject {
		if _, ok := obj.(*corev1.ConfigMap); !ok {
			t.Errorf("caches %T", obj)
		}
		cfg, ok := by.Namespaces["mxwaf"]
		if len(by.Namespaces) != 1 || !ok || cfg.FieldSelector == nil || cfg.FieldSelector.String() != "metadata.name=params" || cfg.LabelSelector != nil {
			t.Errorf("%+v", by)
		}
	}
	if _, ok := o.DefaultNamespaces["mxwaf"]; !ok {
		t.Error("default namespace")
	}
}
