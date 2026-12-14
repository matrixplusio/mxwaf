package controller

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// installListener gives the reconciler's provisioner the chart's defaults with
// a listener layer added.
func installListener(t *testing.T, r *Reconciler, listener map[string]any) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(proxyDefaults), &m); err != nil {
		t.Fatal(err)
	}
	m["listener"] = listener
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	d, err := provision.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	r.Provisioner.Config.Defaults = d
}

// Each layer wins over the one above where it sets a value: the install's
// idle timeout stands, the class's stream idle timeout is overridden by the
// GatewayPolicy's, and the policy's request-headers timeout is added.
func TestListenerLayersReachTheListener(t *testing.T) {
	class := paramsMap("listed", `{"listener":{"streamIdleTimeout":"20m"}}`)
	r, _ := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), class,
		gatewayPolicyObject("infra", "tune", "edge", 0, "30m"))
	r.GatewayPolicies = true
	installListener(t, r, map[string]any{"idleConnectionTimeout": "2m", "streamIdleTimeout": "10m"})
	reconcileGateway(t, r, "infra", "edge")
	hcm := snapshotHCM(t, r)
	if d := hcm.CommonHttpProtocolOptions.GetIdleTimeout().AsDuration(); d != 2*time.Minute {
		t.Errorf("idle %v, want the install's 2m", d)
	}
	if d := hcm.GetStreamIdleTimeout().AsDuration(); d != 30*time.Minute {
		t.Errorf("stream idle %v, want the GatewayPolicy's 30m", d)
	}
	if d := hcm.GetRequestHeadersTimeout().AsDuration(); d != 10*time.Second {
		t.Errorf("request headers %v, want the default", d)
	}
}

// Unusable class parameters drop the class's layer and nothing else: the
// install's values stand, and nothing wider comes from the fallback.
func TestUnusableClassKeepsTheInstallLayer(t *testing.T) {
	class := paramsMap("listed", `{"listener":{"streamIdleTimeout":"20m","idleConnectionTimeout":"11m"}}`)
	r, _ := withParameters(t, ref("", "ConfigMap", "mxwaf-system", "listed"), class)
	installListener(t, r, map[string]any{"idleConnectionTimeout": "2m"})
	reconcileGateway(t, r, "infra", "edge")
	hcm := snapshotHCM(t, r)
	if d := hcm.CommonHttpProtocolOptions.GetIdleTimeout().AsDuration(); d != 2*time.Minute {
		t.Errorf("idle %v, want the install's 2m", d)
	}
	if d := hcm.GetStreamIdleTimeout().AsDuration(); d != 5*time.Minute {
		t.Errorf("stream idle %v, want the default: the class's layer is unusable", d)
	}
}
