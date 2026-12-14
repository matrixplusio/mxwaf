package controller

import (
	"context"
	"strconv"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

func proxyMaxConnections(t *testing.T, r *Reconciler, ns, name string) string {
	t.Helper()
	var d appsv1.Deployment
	if err := r.Client.Get(context.Background(), proxyKey(ns, name), &d); err != nil {
		t.Fatal(err)
	}
	// The bootstrap is rendered by an init container.
	for _, c := range append(append([]corev1.Container(nil), d.Spec.Template.Spec.InitContainers...), d.Spec.Template.Spec.Containers...) {
		for _, a := range append(append([]string(nil), c.Command...), c.Args...) {
			if v, ok := strings.CutPrefix(a, "-max-connections="); ok {
				return v
			}
		}
	}
	t.Fatal("no -max-connections in the proxy's containers")
	return ""
}

// A GatewayPolicy lowers its Gateway's proxy connection cap; a higher value
// leaves the installation's, which is derived from the proxies' memory.
func TestGatewayPolicyLowersTheConnectionCap(t *testing.T) {
	for _, c := range []struct {
		asked int64
		want  func(install int64) int64
	}{
		{100, func(int64) int64 { return 100 }},
		{1_000_000, func(install int64) int64 { return install }},
	} {
		p := gatewayPolicyObject("infra", "tune", "edge", 0, "20m")
		p.Spec.MaxConnections = &c.asked
		r, _ := provisioning(t, 4, append(objects(), p)...)
		r.GatewayPolicies = true
		reconcileGateway(t, r, "infra", "edge")
		install := r.Provisioner.Defaults.ConnectionLimit()
		if got := proxyMaxConnections(t, r, "infra", "edge"); got != strconv.FormatInt(c.want(install), 10) {
			t.Errorf("asked %d, installation %d: proxies take %s", c.asked, install, got)
		}
		// Each HTTP backend's default connection cap is the proxies' own.
		snap := r.Store.Get(storeKey("infra", "edge"))
		if snap == nil || snap.Resources == nil {
			t.Fatal("no configuration")
		}
		backends := 0
		for _, cl := range snap.Resources.Clusters {
			if cl.GetUpstreamBindConfig() == nil {
				continue
			}
			backends++
			if got := cl.GetCircuitBreakers().GetThresholds()[0].GetMaxConnections().GetValue(); int64(got) != c.want(install) {
				t.Errorf("asked %d: backend %s capped at %d", c.asked, cl.Name, got)
			}
		}
		if backends == 0 {
			t.Error("no HTTP backend clusters")
		}
	}
}
