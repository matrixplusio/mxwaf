package kube

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func TestTrustedProxiesAnnotation(t *testing.T) {
	in := func(v *string) Input {
		gw := gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""))
		if v != nil {
			gw.Annotations = map[string]string{v1alpha1.AnnotationTrustedProxies: *v}
		}
		return Input{Gateway: gw, Routes: []*gatewayv1.HTTPRoute{route("shop", "cart", 0, nil, rule("cart", 8080, "/"))}, Services: services}
	}
	if res := Convert(in(nil)); res.Gateway.TrustedProxies != nil || len(res.Gateway.Listeners) != 1 {
		t.Errorf("absent: %+v", res.Gateway)
	}
	// Empty: no proxy trusted, whatever the installation's default.
	if res := Convert(in(ptr(""))); res.Gateway.TrustedProxies != nil || len(res.Gateway.Listeners) != 1 || res.TrustedProxiesFrom != ProxiesFromGateway {
		t.Errorf("empty: %+v", res.Gateway)
	}
	res := Convert(in(ptr("10.0.0.0/8, 2001:db8::/32,192.0.2.7")))
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("2001:db8::/32")}
	if !reflect.DeepEqual(res.Gateway.TrustedProxies, want) || len(res.Gateway.Listeners) != 1 {
		t.Errorf("list: %+v", res.Gateway.TrustedProxies)
	}
	// A value that cannot be read is not guessed at: nothing is served.
	for _, bad := range []string{"10.0.0.1/8", "10.0.0.0/8,", "example.com", "::ffff:10.0.0.0/104", "fe80::1%eth0", "0.0.0.0/0", "::/0", strings.Repeat("10.0.0.1,", 64) + "10.0.0.1"} {
		res := Convert(in(ptr(bad)))
		if len(res.Gateway.Listeners) != 0 || len(res.Diagnostics) == 0 || !strings.Contains(res.Diagnostics[0].Message, "trusted-proxies") {
			t.Errorf("%q: %+v %v", bad, res.Gateway, res.Diagnostics)
		}
	}
}

// The installation's default trusted proxies: for a Gateway without the
// annotation only; the annotation, empty included, is the Gateway's own
// word; not read yet, a Gateway without the annotation is not converted.
func TestPlatformTrustedProxies(t *testing.T) {
	platform := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	in := func(v *string, p *PlatformProxies) Input {
		gw := gateway(listener("http", 80, gatewayv1.NamespacesFromAll, ""))
		if v != nil {
			gw.Annotations = map[string]string{v1alpha1.AnnotationTrustedProxies: *v}
		}
		return Input{Gateway: gw, Routes: []*gatewayv1.HTTPRoute{route("shop", "cart", 0, nil, rule("cart", 8080, "/"))}, Services: services, Platform: p}
	}
	res := Convert(in(nil, &PlatformProxies{Ranges: platform}))
	if !reflect.DeepEqual(res.Gateway.TrustedProxies, platform) || res.TrustedProxiesFrom != ProxiesFromPlatform || len(res.Gateway.Listeners) != 1 {
		t.Errorf("platform: %+v %q", res.Gateway.TrustedProxies, res.TrustedProxiesFrom)
	}
	res = Convert(in(ptr("198.51.100.0/24"), &PlatformProxies{Ranges: platform}))
	if res.Gateway.TrustedProxies[0] != netip.MustParsePrefix("198.51.100.0/24") || len(res.Gateway.TrustedProxies) != 1 || res.TrustedProxiesFrom != ProxiesFromGateway {
		t.Errorf("annotation: %+v", res.Gateway.TrustedProxies)
	}
	for _, empty := range []string{"", " "} {
		res = Convert(in(ptr(empty), &PlatformProxies{Ranges: platform}))
		if res.Gateway.TrustedProxies != nil || res.TrustedProxiesFrom != ProxiesFromGateway || len(res.Gateway.Listeners) != 1 {
			t.Errorf("empty %q: %+v %q", empty, res.Gateway.TrustedProxies, res.TrustedProxiesFrom)
		}
	}
	res = Convert(in(nil, &PlatformProxies{}))
	if res.Gateway.TrustedProxies != nil || res.TrustedProxiesFrom != "" || len(res.Gateway.Listeners) != 1 {
		t.Errorf("no platform ranges: %+v", res.Gateway)
	}
	// Not read yet: not converted, said so, its own annotation or not: its
	// WAF values may come from them (review M-1).
	for _, own := range []*string{nil, ptr(""), ptr("198.51.100.0/24")} {
		res = Convert(in(own, &PlatformProxies{Unknown: true}))
		if len(res.Gateway.Listeners) != 0 || len(res.Diagnostics) == 0 || !strings.Contains(res.Diagnostics[0].Message, "could not be read") {
			t.Errorf("unknown, annotation %v: %+v %v", own, res.Gateway, res.Diagnostics)
		}
	}
	// The annotation takes the installation's rule: what it refuses is not
	// a trusted proxy here either, and a wide range is said (review L-6).
	for _, bad := range []string{"127.0.0.1", "169.254.0.0/16", "::1", "0.0.0.0/1", "10.0.0.0/8"} {
		res = Convert(in(ptr(bad), nil))
		if bad == "10.0.0.0/8" {
			if len(res.Gateway.Listeners) != 1 || len(res.Diagnostics) == 0 || !strings.Contains(res.Diagnostics[0].Message, "wide") {
				t.Errorf("%s: %+v %v", bad, res.Gateway.TrustedProxies, res.Diagnostics)
			}
			continue
		}
		if len(res.Gateway.Listeners) != 0 {
			t.Errorf("%s taken: %+v", bad, res.Gateway.TrustedProxies)
		}
	}
}

func TestAccessPolicyConversion(t *testing.T) {
	p := &v1alpha1.AccessPolicy{}
	p.Namespace, p.Name = "shop", "office"
	p.Spec.TargetRef = v1alpha1.TargetRef{Group: v1alpha1.GatewayAPIGroup, Kind: v1alpha1.KindHTTPRoute, Name: "cart"}
	p.Spec.Allow = []string{"10.0.0.0/8"}
	p.Spec.Deny = []string{"10.6.6.6"}
	got := AccessPolicy(p, IPGroups{})
	want := policy.Policy[policy.AccessSpec]{
		Meta: policy.Meta{Namespace: "shop", Name: "office", Target: policy.Target{Scope: policy.ScopeRoute, Name: "cart"}},
		Spec: policy.AccessSpec{Allow: []string{"10.0.0.0/8"}, Deny: []string{"10.6.6.6"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}

	// Absent stays absent: the less specific layers decide.
	p.Spec.Allow = nil
	if got := AccessPolicy(p, IPGroups{}); got.Spec.Allow != nil || len(got.Problems) != 0 {
		t.Errorf("absent allow: %+v", got)
	}
	// An empty list is neither "nobody" nor "not set"; it is refused.
	p.Spec.Allow = []string{}
	if got := AccessPolicy(p, IPGroups{}); len(got.Problems) == 0 {
		t.Errorf("empty allow: %+v", got)
	}
}
