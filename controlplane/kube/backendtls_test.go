package kube

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func btlsPolicy(name string, age time.Duration, service, section string, cms ...string) *gatewayv1.BackendTLSPolicy {
	p := &gatewayv1.BackendTLSPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, CreationTimestamp: metav1.NewTime(t0.Add(age))}}
	t := gatewayv1.LocalPolicyTargetReferenceWithSectionName{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: gatewayv1.ObjectName(service)}}
	if section != "" {
		t.SectionName = ptr(gatewayv1.SectionName(section))
	}
	p.Spec.TargetRefs = []gatewayv1.LocalPolicyTargetReferenceWithSectionName{t}
	p.Spec.Validation.Hostname = "api.example.com"
	for _, cm := range cms {
		p.Spec.Validation.CACertificateRefs = append(p.Spec.Validation.CACertificateRefs, gatewayv1.LocalObjectReference{Kind: "ConfigMap", Name: gatewayv1.ObjectName(cm)})
	}
	return p
}

func tlsServices() map[policy.ObjectRef]Service {
	return map[policy.ObjectRef]Service{
		{Namespace: "shop", Name: "api"}: {ClusterIP: "10.96.1.1", Selector: true, Ports: []int32{443, 8443, 80},
			PortNames: map[int32]string{443: "https", 8443: "admin", 80: ""}},
		{Namespace: "shop", Name: "grpc"}:  {ClusterIP: "10.96.1.2", Selector: true, Ports: []int32{443}},
		{Namespace: "shop", Name: "plain"}: {ClusterIP: "10.96.1.3", Selector: true, Ports: []int32{443}, AppProtocols: map[int32]string{443: "kubernetes.io/h2c"}},
	}
}

func caCerts(t *testing.T) map[policy.ObjectRef]string {
	ca := string(testSecret(t).Cert)
	return map[policy.ObjectRef]string{
		{Namespace: "shop", Name: "ca"}:     ca,
		{Namespace: "shop", Name: "ca2"}:    ca,
		{Namespace: "shop", Name: "broken"}: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	}
}

func TestResolveBackendTLS(t *testing.T) {
	cas := caCerts(t)
	whole := btlsPolicy("whole", 0, "api", "", "ca")
	admin := btlsPolicy("admin", time.Hour, "api", "admin", "ca", "broken")
	later := btlsPolicy("later", 2*time.Hour, "api", "", "ca2")
	got, verdicts := ResolveBackendTLS([]*gatewayv1.BackendTLSPolicy{later, admin, whole}, tlsServices(), cas, true, nil)

	// The whole Service's policy has every port but the one named by the
	// more specific policy; the unnamed port too.
	for port, want := range map[int32]string{443: "whole", 80: "whole", 8443: "admin"} {
		bt, ok := got[ServicePort{Namespace: "shop", Name: "api", Port: port}]
		if !ok || bt.Policy.Name != want || bt.TLS == nil || bt.Problem != "" || bt.TLS.ServerName != "api.example.com" {
			t.Errorf("port %d: %+v", port, bt)
		}
	}
	if v := verdicts[policy.ObjectRef{Namespace: "shop", Name: "later"}]; v.NotAccepted != string(gatewayv1.PolicyReasonConflicted) {
		t.Errorf("later: %+v", v)
	}
	// One valid CA is enough; the broken one is said.
	if v := verdicts[policy.ObjectRef{Namespace: "shop", Name: "admin"}]; v.NotAccepted != "" || v.Unresolved != string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef) {
		t.Errorf("admin: %+v", v)
	}
	if v := verdicts[policy.ObjectRef{Namespace: "shop", Name: "whole"}]; v.NotAccepted != "" || v.Unresolved != "" || len(v.Targets) != 1 {
		t.Errorf("whole: %+v", v)
	}
}

func TestBackendTLSPolicyRefusals(t *testing.T) {
	cas := caCerts(t)
	system := btlsPolicy("system", 0, "api", "")
	system.Spec.Validation.WellKnownCACertificates = ptr(gatewayv1.WellKnownCACertificatesSystem)
	kind := btlsPolicy("kind", 0, "api", "")
	kind.Spec.Validation.CACertificateRefs = []gatewayv1.LocalObjectReference{{Kind: "Secret", Name: "ca"}}
	two := btlsPolicy("two", 0, "api", "")
	two.Spec.TargetRefs = append(two.Spec.TargetRefs, two.Spec.TargetRefs[0])
	two.Spec.TargetRefs[1].Name = "grpc"
	wild := btlsPolicy("wild", 0, "api", "", "ca")
	wild.Spec.Validation.Hostname = "*.example.com"
	for name, c := range map[string]struct {
		p           *gatewayv1.BackendTLSPolicy
		accepted    string
		unresolved  string
		enabled     bool
		closedPorts []int32
	}{
		"missing CA":      {btlsPolicy("p", 0, "api", "", "nope"), string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate), string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef), true, []int32{443, 80, 8443}},
		"malformed CA":    {btlsPolicy("p", 0, "api", "", "broken"), string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate), string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef), true, []int32{443}},
		"wrong kind":      {kind, string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate), string(gatewayv1.BackendTLSPolicyReasonInvalidKind), true, []int32{443}},
		"system":          {system, string(gatewayv1.PolicyReasonInvalid), "", true, []int32{443}},
		"two targets":     {two, string(gatewayv1.PolicyReasonInvalid), "", true, []int32{443}},
		"wildcard host":   {wild, string(gatewayv1.PolicyReasonInvalid), "", true, []int32{443}},
		"turned off":      {btlsPolicy("p", 0, "api", "", "ca"), string(gatewayv1.PolicyReasonInvalid), "", false, []int32{443}},
		"no such port":    {btlsPolicy("p", 0, "api", "metrics", "ca"), "TargetNotFound", "", true, nil},
		"no such Service": {btlsPolicy("p", 0, "gone", "", "ca"), "TargetNotFound", "", true, nil},
	} {
		got, verdicts := ResolveBackendTLS([]*gatewayv1.BackendTLSPolicy{c.p}, tlsServices(), cas, c.enabled, nil)
		v := verdicts[policy.ObjectRef{Namespace: "shop", Name: c.p.Name}]
		if v.NotAccepted != c.accepted || v.Unresolved != c.unresolved || v.Message == "" {
			t.Errorf("%s: %+v", name, v)
		}
		if strings.Contains(v.Message, "BEGIN") {
			t.Errorf("%s: message quotes the certificate", name)
		}
		// Fail closed: the targeted ports are not served in plain text.
		for _, port := range c.closedPorts {
			if bt := got[ServicePort{Namespace: "shop", Name: "api", Port: port}]; bt.Problem == "" || bt.TLS != nil {
				t.Errorf("%s: port %d: %+v", name, port, bt)
			}
		}
	}
}

func TestBackendTLSInRoutes(t *testing.T) {
	cas := caCerts(t)
	svcs := tlsServices()
	pols := []*gatewayv1.BackendTLSPolicy{
		btlsPolicy("api", 0, "api", "", "ca"),
		btlsPolicy("grpc", 0, "grpc", "", "ca"),
		btlsPolicy("plain", 0, "plain", "", "ca"),
		btlsPolicy("bad", 0, "api", "admin", "broken"),
	}
	bt, _ := ResolveBackendTLS(pols, svcs, cas, true, nil)
	in := Input{Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Services: svcs, BackendTLS: bt, GRPC: true,
		Routes: []*gatewayv1.HTTPRoute{
			route("shop", "api", 0, nil, rule("api", 443, "/api")),
			route("shop", "plain", 0, nil, rule("plain", 443, "/plain")),
			route("shop", "admin", 0, nil, rule("api", 8443, "/admin")),
		},
	}
	g := &gatewayv1.GRPCRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "g", CreationTimestamp: metav1.NewTime(t0)}}
	g.Spec.ParentRefs = parentRef()
	g.Spec.Rules = []gatewayv1.GRPCRouteRule{{BackendRefs: []gatewayv1.GRPCBackendRef{{BackendRef: l4Ref("grpc", 443, nil)}}}}
	in.GRPCRoutes = []*gatewayv1.GRPCRoute{g}
	res := Convert(in)
	byName := map[string]envoycfg.Route{}
	for _, r := range res.Gateway.Listeners[0].Routes {
		byName[r.Name] = r
	}
	if r := byName["shop.api.r0-m0"]; r.Backend.Name != "shop.api.443.tls" || r.Backend.TLS == nil || r.Backend.HTTP2 {
		t.Errorf("api: %+v", r.Backend)
	}
	if r := byName["shop.g.g0-m0"]; r.Backend.Name != "shop.grpc.443.tls.h2" || r.Backend.TLS == nil || !r.Backend.HTTP2 {
		t.Errorf("grpc: %+v", r.Backend)
	}
	// h2c says plain text, which the policy contradicts; an invalid policy
	// closes its port. Neither is spoken to in plain text: the rule
	// answers 500.
	for _, name := range []string{"shop.plain.r0-m0", "shop.admin.r0-m0"} {
		if r := byName[name]; !r.NoBackend || r.Backend.Name != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if !strings.Contains(messages(res), "does not go with the port's BackendTLSPolicy") || !strings.Contains(messages(res), "BackendTLSPolicy bad cannot be applied") {
		t.Error(messages(res))
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
}

func TestCAConfigMapRefs(t *testing.T) {
	p := btlsPolicy("p", 0, "api", "", "ca", "ca")
	p.Spec.Validation.CACertificateRefs = append(p.Spec.Validation.CACertificateRefs, gatewayv1.LocalObjectReference{Kind: "Secret", Name: "s"})
	if got := CAConfigMapRefs([]*gatewayv1.BackendTLSPolicy{p, nil}); len(got) != 1 || got[0] != (policy.ObjectRef{Namespace: "shop", Name: "ca"}) {
		t.Errorf("%v", got)
	}
}
