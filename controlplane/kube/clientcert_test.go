package kube

import (
	"testing"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

func caRef(ns, kind, name string) gatewayv1.ObjectReference {
	r := gatewayv1.ObjectReference{Kind: gatewayv1.Kind(kind), Name: gatewayv1.ObjectName(name)}
	if ns != "" {
		r.Namespace = ptr(gatewayv1.Namespace(ns))
	}
	return r
}

func withFrontend(in Input, mode gatewayv1.FrontendValidationModeType, refs ...gatewayv1.ObjectReference) Input {
	in.Gateway.Spec.TLS = &gatewayv1.GatewayTLSConfig{Frontend: &gatewayv1.FrontendTLSConfig{
		Default: gatewayv1.TLSConfig{Validation: &gatewayv1.FrontendTLSValidation{CACertificateRefs: refs, Mode: mode}},
	}}
	return in
}

func clientCAInput(t *testing.T) Input {
	in := tlsInput(t, httpsListener("l", "", secretRef("", "default-cert")))
	ca := string(testSecret(t).Cert)
	in.ConfigMapsReadable = true
	in.ConfigMaps = map[policy.ObjectRef]map[string]string{
		{Namespace: "infra", Name: "client-ca"}: {CAKey: ca},
		{Namespace: "certs", Name: "shared-ca"}: {CAKey: ca},
		{Namespace: "infra", Name: "broken"}:    {CAKey: "not a certificate"},
		{Namespace: "infra", Name: "no-key"}:    {"other": ca},
	}
	return in
}

func listenerStatus(res Result, name string) ListenerStatus {
	for _, l := range res.Listeners {
		if l.Name == name {
			return l
		}
	}
	return ListenerStatus{}
}

// Strict validation: the CA reaches the listener, and the listener is
// served only with it.
func TestClientCertificateValidation(t *testing.T) {
	in := withFrontend(clientCAInput(t), "", caRef("", "ConfigMap", "client-ca"))
	res := Convert(in)
	if len(res.Gateway.Listeners) != 1 || res.Gateway.Listeners[0].TLS == nil || len(res.Gateway.Listeners[0].TLS.ClientCA) == 0 {
		t.Fatalf("%+v\n%s", res.Gateway.Listeners, messages(res))
	}
	if st := listenerStatus(res, "l"); !st.Accepted() || st.Unresolved != "" || !st.Served {
		t.Errorf("%+v", st)
	}
	// A plain HTTP listener is not affected.
	plain := withFrontend(clientCAInput(t), "", caRef("", "ConfigMap", "client-ca"))
	plain.Gateway.Spec.Listeners = []gatewayv1.Listener{listener("http", 80, gatewayv1.NamespacesFromAll, "")}
	if res := Convert(plain); len(res.Gateway.Listeners) != 1 || res.Gateway.Listeners[0].TLS != nil {
		t.Errorf("%+v", res.Gateway.Listeners)
	}
}

// Whatever would let a client through unverified leaves the listener
// unserved, with the reason Gateway API gives.
func TestClientCertificateValidationRefusals(t *testing.T) {
	for _, c := range []struct {
		name       string
		mode       gatewayv1.FrontendValidationModeType
		readable   bool
		refs       []gatewayv1.ObjectReference
		notAcc     string
		unresolved string
	}{
		{"insecure fallback", gatewayv1.AllowInsecureFallback, true, []gatewayv1.ObjectReference{caRef("", "ConfigMap", "client-ca")}, "UnsupportedValue", ""},
		{"missing", "", true, []gatewayv1.ObjectReference{caRef("", "ConfigMap", "nothing")}, "NoValidCACertificate", "InvalidCACertificateRef"},
		{"no ca.crt", "", true, []gatewayv1.ObjectReference{caRef("", "ConfigMap", "no-key")}, "NoValidCACertificate", "InvalidCACertificateRef"},
		{"broken", "", true, []gatewayv1.ObjectReference{caRef("", "ConfigMap", "broken")}, "NoValidCACertificate", "InvalidCACertificateRef"},
		{"kind", "", true, []gatewayv1.ObjectReference{caRef("", "Secret", "client-ca")}, "NoValidCACertificate", "InvalidCACertificateKind"},
		{"not granted", "", true, []gatewayv1.ObjectReference{caRef("certs", "ConfigMap", "shared-ca")}, "NoValidCACertificate", "RefNotPermitted"},
		{"configmaps off", "", false, []gatewayv1.ObjectReference{caRef("", "ConfigMap", "client-ca")}, "NoValidCACertificate", ""},
	} {
		in := withFrontend(clientCAInput(t), c.mode, c.refs...)
		in.ConfigMapsReadable = c.readable
		res := Convert(in)
		st := listenerStatus(res, "l")
		if len(res.Gateway.Listeners) != 0 || st.Served || st.NotAccepted != c.notAcc || st.Unresolved != c.unresolved {
			t.Errorf("%s: %+v %+v", c.name, res.Gateway.Listeners, st)
		}
	}
}

// Some references valid: those are used, ResolvedRefs says the rest.
func TestClientCertificatePartialAndGranted(t *testing.T) {
	in := withFrontend(clientCAInput(t), gatewayv1.AllowValidOnly, caRef("", "ConfigMap", "broken"), caRef("", "ConfigMap", "client-ca"))
	res := Convert(in)
	st := listenerStatus(res, "l")
	if len(res.Gateway.Listeners) != 1 || !st.Served || st.Unresolved != "InvalidCACertificateRef" {
		t.Errorf("%+v %s", st, messages(res))
	}
	in = withFrontend(clientCAInput(t), "", caRef("certs", "ConfigMap", "shared-ca"))
	in.Grants = []Grant{{Namespace: "certs", FromKind: "Gateway", FromNamespace: "infra", ToKind: "ConfigMap"}}
	if res := Convert(in); len(res.Gateway.Listeners) != 1 || res.Gateway.Listeners[0].TLS.ClientCA == nil {
		t.Errorf("granted: %s", messages(res))
	}
	if refs := FrontendCARefs(in.Gateway); len(refs) != 1 || refs[0] != (policy.ObjectRef{Namespace: "certs", Name: "shared-ca"}) {
		t.Errorf("%v", refs)
	}
}

// perPort replaces default for its port, including by asking for nothing.
func TestClientCertificatePerPort(t *testing.T) {
	in := clientCAInput(t)
	other := httpsListener("other", "", secretRef("", "default-cert"))
	other.Port = 8443
	in.Gateway.Spec.Listeners = append(in.Gateway.Spec.Listeners, other)
	in.Gateway.Spec.TLS = &gatewayv1.GatewayTLSConfig{Frontend: &gatewayv1.FrontendTLSConfig{
		Default: gatewayv1.TLSConfig{Validation: &gatewayv1.FrontendTLSValidation{CACertificateRefs: []gatewayv1.ObjectReference{caRef("", "ConfigMap", "client-ca")}}},
		PerPort: []gatewayv1.TLSPortConfig{{Port: 8443, TLS: gatewayv1.TLSConfig{}}},
	}}
	res := Convert(in)
	byPort := map[uint32][]byte{}
	for _, l := range res.Gateway.Listeners {
		byPort[l.Port] = l.TLS.ClientCA
	}
	if len(res.Gateway.Listeners) != 2 || byPort[443] == nil || byPort[8443] != nil {
		t.Errorf("%v %s", byPort, messages(res))
	}
}
