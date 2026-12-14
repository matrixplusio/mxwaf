package kube

import (
	"strings"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// maxCARefs is Gateway API's bound on a validation's CA references.
const maxCARefs = 16

// clientValidation is what Gateway.spec.tls.frontend asks of the HTTPS
// listeners on one port.
type clientValidation struct {
	// CA is the trusted bundle; nil when the port verifies no client.
	CA []byte
	// NotAccepted: the listeners must not be served, since serving them
	// would let in clients that were to be refused. Unresolved: some
	// references were left out, the rest are used.
	NotAccepted, Unresolved gatewayv1.ListenerConditionReason
	Message                 string
}

// frontendValidation works out the client certificate validation of a port:
// perPort's entry for it, or default. Only strict validation is done; a mode
// that would let a client without a valid certificate through refuses the
// listeners instead, as do CA references none of which can be used.
func frontendValidation(gw *gatewayv1.Gateway, port int32, in Input) clientValidation {
	var out clientValidation
	if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
		return out
	}
	f := gw.Spec.TLS.Frontend
	v := f.Default.Validation
	for _, pp := range f.PerPort {
		if int32(pp.Port) == port {
			v = pp.TLS.Validation
			break
		}
	}
	if v == nil {
		return out
	}
	refuse := func(reason gatewayv1.ListenerConditionReason, msg string) clientValidation {
		return clientValidation{NotAccepted: reason, Message: msg}
	}
	switch {
	case v.Mode == gatewayv1.AllowInsecureFallback:
		// The backend could not tell a verified certificate from none at
		// all, so it would be left to authenticate what it cannot.
		return refuse(gatewayv1.ListenerReasonUnsupportedValue, "client certificate validation mode AllowInsecureFallback is not supported, only AllowValidOnly")
	case v.Mode != "" && v.Mode != gatewayv1.AllowValidOnly:
		return refuse(gatewayv1.ListenerReasonUnsupportedValue, "client certificate validation mode "+quote(string(v.Mode))+" is not supported")
	case len(v.CACertificateRefs) == 0 || len(v.CACertificateRefs) > maxCARefs:
		return refuse(gatewayv1.ListenerReasonNoValidCACertificate, "client certificate validation needs 1 to 16 caCertificateRefs")
	case !in.ConfigMapsReadable:
		return refuse(gatewayv1.ListenerReasonNoValidCACertificate, "this installation does not read ConfigMaps (gateway.backendTLSPolicy is false), so client certificates cannot be verified")
	}
	var bundle []byte
	note := func(reason gatewayv1.ListenerConditionReason, msg string) {
		if out.Unresolved == "" {
			out.Unresolved, out.Message = reason, msg
		}
	}
	for _, ref := range v.CACertificateRefs {
		ns := gw.Namespace
		if ref.Namespace != nil && *ref.Namespace != "" {
			ns = string(*ref.Namespace)
		}
		name := string(ref.Name)
		switch {
		case ref.Group != "" || ref.Kind != "ConfigMap":
			note(gatewayv1.ListenerReasonInvalidCACertificateKind, "caCertificateRefs must name ConfigMaps")
			continue
		case ns != gw.Namespace && !granted(in.Grants, "Gateway", gw.Namespace, "ConfigMap", ns, name):
			note(gatewayv1.ListenerReasonRefNotPermitted, "ConfigMap "+safe(ns)+"/"+safe(name)+" is in another namespace and no ReferenceGrant allows it")
			continue
		}
		pem, ok := in.ConfigMaps[policy.ObjectRef{Namespace: ns, Name: name}][CAKey]
		if !ok {
			note(gatewayv1.ListenerReasonInvalidCACertificateRef, "ConfigMap "+safe(name)+" does not exist or has no "+CAKey)
			continue
		}
		if err := envoycfg.CheckCABundle([]byte(pem)); err != nil {
			note(gatewayv1.ListenerReasonInvalidCACertificateRef, "ConfigMap "+safe(name)+": "+err.Error())
			continue
		}
		bundle = append(bundle, strings.TrimSpace(pem)+"\n"...)
	}
	if err := envoycfg.CheckCABundle(bundle); err != nil {
		msg := "no valid CA certificate for client certificate validation"
		if out.Message != "" {
			msg += ": " + out.Message
		} else {
			msg += ": " + err.Error()
		}
		out.NotAccepted, out.Message = gatewayv1.ListenerReasonNoValidCACertificate, msg
		return out
	}
	out.CA = bundle
	return out
}

// FrontendCARefs lists the ConfigMaps a Gateway's client certificate
// validation names, for reading them.
func FrontendCARefs(gw *gatewayv1.Gateway) []policy.ObjectRef {
	if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
		return nil
	}
	f := gw.Spec.TLS.Frontend
	vals := []*gatewayv1.FrontendTLSValidation{f.Default.Validation}
	for _, pp := range f.PerPort {
		vals = append(vals, pp.TLS.Validation)
	}
	var out []policy.ObjectRef
	for _, v := range vals {
		if v == nil {
			continue
		}
		for _, ref := range v.CACertificateRefs {
			ns := gw.Namespace
			if ref.Namespace != nil && *ref.Namespace != "" {
				ns = string(*ref.Namespace)
			}
			r := policy.ObjectRef{Namespace: ns, Name: string(ref.Name)}
			if ref.Group == "" && ref.Kind == "ConfigMap" && !containsRef(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

func containsRef(refs []policy.ObjectRef, r policy.ObjectRef) bool {
	for _, x := range refs {
		if x == r {
			return true
		}
	}
	return false
}
