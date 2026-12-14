package kube

import (
	"slices"
	"strings"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// ServicePort names one port of a Service.
type ServicePort struct {
	Namespace, Name string
	Port            int32
}

// BackendTLS is what a BackendTLSPolicy asks of one Service port: TLS with
// these settings, or, when Problem is set, nothing at all. A port a policy
// targets is never spoken to in plain text instead, nor verified less.
type BackendTLS struct {
	Policy  policy.ObjectRef
	TLS     *envoycfg.UpstreamTLS
	Problem string
}

// BackendTLSVerdict is what a BackendTLSPolicy's status says.
type BackendTLSVerdict struct {
	// NotAccepted and Unresolved are Gateway API's reasons for the Accepted
	// and ResolvedRefs conditions, empty while they hold.
	NotAccepted, Unresolved string
	Message                 string
	// Targets are the Services the policy names, for finding the Gateways
	// it concerns.
	Targets []policy.ObjectRef
}

// caKey is the key of a ConfigMap holding trusted CA certificates.
const caKey = "ca.crt"

// CAKey is that key, for the controller's cache of ConfigMaps.
const CAKey = caKey

// policyReasonTargetNotFound is Gateway API's, spelt out where the
// generated constant has another name.
const policyReasonTargetNotFound = "TargetNotFound"

// ResolveBackendTLS works out, from the BackendTLSPolicies, the TLS settings
// of each Service port they target, and what each policy's status says.
//
// caCerts holds the "ca.crt" of the ConfigMaps policies may name, by
// namespace and name; one missing there does not exist or has none. With
// enabled false the installation does not do backend TLS: every policy is
// refused, and the ports it targets are not served, rather than reached in
// plain text against their owner's demand.
//
// Policies are taken oldest first. Each claims the Services it names, valid
// or not, so that an invalid policy closes its targets instead of leaving
// them in plain text; a target claimed already makes the newer policy
// Conflicted. A policy naming a port (sectionName, a port name) takes that
// port over one naming the whole Service. A policy in past (its namespace's
// quota leaves it out) is refused unread, and still claims its targets: they
// are not served rather than reached in plain text.
func ResolveBackendTLS(policies []*gatewayv1.BackendTLSPolicy, services map[policy.ObjectRef]Service, caCerts map[policy.ObjectRef]string, enabled bool, past map[policy.ObjectRef]string) (map[ServicePort]BackendTLS, map[policy.ObjectRef]BackendTLSVerdict) {
	sorted := slices.Clone(policies)
	sorted = slices.DeleteFunc(sorted, func(p *gatewayv1.BackendTLSPolicy) bool { return p == nil })
	slices.SortStableFunc(sorted, func(a, b *gatewayv1.BackendTLSPolicy) int {
		at, bt := a.CreationTimestamp.Time, b.CreationTimestamp.Time
		if at.IsZero() != bt.IsZero() {
			if at.IsZero() {
				return 1
			}
			return -1
		}
		if c := at.Compare(bt); c != 0 {
			return c
		}
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})

	type claimKey struct{ namespace, service, section string }
	claims := map[claimKey]policy.ObjectRef{}
	var order []claimKey
	settings := map[policy.ObjectRef]BackendTLS{}
	verdicts := map[policy.ObjectRef]BackendTLSVerdict{}
	for _, p := range sorted {
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		if _, seen := verdicts[ref]; seen {
			continue
		}
		var v BackendTLSVerdict
		var tls *envoycfg.UpstreamTLS
		if why, over := past[ref]; over {
			v.NotAccepted, v.Message = ReasonOverQuota, why+"; the ports it targets are not served"
		} else {
			v, tls = judgeBackendTLS(p, caCerts, enabled)
		}
		var keys []claimKey
		for _, t := range p.Spec.TargetRefs {
			if t.Group != "" || t.Kind != "Service" || !dnsLabel(string(t.Name)) {
				continue
			}
			section := ""
			if t.SectionName != nil {
				section = string(*t.SectionName)
			}
			k := claimKey{p.Namespace, string(t.Name), section}
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
			target := policy.ObjectRef{Namespace: p.Namespace, Name: string(t.Name)}
			if !slices.Contains(v.Targets, target) {
				v.Targets = append(v.Targets, target)
			}
		}
		conflicted := false
		for _, k := range keys {
			if _, taken := claims[k]; taken {
				conflicted = true
				continue
			}
			claims[k] = ref
			order = append(order, k)
		}
		bt := BackendTLS{Policy: ref, TLS: tls}
		if v.NotAccepted != "" {
			bt.TLS, bt.Problem = nil, "BackendTLSPolicy "+safe(p.Name)+" cannot be applied ("+v.NotAccepted+"), so the port is not served"
		}
		settings[ref] = bt
		switch {
		case conflicted:
			v.NotAccepted = string(gatewayv1.PolicyReasonConflicted)
			v.Message = "an older BackendTLSPolicy targets the same Service and port and takes precedence"
		case v.NotAccepted == "" && len(keys) > 0:
			if missing := missingTarget(services, p.Namespace, keys[0].service, keys[0].section); missing != "" {
				v.NotAccepted, v.Message = policyReasonTargetNotFound, missing
			}
		}
		verdicts[ref] = v
	}

	out := map[ServicePort]BackendTLS{}
	for _, k := range order {
		svc, ok := services[policy.ObjectRef{Namespace: k.namespace, Name: k.service}]
		if !ok {
			continue
		}
		for _, port := range svc.Ports {
			name := svc.PortNames[port]
			switch {
			case k.section == "":
				// A policy for this very port takes it.
				if _, specific := claims[claimKey{k.namespace, k.service, name}]; name != "" && specific {
					continue
				}
			case k.section != name:
				continue
			}
			out[ServicePort{Namespace: k.namespace, Name: k.service, Port: port}] = settings[claims[k]]
		}
	}
	return out, verdicts
}

// missingTarget says when a policy's target is not there: the Service, or
// the port its sectionName names.
func missingTarget(services map[policy.ObjectRef]Service, namespace, service, section string) string {
	svc, ok := services[policy.ObjectRef{Namespace: namespace, Name: service}]
	if !ok {
		return "Service " + safe(service) + " does not exist"
	}
	if section == "" {
		return ""
	}
	for _, port := range svc.Ports {
		if svc.PortNames[port] == section {
			return ""
		}
	}
	return "Service " + safe(service) + " has no port named " + quote(section)
}

// judgeBackendTLS checks one policy on its own and gives its TLS settings.
func judgeBackendTLS(p *gatewayv1.BackendTLSPolicy, caCerts map[policy.ObjectRef]string, enabled bool) (BackendTLSVerdict, *envoycfg.UpstreamTLS) {
	var v BackendTLSVerdict
	invalid := func(msg string) (BackendTLSVerdict, *envoycfg.UpstreamTLS) {
		v.NotAccepted, v.Message = string(gatewayv1.PolicyReasonInvalid), msg
		return v, nil
	}
	if !enabled {
		return invalid("BackendTLSPolicy is turned off in this installation; the ports it targets are not served rather than reached in plain text")
	}
	val := p.Spec.Validation
	switch {
	case len(p.Spec.TargetRefs) != 1:
		return invalid("exactly one targetRef is supported")
	case p.Spec.TargetRefs[0].Group != "" || p.Spec.TargetRefs[0].Kind != "Service":
		return invalid("the target must be a Service")
	case len(p.Spec.Options) > 0:
		return invalid("options are not supported")
	case strings.HasPrefix(string(val.Hostname), "*.") || !dnsName(string(val.Hostname)):
		return invalid("the hostname is not a valid DNS name")
	case len(val.SubjectAltNames) > 5:
		return invalid("more than 5 subjectAltNames")
	case val.WellKnownCACertificates != nil && len(val.CACertificateRefs) > 0:
		return invalid("caCertificateRefs and wellKnownCACertificates exclude each other")
	case val.WellKnownCACertificates != nil:
		// Whether the gateway image carries a system CA bundle, and where, is
		// not verified; trusting a file that may be missing or empty is not
		// something to guess at.
		return invalid("wellKnownCACertificates is not supported; name a ConfigMap with ca.crt in caCertificateRefs")
	case len(val.CACertificateRefs) > 8:
		return invalid("more than 8 caCertificateRefs")
	}
	tls := &envoycfg.UpstreamTLS{ServerName: string(val.Hostname)}
	for _, s := range val.SubjectAltNames {
		switch s.Type {
		case gatewayv1.HostnameSubjectAltNameType:
			if !dnsName(strings.TrimPrefix(string(s.Hostname), "*.")) {
				return invalid("a subjectAltName is not a valid hostname")
			}
			tls.SubjectAltNames = append(tls.SubjectAltNames, envoycfg.SubjectAltName{Value: string(s.Hostname)})
		case gatewayv1.URISubjectAltNameType:
			if !envoycfg.ValidURISAN(string(s.URI)) {
				return invalid("a subjectAltName is not a valid URI")
			}
			tls.SubjectAltNames = append(tls.SubjectAltNames, envoycfg.SubjectAltName{URI: true, Value: string(s.URI)})
		default:
			return invalid("subjectAltName type " + quote(string(s.Type)) + " is not supported")
		}
	}
	// The valid references are used, as Gateway API asks; the others make
	// ResolvedRefs false. With none valid the policy cannot be applied.
	var bundle []byte
	for _, ref := range val.CACertificateRefs {
		if ref.Group != "" || ref.Kind != "ConfigMap" {
			v.Unresolved = string(gatewayv1.BackendTLSPolicyReasonInvalidKind)
			v.Message = "caCertificateRefs must name ConfigMaps"
			continue
		}
		pem, ok := caCerts[policy.ObjectRef{Namespace: p.Namespace, Name: string(ref.Name)}]
		if !ok {
			v.Unresolved = worseCARef(v.Unresolved)
			v.Message = "ConfigMap " + safe(string(ref.Name)) + " does not exist or has no " + caKey
			continue
		}
		if err := envoycfg.CheckCABundle([]byte(pem)); err != nil {
			v.Unresolved = worseCARef(v.Unresolved)
			v.Message = "ConfigMap " + safe(string(ref.Name)) + ": " + err.Error()
			continue
		}
		bundle = append(bundle, strings.TrimSpace(pem)+"\n"...)
	}
	if err := envoycfg.CheckCABundle(bundle); err != nil {
		v.NotAccepted = string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate)
		switch {
		case len(val.CACertificateRefs) == 0:
			v.Message = "no caCertificateRefs"
		case len(bundle) == 0:
			v.Message = "no valid CA certificate: " + v.Message
		default:
			v.Message = "the CA certificates together: " + err.Error()
		}
		return v, nil
	}
	tls.CAPEM = bundle
	return v, tls
}

// worseCARef keeps InvalidKind over InvalidCACertificateRef: both are said,
// one reason fits in the condition.
func worseCARef(have string) string {
	if have != "" {
		return have
	}
	return string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef)
}

// CAConfigMapRefs lists the ConfigMaps the policies name, for reading only
// those.
func CAConfigMapRefs(policies []*gatewayv1.BackendTLSPolicy) []policy.ObjectRef {
	var out []policy.ObjectRef
	for _, p := range policies {
		if p == nil {
			continue
		}
		for _, ref := range p.Spec.Validation.CACertificateRefs {
			r := policy.ObjectRef{Namespace: p.Namespace, Name: string(ref.Name)}
			if ref.Group == "" && ref.Kind == "ConfigMap" && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}
