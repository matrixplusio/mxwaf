package provision

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// ParametersKey holds a GatewayClass's parameters in its ConfigMap.
const ParametersKey = "parameters.json"

// ErrorPagePrefix starts the keys of the class's error pages:
// errorPage.<status>.<html|txt|json>, beside ParametersKey.
const ErrorPagePrefix = "errorPage."

// errorPageTypes are the content types an error page key's ending gives.
var errorPageTypes = map[string]string{"html": "text/html", "txt": "text/plain", "json": "application/json"}

// MaxReplicas bounds a class's replicas.
const MaxReplicas = 32

// Parameters are what a GatewayClass may change of the defaults for its
// Gateways' proxies, nothing that reaches the pods' own specification, so
// that a change neither rolls the pods nor widens what they may do: the
// Service type and replicas, and what reaches the proxies' configuration
// alone (HTTP, ErrorPages, Listener). A nil field leaves the default.
type Parameters struct {
	Service *ServiceParameters `json:"service"`
	// Addresses bounds the addresses a Gateway of the class may ask for
	// (spec.addresses): none without it, so that a tenant cannot take an
	// address meant for another.
	Addresses *struct {
		CIDRs []string `json:"cidrs"`
	} `json:"addresses"`
	// ExternalBackends is what routes of the class's Gateways may reach
	// outside the cluster (kube.ExternalBackends): nothing without it.
	ExternalBackends *struct {
		Hosts         []string `json:"hosts"`
		CIDRs         []string `json:"cidrs"`
		EndpointCIDRs []string `json:"endpointCIDRs"`
	} `json:"externalBackends"`
	Replicas *int32 `json:"replicas"`
	// HTTP opens methods and HTTP/1.0 beyond the protocol guards
	// (envoycfg.HTTPOptions).
	HTTP *struct {
		ExtraMethods []string `json:"extraMethods"`
		HTTP10       bool     `json:"http10"`
	} `json:"http"`
	// Listener sets the class's Gateways' listener parameters, over the
	// install's and under each Gateway's GatewayPolicy, within the same
	// bounds (kube.ListenerSettings).
	Listener *v1alpha1.ListenerSpec `json:"listener"`
	// ListenerSettings is Listener, read.
	ListenerSettings policy.GatewaySettings `json:"-"`
	// ErrorPages are read from the ErrorPagePrefix keys, not the JSON.
	ErrorPages []envoycfg.Response `json:"-"`
	// AddressCIDRs and External are Addresses and ExternalBackends, read.
	AddressCIDRs []netip.Prefix        `json:"-"`
	External     kube.ExternalBackends `json:"-"`
}

// maxCIDRs bounds each list of prefixes.
const maxCIDRs = 64

// parseCIDRs reads a list of prefixes. Each is written as its network
// (10.0.0.0/8, not 10.0.0.3/8), so that what is allowed is what it reads
// as; and none is so wide that it allows about anything, which would make
// the list no bound at all.
func parseCIDRs(what string, in []string) ([]netip.Prefix, error) {
	if len(in) > maxCIDRs {
		return nil, fmt.Errorf("%s: at most %d prefixes", what, maxCIDRs)
	}
	var out []netip.Prefix
	for _, c := range in {
		p, err := netip.ParsePrefix(c)
		switch {
		case err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6():
			return nil, fmt.Errorf("%s: %q is not a prefix", what, c)
		case p.Masked() != p:
			return nil, fmt.Errorf("%s: %q is not written as its network (%s)", what, c, p.Masked())
		case p.Addr().Is4() && p.Bits() < 8, p.Addr().Is6() && p.Bits() < 16:
			return nil, fmt.Errorf("%s: %q is wider than /8 (IPv4) or /16 (IPv6)", what, c)
		}
		out = append(out, p)
	}
	return out, nil
}

// annotationTaken says whether an annotation is one the provisioner writes
// for itself, which the class cannot name.
func annotationTaken(key string) bool {
	return strings.HasPrefix(key, "mxwaf.matrixplus.io/")
}

// ServiceParameters are a class's settings of its Gateways' Services.
type ServiceParameters struct {
	Type *corev1.ServiceType `json:"type"`
	// LoadBalancerIPAnnotation, when set, is the annotation the load
	// balancer reads a Gateway's addresses from (comma-separated), in place
	// of spec.loadBalancerIP, which holds one.
	LoadBalancerIPAnnotation string `json:"loadBalancerIPAnnotation"`
	// SessionAffinity and its timeout replace the install's (both, when
	// SessionAffinity is set).
	SessionAffinity               *corev1.ServiceAffinity `json:"sessionAffinity"`
	SessionAffinityTimeoutSeconds int32                   `json:"sessionAffinityTimeoutSeconds"`
}

// maxAffinitySeconds is the API server's bound of a ClientIP timeout.
const maxAffinitySeconds = 86400

// checkAffinity checks a session affinity and its timeout: None (or unset)
// takes no timeout, ClientIP up to a day, 0 for the API server's 3 hours.
func checkAffinity(a corev1.ServiceAffinity, timeout int32) error {
	switch a {
	case "", corev1.ServiceAffinityNone:
		if timeout != 0 {
			return errors.New("sessionAffinityTimeoutSeconds needs sessionAffinity ClientIP")
		}
	case corev1.ServiceAffinityClientIP:
		if timeout < 0 || timeout > maxAffinitySeconds {
			return fmt.Errorf("sessionAffinityTimeoutSeconds must be from 1 to %d (0 for 10800)", maxAffinitySeconds)
		}
	default:
		return fmt.Errorf("sessionAffinity %q: None or ClientIP", a)
	}
	return nil
}

// Affinity is the proxies' Service's session affinity: the class's over the
// install's. ClientIP is written with its timeout (the API server's 10800
// when unset), None with none, as the API server leaves them, so that
// nothing differs from what is read back.
func (p *Parameters) Affinity(a corev1.ServiceAffinity, timeout int32) (corev1.ServiceAffinity, *corev1.SessionAffinityConfig) {
	if p != nil && p.Service != nil && p.Service.SessionAffinity != nil {
		a, timeout = *p.Service.SessionAffinity, p.Service.SessionAffinityTimeoutSeconds
	}
	if a != corev1.ServiceAffinityClientIP {
		return corev1.ServiceAffinityNone, nil
	}
	if timeout == 0 {
		timeout = corev1.DefaultClientIPServiceAffinitySeconds
	}
	return a, &corev1.SessionAffinityConfig{ClientIP: &corev1.ClientIPConfig{TimeoutSeconds: &timeout}}
}

// ParseParameters reads a parameter ConfigMap. It is written by the
// platform, and still read strictly: anything unknown, any other key, or a
// value out of range makes the whole of it unusable, rather than some of it
// taken and the rest left to the defaults.
func ParseParameters(cm *corev1.ConfigMap) (*Parameters, error) {
	if len(cm.BinaryData) > 0 {
		return nil, errors.New("binaryData is not read")
	}
	var pages []envoycfg.Response
	for k, v := range cm.Data {
		if k == ParametersKey {
			continue
		}
		page, ok := errorPage(k, v)
		if !ok {
			return nil, fmt.Errorf("only the key %s and %s<404|502|503|504>.<html|txt|json> are read", ParametersKey, ErrorPagePrefix)
		}
		pages = append(pages, page)
	}
	raw, ok := cm.Data[ParametersKey]
	if !ok {
		return nil, fmt.Errorf("no key %s", ParametersKey)
	}
	if len(raw) > 16384 {
		return nil, errors.New("larger than 16 KiB")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var p Parameters
	var err error
	if err = dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("not valid: %w", err)
	}
	if dec.More() {
		return nil, errors.New("more than one JSON value")
	}
	if p.Service != nil {
		if p.Service.Type != nil && !slices.Contains([]corev1.ServiceType{corev1.ServiceTypeClusterIP, corev1.ServiceTypeNodePort, corev1.ServiceTypeLoadBalancer}, *p.Service.Type) {
			return nil, errors.New("service.type must be ClusterIP, NodePort or LoadBalancer")
		}
		if p.Service.Type == nil && p.Service.LoadBalancerIPAnnotation == "" && p.Service.SessionAffinity == nil {
			return nil, errors.New("service needs a type, a loadBalancerIPAnnotation or a sessionAffinity")
		}
		if p.Service.SessionAffinity == nil && p.Service.SessionAffinityTimeoutSeconds != 0 {
			return nil, errors.New("service.sessionAffinityTimeoutSeconds needs service.sessionAffinity")
		}
		if a := p.Service.SessionAffinity; a != nil {
			if *a == "" {
				return nil, errors.New("service.sessionAffinity: None or ClientIP")
			}
			if err := checkAffinity(*a, p.Service.SessionAffinityTimeoutSeconds); err != nil {
				return nil, fmt.Errorf("service.%w", err)
			}
		}
		if a := p.Service.LoadBalancerIPAnnotation; a != "" && (len(validation.IsQualifiedName(a)) > 0 || annotationTaken(a)) {
			return nil, errors.New("service.loadBalancerIPAnnotation must be an annotation name, not one of mxwaf.matrixplus.io/")
		}
	}
	if p.Addresses != nil {
		if p.AddressCIDRs, err = parseCIDRs("addresses.cidrs", p.Addresses.CIDRs); err != nil {
			return nil, err
		}
	}
	if x := p.ExternalBackends; x != nil {
		if slices.ContainsFunc(x.Hosts, func(h string) bool { return h == "" || strings.Contains(h, ",") }) {
			return nil, errors.New("externalBackends.hosts: an entry is empty or holds a comma")
		}
		if p.External.Hosts, err = kube.ParseHostAllowlist(strings.Join(x.Hosts, ",")); err != nil {
			return nil, fmt.Errorf("externalBackends.hosts: %w", err)
		}
		if len(p.External.Hosts) > maxCIDRs {
			return nil, fmt.Errorf("externalBackends.hosts: at most %d", maxCIDRs)
		}
		if p.External.CIDRs, err = parseCIDRs("externalBackends.cidrs", x.CIDRs); err != nil {
			return nil, err
		}
		if p.External.EndpointCIDRs, err = parseCIDRs("externalBackends.endpointCIDRs", x.EndpointCIDRs); err != nil {
			return nil, err
		}
	}
	if p.Replicas != nil && (*p.Replicas < 1 || *p.Replicas > MaxReplicas) {
		return nil, fmt.Errorf("replicas must be from 1 to %d", MaxReplicas)
	}
	if p.Listener != nil {
		s, why := kube.ListenerSettings(*p.Listener)
		if len(why) > 0 {
			return nil, errors.New("listener: " + strings.Join(why, "; "))
		}
		p.ListenerSettings = s
	}
	slices.SortFunc(pages, func(a, b envoycfg.Response) int { return int(a.Status) - int(b.Status) })
	p.ErrorPages = pages
	// The generator's own check, here as well, so that the class's status
	// tells of a bad value rather than the Gateways'.
	if problems := envoycfg.HTTPOptionsProblems(p.HTTPOptions()); len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}
	return &p, nil
}

// ErrorPageInfo is what may be shown of one error page: never its body.
type ErrorPageInfo struct {
	Status      uint32 `json:"status"`
	ContentType string `json:"contentType"`
	Bytes       int    `json:"bytes"`
}

// ErrorPagesOf lists the error page keys of a parameter ConfigMap, by status
// and type, whether or not the rest of it is usable; keys of another shape
// are left out (ParseParameters refuses the whole ConfigMap over them).
func ErrorPagesOf(cm *corev1.ConfigMap) []ErrorPageInfo {
	var out []ErrorPageInfo
	for k, v := range cm.Data {
		if page, ok := errorPage(k, v); ok {
			out = append(out, ErrorPageInfo{Status: page.Status, ContentType: page.ContentType, Bytes: len(v)})
		}
	}
	slices.SortFunc(out, func(a, b ErrorPageInfo) int {
		if a.Status != b.Status {
			return int(a.Status) - int(b.Status)
		}
		return strings.Compare(a.ContentType, b.ContentType)
	})
	return out
}

// errorPage reads an error page key, or says it is not one.
func errorPage(key, value string) (envoycfg.Response, bool) {
	rest, ok := strings.CutPrefix(key, ErrorPagePrefix)
	if !ok {
		return envoycfg.Response{}, false
	}
	status, ext, ok := strings.Cut(rest, ".")
	ct, known := errorPageTypes[ext]
	code, err := strconv.ParseUint(status, 10, 32)
	if !ok || !known || err != nil || len(status) != 3 {
		return envoycfg.Response{}, false
	}
	return envoycfg.Response{Status: uint32(code), ContentType: ct, Body: value}, true
}

// HTTPOptions are the parameters' openings and error pages; nil p is the
// strict default.
func (p *Parameters) HTTPOptions() envoycfg.HTTPOptions {
	var o envoycfg.HTTPOptions
	if p == nil {
		return o
	}
	if p.HTTP != nil {
		o.ExtraMethods, o.HTTP10 = slices.Clone(p.HTTP.ExtraMethods), p.HTTP.HTTP10
	}
	o.ErrorPages = slices.Clone(p.ErrorPages)
	return o
}

// serviceType and replicas are the defaults with p applied.
func (p *Parameters) serviceType(d corev1.ServiceType) corev1.ServiceType {
	if p != nil && p.Service != nil && p.Service.Type != nil {
		return *p.Service.Type
	}
	return d
}

func (p *Parameters) replicas(d int32) int32 {
	if p != nil && p.Replicas != nil {
		return *p.Replicas
	}
	return d
}
