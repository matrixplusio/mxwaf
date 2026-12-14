package provision

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// AnnotationAddressKey, on a Service, names the class's address annotation
// written there, so that it is taken off once the addresses or the class's
// annotation change.
const AnnotationAddressKey = "mxwaf.matrixplus.io/address-annotation"

// RequestedAddresses reads a Gateway's spec.addresses: the addresses it asks
// for by value, or why the request cannot be served at all (Gateway API's
// UnsupportedAddress). An IPAddress without a value asks for any address,
// which the Service is given anyway.
func RequestedAddresses(gw *gatewayv1.Gateway) ([]netip.Addr, string) {
	var out []netip.Addr
	for _, a := range gw.Spec.Addresses {
		if a.Type != nil && *a.Type != gatewayv1.IPAddressType {
			return nil, "spec.addresses: only addresses of type IPAddress are supported"
		}
		if a.Value == "" {
			continue
		}
		ip, err := netip.ParseAddr(a.Value)
		if err != nil || ip.Zone() != "" {
			return nil, "spec.addresses: " + strconv.Quote(a.Value) + " is not an IP address"
		}
		if ip = ip.Unmap(); !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out, ""
}

// AddressProblem says why the class cannot give the Gateway the addresses
// it asks for (Gateway API's AddressNotUsable), or "". Only a load balancer
// takes an address asked for, and only one the class allows: otherwise a
// tenant could take an address meant for another.
func (p *Parameters) AddressProblem(d corev1.ServiceType, want []netip.Addr) string {
	if len(want) == 0 {
		return ""
	}
	if p.serviceType(d) != corev1.ServiceTypeLoadBalancer {
		return "spec.addresses: the class's proxies have a Service of type " + string(p.serviceType(d)) + ", which takes no address asked for; only LoadBalancer does"
	}
	if len(want) > 1 && p.addressAnnotation() == "" {
		return "spec.addresses: the class asks the load balancer for one address (spec.loadBalancerIP); more take the class's service.loadBalancerIPAnnotation"
	}
	var cidrs []netip.Prefix
	if p != nil {
		cidrs = p.AddressCIDRs
	}
	for _, a := range want {
		if !slices.ContainsFunc(cidrs, func(c netip.Prefix) bool { return c.Contains(a) }) {
			return "spec.addresses: " + a.String() + " is not in the class's addresses.cidrs"
		}
	}
	return ""
}

func (p *Parameters) addressAnnotation() string {
	if p == nil || p.Service == nil {
		return ""
	}
	return p.Service.LoadBalancerIPAnnotation
}

// requestAddresses has the Service ask its load balancer for the addresses.
func (p *Parameters) requestAddresses(svc *corev1.Service, want []netip.Addr) {
	if len(want) == 0 || svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
		return
	}
	if key := p.addressAnnotation(); key != "" {
		vs := make([]string, len(want))
		for i, a := range want {
			vs[i] = a.String()
		}
		svc.Annotations[key] = strings.Join(vs, ",")
		svc.Annotations[AnnotationAddressKey] = key
		return
	}
	svc.Spec.LoadBalancerIP = want[0].String()
}

// assigned keeps of a Service's addresses those asked for, in the order
// asked: Gateway API has every address the Gateway has be one it asked for.
// missing lists those the load balancer has not given yet.
func assigned(have []gatewayv1.GatewayStatusAddress, want []netip.Addr) (out []gatewayv1.GatewayStatusAddress, missing []string) {
	ip := gatewayv1.IPAddressType
	for _, w := range want {
		if slices.ContainsFunc(have, func(a gatewayv1.GatewayStatusAddress) bool {
			got, err := netip.ParseAddr(a.Value)
			return (a.Type == nil || *a.Type == ip) && err == nil && got.Unmap() == w
		}) {
			out = append(out, gatewayv1.GatewayStatusAddress{Type: &ip, Value: w.String()})
		} else {
			missing = append(missing, w.String())
		}
	}
	return out, missing
}
