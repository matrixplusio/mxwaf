package mgmtapi

import (
	"context"
	"net/netip"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// backendPods is what the route guard compares of a Service: the Pods it
// selects and the addresses its EndpointSlices hold. The boundary a second
// route must not cross is the Pods, not the Service's name: another Service
// over the same Pods (a chart's "-headless" one) reaches the same backend
// without the first route's protection.
type backendPods struct {
	ns       string
	found    bool
	external bool
	selector map[string]string
	addrs    map[netip.Addr]bool
}

// podReader reads backendPods once per Service for one guard call.
type podReader struct {
	ctx context.Context
	rd  client.Reader
	// slices: the EndpointSlices are in the cache. With ClusterIP backends
	// they are not, and listing them would start a cluster-wide informer of
	// whole slices; without endpoints, selectors that can meet refuse.
	slices bool
	seen   map[string]backendPods
}

// read takes "namespace/name". A Service that does not exist selects
// nothing; any other error is returned, and the guard refuses on it.
func (p *podReader) read(ref string) (backendPods, error) {
	if b, ok := p.seen[ref]; ok {
		return b, nil
	}
	ns, name, _ := strings.Cut(ref, "/")
	b := backendPods{ns: ns}
	var svc corev1.Service
	if err := p.rd.Get(p.ctx, client.ObjectKey{Namespace: ns, Name: name}, &svc); err != nil {
		if !apierrors.IsNotFound(err) {
			return b, err
		}
		p.seen[ref] = b
		return b, nil
	}
	b.found = true
	b.external = svc.Spec.Type == corev1.ServiceTypeExternalName
	b.selector = svc.Spec.Selector
	if p.slices && !b.external {
		var list discoveryv1.EndpointSliceList
		if err := p.rd.List(p.ctx, &list, client.InNamespace(ns), client.MatchingLabels{discoveryv1.LabelServiceName: name}); err != nil {
			return b, err
		}
		b.addrs = map[netip.Addr]bool{}
		for _, s := range list.Items {
			// Endpoints not ready count too: they are the same Pods, and
			// will take traffic once they are.
			for _, e := range s.Endpoints {
				for _, a := range e.Addresses {
					if ip, err := netip.ParseAddr(a); err == nil {
						b.addrs[ip.Unmap()] = true
					}
				}
			}
		}
	}
	p.seen[ref] = b
	return b, nil
}

// samePods: a and b can send to one Pod. Same namespace with one selector
// inside the other: every Pod of the narrower is one of the wider, even
// while there are none (scaled to zero). Same namespace with selectors that
// can both pick one Pod (no key with two values: a chart's Pods often carry
// two sets of labels): refused unless both have endpoints now, of one
// address family, and none in common; with none on either side the Pods are
// not known, and this guards authentication, so it errs on refusing. Or
// their endpoints share an address now, which also covers a Service of
// another namespace.
func samePods(a, b backendPods) bool {
	if a.ns == b.ns && len(a.selector) > 0 && len(b.selector) > 0 {
		if selectorWithin(a.selector, b.selector) || selectorWithin(b.selector, a.selector) {
			return true
		}
		if selectorsMeet(a.selector, b.selector) && (len(a.addrs) == 0 || len(b.addrs) == 0 || !shareFamily(a.addrs, b.addrs)) {
			return true
		}
	}
	for ip := range a.addrs {
		if b.addrs[ip] {
			return true
		}
	}
	return false
}

// selectorsMeet: one Pod can carry the labels of both.
func selectorsMeet(a, b map[string]string) bool {
	for k, v := range a {
		if w, ok := b[k]; ok && w != v {
			return false
		}
	}
	return true
}

// shareFamily: both hold an IPv4 address, or both an IPv6 one. Two
// single-stack Services over dual-stack Pods have no address in common.
func shareFamily(a, b map[netip.Addr]bool) bool {
	fam := func(m map[netip.Addr]bool) (v4, v6 bool) {
		for ip := range m {
			if ip.Is4() {
				v4 = true
			} else {
				v6 = true
			}
		}
		return
	}
	a4, a6 := fam(a)
	b4, b6 := fam(b)
	return a4 && b4 || a6 && b6
}

// selectorWithin: every key and value of small is in large.
func selectorWithin(small, large map[string]string) bool {
	for k, v := range small {
		if w, ok := large[k]; !ok || w != v {
			return false
		}
	}
	return true
}
