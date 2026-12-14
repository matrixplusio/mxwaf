package kube

import (
	"context"
	"errors"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// lastApplied is what client-side kubectl apply writes: the whole object
// again, every entry of a group a second time.
const lastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// readAnnotations are the only annotations the control plane reads of what
// tenants write; the cache keeps no other (review H-2: an annotation of
// 256 KiB on every route would otherwise stay in memory, in quota or not).
var readAnnotations = []string{v1alpha1.AnnotationTrustedProxies}

// TransformCached trims what the control plane's cache stores of the
// objects tenants write (routes, Gateways, grants, every kind of policy, IP
// groups): managedFields go, labels, finalizers and owner references, and
// every annotation but those read here (readAnnotations), the last applied
// configuration among them (reviews 4 H-2, 5 H-3; the quota batch's reviews
// H-2, 2 H-B: labels have no total bound in the API server, and a route can
// carry a megabyte of them). Nothing here reads those of these kinds: the
// labels read are a Namespace's, an EndpointSlice's and the provisioner's
// own objects', none of them trimmed here. Status is written to the status subresource, which takes neither
// from the request, and spec only through patches of /spec, so neither is
// ever written back without them. An IP group's entries are kept in
// canonical form, a 49-character IPv6 spelling as its shorter one; an entry
// that does not parse is kept as written, to be reported. The cache's
// groups are for building with: the management API reads a group as
// stored, from the API server, to show it, edit it or record it (review 6
// L-2). Anything not an object passes unchanged.
func TransformCached(obj any) (any, error) {
	o, ok := obj.(metav1.Object)
	if !ok {
		return obj, nil
	}
	if a := o.GetAnnotations(); len(a) > 0 {
		var kept map[string]string
		for _, k := range readAnnotations {
			if v, ok := a[k]; ok {
				if kept == nil {
					kept = map[string]string{}
				}
				kept[k] = v
			}
		}
		o.SetAnnotations(kept)
	}
	o.SetManagedFields(nil)
	o.SetLabels(nil)
	o.SetFinalizers(nil)
	o.SetOwnerReferences(nil)
	if g, ok := obj.(*v1alpha1.IPGroup); ok {
		for i, e := range g.Spec.Entries {
			if c, err := policy.CanonicalAccessEntry(e); err == nil {
				g.Spec.Entries[i] = c
			}
		}
	}
	return obj, nil
}

// GroupSlimmer keeps the cache from holding the entries of more than
// MaxGroupsPerNamespace groups of any namespace (review 6, the batch's
// "groups left out keep their metadata only"): a group arriving when its
// namespace has that many with entries already is cached without them.
// Which groups the bound keeps goes by creation (groupsPast), which the
// cache's arrival order is not, so a group the bound keeps may be one
// without its entries; Fill reads those from the API server. A nil
// slimmer keeps every group whole. Safe for concurrent use.
type GroupSlimmer struct {
	mu   sync.Mutex
	full map[string]map[types.UID]bool
	slim map[types.UID]bool
}

// NewGroupSlimmer makes a slimmer for one cache.
func NewGroupSlimmer() *GroupSlimmer {
	return &GroupSlimmer{full: map[string]map[types.UID]bool{}, slim: map[types.UID]bool{}}
}

// Transform is TransformCached, and drops the entries of a group
// past its namespace's share of whole groups.
func (s *GroupSlimmer) Transform(obj any) (any, error) {
	obj, err := TransformCached(obj)
	g, ok := obj.(*v1alpha1.IPGroup)
	if !ok || s == nil || err != nil {
		return obj, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	whole := s.full[g.Namespace]
	switch {
	case whole[g.UID]:
	case len(whole) < MaxGroupsPerNamespace:
		if whole == nil {
			whole = map[types.UID]bool{}
			s.full[g.Namespace] = whole
		}
		whole[g.UID] = true
		delete(s.slim, g.UID)
	default:
		s.slim[g.UID] = true
		g.Spec.Entries = nil
	}
	return g, nil
}

// Forget takes a deleted group out of the counts; a cache event handler's
// delete. A delete missed leaves its namespace counted one whole group too
// many: more groups slimmed, and read from the API server when used.
func (s *GroupSlimmer) Forget(obj any) {
	if s == nil {
		return
	}
	if d, ok := obj.(toolscache.DeletedFinalStateUnknown); ok {
		obj = d.Obj
	}
	g, ok := obj.(*v1alpha1.IPGroup)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.slim, g.UID)
	if whole := s.full[g.Namespace]; whole != nil {
		delete(whole, g.UID)
		if len(whole) == 0 {
			delete(s.full, g.Namespace)
		}
	}
}

// Slim says whether the cache holds the group without its entries.
func (s *GroupSlimmer) Slim(uid types.UID) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.slim[uid]
}

// Fill gives items with the groups the cache holds without entries, and
// that the bound keeps, read whole from live (the API server). items is not
// changed: the cache's objects are shared. A group gone meanwhile is left
// out; one that cannot be read fails the whole, as reading the groups
// would. keep, when not nil, says whether a group needs reading at all
// (one already parsed at its generation does not).
func (s *GroupSlimmer) Fill(ctx context.Context, live client.Reader, items []v1alpha1.IPGroup, keep func(*v1alpha1.IPGroup) bool) ([]v1alpha1.IPGroup, error) {
	if s == nil {
		return items, nil
	}
	var past map[string]bool
	out := items
	copied := false
	for i := range items {
		item := &items[i]
		if !s.Slim(item.UID) {
			continue
		}
		if past == nil {
			past = map[string]bool{}
			for ref := range groupsPast(items) {
				past[ref.Namespace+"/"+ref.Name] = true
			}
		}
		if past[item.Namespace+"/"+item.Name] || keep != nil && !keep(item) {
			continue
		}
		if live == nil {
			return nil, errors.New("an IP group the cache holds without its entries cannot be read: no reader")
		}
		var whole v1alpha1.IPGroup
		err := live.Get(ctx, client.ObjectKey{Namespace: item.Namespace, Name: item.Name}, &whole)
		if !copied {
			out = append([]v1alpha1.IPGroup(nil), items...)
			copied = true
		}
		switch {
		case apierrors.IsNotFound(err), err == nil && whole.UID != item.UID:
			// Gone, or made again: the cache's next event says so.
			out[i].UID = ""
			out[i].Name = ""
		case err != nil:
			return nil, err
		default:
			out[i].Spec = whole.Spec
			out[i].Generation = whole.Generation
		}
	}
	if !copied {
		return items, nil
	}
	kept := out[:0]
	for _, g := range out {
		if g.Name != "" {
			kept = append(kept, g)
		}
	}
	return kept, nil
}
