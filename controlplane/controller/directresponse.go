package controller

import (
	"sync"

	corev1 "k8s.io/api/core/v1"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Defaults of DirectResponseBudget: what the ConfigMap cache may hold of
// direct responses across the whole cluster.
const (
	DefaultDirectResponseConfigMaps = 256
	DefaultDirectResponseBytes      = 1 << 20
)

// DirectResponseBudget bounds what the ConfigMap cache keeps of direct
// responses: every ConfigMap of the cluster passes through it, and any
// namespace can write the keys, so without a bound one tenant could make the
// control plane hold as much as it likes. Within the bound the keys are kept
// first come, first served: the cache cannot take back what it holds, so a
// later ConfigMap never pushes out an earlier one, and what is held never
// exceeds the bound. At start the cache lists ConfigMaps in the API server's
// order, by namespace and name. One left out is marked (kube.
// DirectResponseDroppedKey), and the rules naming it answer 500; it is taken
// once room is made and it changes, or the control plane restarts.
type DirectResponseBudget struct {
	MaxConfigMaps int
	MaxBytes      int

	mu    sync.Mutex
	held  map[policy.ObjectRef]int
	bytes int
}

// Transform is CAConfigMapTransform with the direct response keys kept
// within the budget.
func (b *DirectResponseBudget) Transform(obj any) (any, error) {
	in, ok := obj.(*corev1.ConfigMap)
	if !ok {
		return obj, nil
	}
	o, err := CAConfigMapTransform(obj)
	if err != nil {
		return o, err
	}
	out := o.(*corev1.ConfigMap)
	keys := map[string]string{}
	size := 0
	for k, limit := range kube.DirectResponseKeys {
		if v, ok := in.Data[k]; ok {
			if len(v) > limit {
				v = v[:limit+1]
			}
			keys[k] = v
			size += len(k) + len(v)
		}
	}
	ref := policy.ObjectRef{Namespace: in.Namespace, Name: in.Name}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.held == nil {
		b.held = map[policy.ObjectRef]int{}
	}
	// What this ConfigMap held before is given back first: its new version
	// replaces it in the cache.
	if prev, ok := b.held[ref]; ok {
		b.bytes -= prev
		delete(b.held, ref)
	}
	if len(keys) == 0 {
		return out, nil
	}
	if out.Data == nil {
		out.Data = map[string]string{}
	}
	if len(b.held) >= b.MaxConfigMaps || b.bytes+size > b.MaxBytes {
		out.Data[kube.DirectResponseDroppedKey] = "true"
		return out, nil
	}
	b.held[ref] = size
	b.bytes += size
	for k, v := range keys {
		out.Data[k] = v
	}
	return out, nil
}

// Forget gives back what a ConfigMap that is gone held.
func (b *DirectResponseBudget) Forget(ref policy.ObjectRef) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if prev, ok := b.held[ref]; ok {
		b.bytes -= prev
		delete(b.held, ref)
	}
}
