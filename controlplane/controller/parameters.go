package controller

import (
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
)

// ClassParameters are the ConfigMaps a GatewayClass's parametersRef may
// name: in the control plane's namespace, and listed by the platform, each
// read through a reader of its own that may see that name alone (the Role
// grants these names and no other ConfigMap).
type ClassParameters struct {
	Namespace string
	// Readers holds, by name, each listed ConfigMap's reader.
	Readers map[string]client.Reader
	// Caches, when set, are those readers as caches, watched so that a
	// change reaches the Gateways at once.
	Caches map[string]cache.Cache
}

// What a class's status and its Gateways' say; never the ConfigMap's content.
const (
	paramsNotRegistered = "parametersRef is not a parameter object registered by the platform"
	paramsUnusable      = "no proxies made, changed or removed: the GatewayClass's parameters are unusable (see its status); proxies already there are kept as they are"
)

// classParams resolves a class's parameters: nil and "" without a
// parametersRef, the parameters and their name when usable, or the problem.
// A problem is never made good with the defaults: those could turn a
// Gateway meant to stay inside the cluster into a load balancer.
//
// err is a passing failure to read the ConfigMap: neither a verdict nor a
// reason to fall back; the caller tries again.
func (r *Reconciler) classParams(ctx context.Context, gc *gatewayv1.GatewayClass) (p *provision.Parameters, using, problem string, err error) {
	ref := gc.Spec.ParametersRef
	if ref == nil {
		return nil, "", "", nil
	}
	cp := r.Parameters
	ns := ""
	if ref.Namespace != nil {
		ns = string(*ref.Namespace)
	}
	if cp == nil || ref.Group != "" || ref.Kind != "ConfigMap" || ns != cp.Namespace || cp.Readers[ref.Name] == nil {
		return nil, "", paramsNotRegistered, nil
	}
	var cm corev1.ConfigMap
	switch err := cp.Readers[ref.Name].Get(ctx, types.NamespacedName{Namespace: cp.Namespace, Name: ref.Name}, &cm); {
	case apierrors.IsNotFound(err):
		return nil, "", "the parameter ConfigMap " + ref.Name + " does not exist", nil
	case err != nil:
		return nil, "", "", fmt.Errorf("reading the parameter ConfigMap %s: %w", ref.Name, err)
	}
	parsed, err := provision.ParseParameters(&cm)
	if err != nil {
		// Fixed words in status, which many can read; what was wrong, in
		// the log, the platform's own reading.
		log.FromContext(ctx).Info("GatewayClass parameters unusable", "class", gc.Name, "configMap", ref.Name, "error", err.Error())
		return nil, "", "the parameter ConfigMap " + ref.Name + " is not usable: it holds something other than service.type, replicas, http.extraMethods, http.http10 and listener in range, as JSON, and error pages within bounds (details in the control plane's log)", nil
	}
	// The installation's PROXY protocol trusts load balancers only: through
	// a node port the peer is a node, or a pod reaching one.
	if pv := r.Provisioner; pv != nil && pv.Defaults.ProxyProtocol.Enabled && parsed.Service != nil && parsed.Service.Type != nil && *parsed.Service.Type == corev1.ServiceTypeNodePort {
		return nil, "", "the parameter ConfigMap " + ref.Name + " asks for service.type NodePort, which the installation's PROXY protocol does not allow", nil
	}
	return parsed, cp.Namespace + "/" + ref.Name, "", nil
}

// classOptions puts into the conversion's input what a class's parameters
// give its routes: what they open beyond the protocol guards, the error
// pages, and the backends outside the cluster. Parameters that are unusable
// give the strict default: unlike the proxies' Service, nothing here can be
// widened by falling back, and the class's status already says what is
// wrong.
func (r *Reconciler) classOptions(ctx context.Context, class string, in *kube.Input) error {
	var gc gatewayv1.GatewayClass
	var p *provision.Parameters
	switch err := r.Client.Get(ctx, types.NamespacedName{Name: class}, &gc); {
	case apierrors.IsNotFound(err):
	case err != nil:
		return err
	default:
		if p, _, _, err = r.classParams(ctx, &gc); err != nil {
			return err
		}
	}
	in.HTTP = p.HTTPOptions()
	in.External = kube.ExternalBackends{}
	// Listener parameters: the install's layer, then the class's over it.
	// Unusable class parameters leave the install's alone.
	in.Settings = policy.GatewaySettings{}
	if r.Provisioner != nil {
		in.Settings = in.Settings.WithListener(r.Provisioner.Defaults.ListenerSettings())
	}
	if p != nil {
		in.External = p.External
		in.Settings = in.Settings.WithListener(p.ListenerSettings)
	}
	if r.Resolver != nil {
		in.External.Lookup = r.Resolver.Lookup
	}
	return nil
}

// GuardParameters is what the Guard writes on a class; err leaves its
// Accepted condition as it is.
func (r *Reconciler) GuardParameters(ctx context.Context, gc *gatewayv1.GatewayClass) (problem, using string, err error) {
	_, using, problem, err = r.classParams(ctx, gc)
	return problem, using, err
}

// noteClassParams has the class's status written at once when what its
// parameters come to changed, rather than at the next beat.
func (r *Reconciler) noteClassParams(ctx context.Context, class, state string) {
	if r.ClassStatus == nil || !r.leader() {
		return
	}
	r.mu.Lock()
	if r.paramState == nil {
		r.paramState = map[string]string{}
	}
	changed := r.paramState[class] != state
	r.paramState[class] = state
	r.mu.Unlock()
	if changed {
		if err := r.ClassStatus(ctx, class); err != nil {
			r.mu.Lock()
			delete(r.paramState, class)
			r.mu.Unlock()
		}
	}
}

// gatewaysOfParameters reconciles the Gateways of every class naming a
// parameter ConfigMap that changed.
func (r *Reconciler) gatewaysOfParameters(ctx context.Context, cm *corev1.ConfigMap) []reconcile.Request {
	var classes gatewayv1.GatewayClassList
	if err := r.Client.List(ctx, &classes); err != nil {
		return nil
	}
	var out []reconcile.Request
	for i := range classes.Items {
		gc := &classes.Items[i]
		ref := gc.Spec.ParametersRef
		if string(gc.Spec.ControllerName) != ControllerName || ref == nil || ref.Name != cm.Name {
			continue
		}
		for _, req := range r.gatewaysOfClass(ctx, gc) {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	return out
}
