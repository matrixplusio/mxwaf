package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/releases"
)

// releaseCoalesce is the least time between two rebuilds of one Gateway that
// releases set off: each changes the gateway-wide configuration, which is
// inline in the listener, and every listener update drains connections. A
// burst of releases is taken up in one.
const releaseCoalesce = 10 * time.Second

// Releases is where the bans the management API was asked to lift are kept
// (releases.Store): one ConfigMap, which the manager's cache holds alone of
// all ConfigMaps, so that every replica hears of a new release.
type Releases struct {
	Namespace, Name string
	Now             func() time.Time

	throttle *gatewayThrottle
}

// releases are the Gateway's releases to send, the problems to report with
// the Gateway, and how soon one held back comes due. A Gateway's entry that
// cannot be read whole sends none of it: which of its lines were meant cannot
// be told, and the Gateway's status says so.
func (r *Reconciler) releases(ctx context.Context, namespace, name string) ([]dataplane.Release, []string, time.Duration, error) {
	rel := r.Releases
	if rel == nil {
		return nil, nil, 0, nil
	}
	gw := types.NamespacedName{Namespace: namespace, Name: name}
	var cm corev1.ConfigMap
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: rel.Namespace, Name: rel.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, 0, nil
		}
		return nil, nil, 0, err
	}
	stored, problems := releases.Of(&cm, gw)
	if len(problems) > 0 {
		if len(problems) > 3 {
			problems = append(problems[:3], fmt.Sprintf("and %d more", len(problems)-3))
		}
		return nil, []string{"behavior releases: this Gateway's entry cannot all be read, and none of it is sent: " + strings.Join(problems, ", ")}, 0, nil
	}
	now := time.Now
	if rel.Now != nil {
		now = rel.Now
	}
	t := now()
	send, ahead := releases.Current(stored, t)
	var notes []string
	if len(ahead) > 0 {
		notes = append(notes, fmt.Sprintf("behavior releases: %d dated after this control plane's clock are held back until their time", len(ahead)))
	}
	return send, notes, releases.Next(stored, t), nil
}

// gatewaysOfReleases hands every Gateway the ConfigMap holds releases for to
// the throttle, which enqueues it; nothing is enqueued here directly.
func (r *Reconciler) gatewaysOfReleases(_ context.Context, obj client.Object) []reconcile.Request {
	cm, ok := obj.(*corev1.ConfigMap)
	if !ok || r.Releases == nil || r.Releases.throttle == nil {
		return nil
	}
	for _, gw := range releases.Gateways(cm) {
		r.Releases.throttle.signal(gw.Namespace + "/" + gw.Name)
	}
	return nil
}

// releaseEvent stands for a Gateway in the throttle's channel.
func releaseEvent(key string) event.GenericEvent {
	ns, name, _ := strings.Cut(key, "/")
	return event.GenericEvent{Object: &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}}
}

func gatewayRequest(_ context.Context, o client.Object) []reconcile.Request {
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: o.GetNamespace(), Name: o.GetName()}}}
}
