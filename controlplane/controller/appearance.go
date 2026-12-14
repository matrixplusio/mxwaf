package controller

import (
	"context"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// Appearance is where the installation's block page look is kept: one
// ConfigMap of the control plane's own namespace, which the chart makes empty
// and the control plane may read and update by that name alone, so tenants
// cannot write it. The management API writes it; every replica reads it from
// a cache of its own and rebuilds its Gateways when it changes.
type Appearance struct {
	Namespace, Name string
	Reader          client.Reader
	// Source is the same cache, to watch the ConfigMap with.
	Source cache.Cache

	throttle *gatewayThrottle
}

// ConditionPageLook is the Gateway condition, False with reason
// ReasonPageLookLeftOut, of a Gateway that serves the module's default pages
// because the installation's look would not fit its configuration. Absent
// otherwise. Read by its type and reason: its message is for people.
const (
	ConditionPageLook     = "mxwaf.matrixplus.io/PageLook"
	ReasonPageLookLeftOut = "LeftOut"
)

var appearanceErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "mxwaf_appearance_read_errors_total",
	Help: "Times the block page settings fell back to the defaults, by why: missing (the ConfigMap is gone; helm upgrade makes it again), read, parse, build (a gateway's configuration would not build with them, and was built without).",
}, []string{"what"})

func init() {
	metrics.Registry.MustRegister(appearanceErrors)
	for _, w := range []string{"missing", "read", "parse", "build"} {
		appearanceErrors.WithLabelValues(w)
	}
}

// settings are the block page's look to build with. Whatever cannot be read
// gives the defaults, counted: a look is not worth a gateway refusing its
// configuration, and the settings are checked before they are stored.
func (a *Appearance) settings(ctx context.Context) appearance.Settings {
	if a == nil {
		return appearance.Settings{}
	}
	var cm corev1.ConfigMap
	if err := a.Reader.Get(ctx, client.ObjectKey{Namespace: a.Namespace, Name: a.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			appearanceErrors.WithLabelValues("missing").Inc()
		} else {
			appearanceErrors.WithLabelValues("read").Inc()
		}
		return appearance.Settings{}
	}
	raw, ok := cm.Data[appearance.Key]
	if !ok || raw == "" {
		return appearance.Settings{}
	}
	s, err := appearance.Parse([]byte(raw))
	if err != nil {
		appearanceErrors.WithLabelValues("parse").Inc()
		return appearance.Settings{}
	}
	return s
}

// appearanceEvents rebuild this controller's Gateways, and no other, when the
// settings change: a change of anything else on the object (its labels, a
// resync) rebuilds nothing. Through the throttle: each rebuild replaces the
// listeners, which drains connections, so a burst of saves is one.
func (r *Reconciler) appearanceEvents() handler.TypedEventHandler[*corev1.ConfigMap, reconcile.Request] {
	all := func(ctx context.Context, cm *corev1.ConfigMap) {
		for _, req := range r.ownedOnly(ctx, r.allGateways(ctx, cm)) {
			r.Appearance.throttle.signal(req.Namespace + "/" + req.Name)
		}
	}
	return handler.TypedFuncs[*corev1.ConfigMap, reconcile.Request]{
		CreateFunc: func(ctx context.Context, e event.TypedCreateEvent[*corev1.ConfigMap], _ workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			// The cache's first list is a create too: every Gateway is built
			// at start anyway, with what it reads.
			if e.IsInInitialList {
				return
			}
			all(ctx, e.Object)
		},
		DeleteFunc: func(ctx context.Context, e event.TypedDeleteEvent[*corev1.ConfigMap], _ workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			all(ctx, e.Object)
		},
		UpdateFunc: func(ctx context.Context, e event.TypedUpdateEvent[*corev1.ConfigMap], _ workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if appearanceChanged(e.ObjectOld, e.ObjectNew) {
				all(ctx, e.ObjectNew)
			}
		},
	}
}

// appearanceChanged says whether two versions of the ConfigMap hold other
// settings.
func appearanceChanged(before, after *corev1.ConfigMap) bool {
	if before == nil || after == nil {
		return true
	}
	return before.Data[appearance.Key] != after.Data[appearance.Key]
}
