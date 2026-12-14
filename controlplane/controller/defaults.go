package controller

import (
	"context"
	"encoding/json"
	"k8s.io/apimachinery/pkg/types"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/matrixplusio/mxwaf/controlplane/defaults"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// Defaults is where the installation's defaults are kept: one ConfigMap of
// the control plane's own namespace, made empty by the chart, that the
// control plane may read and update by that name alone. The management API
// writes it; every replica reads it from a cache of its own and rebuilds its
// Gateways when it changes.
//
// Unlike the page look, a default is not left out when it cannot be read:
// the mode it sets may be Block, and the trusted proxies decide whose word
// the client address is. What was last read stays; before anything was
// read, the WAF fields take the built-in defaults and Gateways without the
// trusted-proxies annotation are not updated (kube.PlatformProxies).
type Defaults struct {
	Namespace, Name string
	Reader          client.Reader
	// Source is the same cache, to watch the ConfigMap with.
	Source cache.Cache

	// Record, if set, writes an audit record: one when the ConfigMap is
	// made again without settings, which drops them (review L-1).
	Record func(map[string]any)

	throttle *gatewayThrottle

	mu   sync.Mutex
	last *defaults.Settings
	// uid is the ConfigMap's last read; recreated says it was made again
	// empty over settings, until settings are saved again.
	uid       types.UID
	recreated bool
}

// ConditionPlatformDefaults is the Gateway condition, False with reason
// ReasonDefaultsUnreadable, of a Gateway built while the installation's
// defaults could not be read. Absent otherwise. Read by its type and reason.
const (
	ConditionPlatformDefaults = "mxwaf.matrixplus.io/PlatformDefaults"
	ReasonDefaultsUnreadable  = "Unreadable"
)

var defaultsErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "mxwaf_controlplane_defaults_errors_total",
	Help: "Times the installation's defaults could not be read, by why: missing (the ConfigMap is gone; helm upgrade makes it again, empty: the built-in defaults then apply until the settings are saved again), read, parse; and recreated (made again empty over settings, which are lost; the audit log has them). The last settings read stay in effect; before any were read, no Gateway is updated.",
}, []string{"what"})

func init() {
	metrics.Registry.MustRegister(defaultsErrors)
	for _, w := range []string{"missing", "read", "parse", "recreated"} {
		defaultsErrors.WithLabelValues(w)
	}
}

// settings are the defaults to build with, and a note for the Gateway's
// status when they are not what is stored now: "" when they are. known is
// false when nothing was ever read. Nil gives none, known.
func (d *Defaults) settings(ctx context.Context) (s defaults.Settings, known bool, note string) {
	if d == nil {
		return defaults.Settings{}, true, ""
	}
	fresh, what, uid, history := d.read(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	if what == "" {
		// Made again empty, as helm upgrade does after a deletion, over
		// settings in effect: not silently (review L-1).
		if d.uid != "" && uid != d.uid && fresh.IsZero() && !history && d.last != nil && !d.last.IsZero() {
			d.recreated = true
			defaultsErrors.WithLabelValues("recreated").Inc()
			ctrl.Log.WithName("defaults").Error(nil, "the installation's defaults ConfigMap was made again without settings; the built-in defaults apply until they are saved again", "configMap", d.Namespace+"/"+d.Name)
			if d.Record != nil {
				before, _ := json.Marshal(*d.last)
				d.Record(map[string]any{"event": "defaults reset", "caller": "control plane", "resource": "settings/defaults",
					"namespace": d.Namespace, "name": d.Name, "outcome": "applied", "before": string(before),
					"reason": "the ConfigMap was made again without settings; the built-in defaults apply until they are saved again"})
			}
		}
		if !fresh.IsZero() || history {
			d.recreated = false
		}
		d.uid = uid
		d.last = &fresh
		if d.recreated {
			return fresh, true, "the installation's defaults ConfigMap was made again without settings: the built-in defaults are in effect; save the settings again (the audit log has the last ones)"
		}
		return fresh, true, ""
	}
	defaultsErrors.WithLabelValues(what).Inc()
	if d.last != nil {
		return *d.last, true, "the installation's defaults could not be read (" + what + "); the last ones read are in effect"
	}
	return defaults.Settings{}, false, "the installation's defaults could not be read (" + what + ") since the control plane started; the built-in WAF defaults are in effect, and a Gateway without its own trusted proxies is not updated"
}

// read gives the settings, why they could not be read, and of the
// ConfigMap its UID and whether it holds a history.
func (d *Defaults) read(ctx context.Context) (defaults.Settings, string, types.UID, bool) {
	var cm corev1.ConfigMap
	if err := d.Reader.Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: d.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return defaults.Settings{}, "missing", "", false
		}
		return defaults.Settings{}, "read", "", false
	}
	history := cm.Data[defaults.HistoryKey] != ""
	raw, ok := cm.Data[defaults.Key]
	if !ok || raw == "" {
		return defaults.Settings{}, "", cm.UID, history
	}
	s, err := defaults.Parse([]byte(raw))
	if err != nil {
		return defaults.Settings{}, "parse", cm.UID, history
	}
	return s, "", cm.UID, history
}

// platformProxies is what kube.Convert takes of the settings.
func platformProxies(s defaults.Settings, known bool, on bool) *kube.PlatformProxies {
	if !on {
		return nil
	}
	return &kube.PlatformProxies{Ranges: s.Proxies(), Unknown: !known}
}

// defaultsEvents rebuild this controller's Gateways when the settings
// change, through the throttle: a trusted proxy change replaces listeners,
// which drains connections, so a burst of saves is one.
func (r *Reconciler) defaultsEvents() handler.TypedEventHandler[*corev1.ConfigMap, reconcile.Request] {
	all := func(ctx context.Context, cm *corev1.ConfigMap) {
		for _, req := range r.ownedOnly(ctx, r.allGateways(ctx, cm)) {
			r.Defaults.throttle.signal(req.Namespace + "/" + req.Name)
		}
	}
	return handler.TypedFuncs[*corev1.ConfigMap, reconcile.Request]{
		CreateFunc: func(ctx context.Context, e event.TypedCreateEvent[*corev1.ConfigMap], _ workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			// Every Gateway is built at start anyway, with what it reads.
			if e.IsInInitialList {
				return
			}
			all(ctx, e.Object)
		},
		DeleteFunc: func(ctx context.Context, e event.TypedDeleteEvent[*corev1.ConfigMap], _ workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			all(ctx, e.Object)
		},
		UpdateFunc: func(ctx context.Context, e event.TypedUpdateEvent[*corev1.ConfigMap], _ workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if e.ObjectOld == nil || e.ObjectNew == nil || e.ObjectOld.Data[defaults.Key] != e.ObjectNew.Data[defaults.Key] {
				all(ctx, e.ObjectNew)
			}
		},
	}
}
