package controller

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// One control plane per cluster is what this version supports: two would
// overwrite each other's route and policy status. Guard makes a second one
// visible instead of letting it go unnoticed. The leader stamps each of our
// GatewayClasses with its namespace every minute; another namespace's stamp
// that keeps changing is another control plane. Neither stops serving: that
// would freeze every gateway's configuration.
//
// What is found is said on the GatewayClass and in the log, never in
// Gateway or route status: anything there that differs between the two
// control planes makes each rewrite what the other wrote, without end.
const (
	conditionControlPlane = "mxwaf.matrixplus.io/ControlPlane"
	conditionSingle       = "mxwaf.matrixplus.io/SingleControlPlane"
	controlPlanePrefix    = "served by the control plane in namespace "
	guardInterval         = time.Minute
	guardStale            = 3 * time.Minute
)

// Guard watches for a second control plane. It runs on the leader only.
type Guard struct {
	Client client.Client
	// Reader reads past the cache, for a retry after a write conflict: the
	// cache may still hold the version that conflicted.
	Reader client.Reader
	// Namespace identifies this control plane: two installations in one
	// namespace share a leader election lease, so only one of them writes.
	Namespace string
	// Now is this process's clock. Freshness is judged by when this guard
	// saw a stamp change, never by the time another one wrote: clocks of
	// two nodes may disagree.
	Now func() time.Time
	Log *slog.Logger
	// Features, when set, are written as the classes' supportedFeatures,
	// sorted by name as the API asks.
	Features []gatewayv1.SupportedFeature
	// Parameters, when set, judges a class's parametersRef: problem makes
	// the class Accepted=False with reason InvalidParameters; otherwise
	// using names the parameters in effect, or is "".
	Parameters func(ctx context.Context, gc *gatewayv1.GatewayClass) (problem, using string, err error)

	mu sync.Mutex
	// seen holds, per GatewayClass and foreign namespace, the last stamp of
	// that namespace and when this guard saw it change. A control plane
	// counts as present until its stamp has not changed for guardStale,
	// whatever the class carries at the moment: each beat overwrites the
	// other's stamp with this one's.
	seen   map[string]map[string]sighting
	others map[string]string // GatewayClass -> another control plane's namespace
}

type sighting struct {
	stamp string
	at    time.Time
}

// NeedLeaderElection: only the leader writes status.
func (g *Guard) NeedLeaderElection() bool { return true }

// Start beats until the context ends.
func (g *Guard) Start(ctx context.Context) error {
	t := time.NewTicker(guardInterval)
	defer t.Stop()
	for {
		if err := g.Beat(ctx); err != nil {
			g.Log.Error("checking for a second control plane", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Beat reads each class's stamp, then writes this control plane's.
func (g *Guard) Beat(ctx context.Context) error {
	var classes gatewayv1.GatewayClassList
	if err := g.Client.List(ctx, &classes); err != nil {
		return err
	}
	now := g.Now()
	g.mu.Lock()
	if g.seen == nil {
		g.seen = map[string]map[string]sighting{}
	}
	found := map[string]string{}
	for _, gc := range classes.Items {
		if string(gc.Spec.ControllerName) != ControllerName {
			continue
		}
		if c := meta.FindStatusCondition(gc.Status.Conditions, conditionControlPlane); c != nil {
			ns, ours := strings.CutPrefix(c.Message, controlPlanePrefix)
			if ours && ns != g.Namespace {
				stamp := c.LastTransitionTime.UTC().Format(time.RFC3339Nano)
				if g.seen[gc.Name] == nil {
					g.seen[gc.Name] = map[string]sighting{}
				}
				if prev, ok := g.seen[gc.Name][ns]; !ok || prev.stamp != stamp {
					g.seen[gc.Name][ns] = sighting{stamp: stamp, at: now}
				}
			}
		}
		// The first fresh one in order names the other, so that the report
		// is stable with more than two.
		var fresh []string
		for ns, s := range g.seen[gc.Name] {
			if now.Sub(s.at) < guardStale {
				fresh = append(fresh, ns)
			} else {
				delete(g.seen[gc.Name], ns)
			}
		}
		if len(fresh) > 0 {
			slices.Sort(fresh)
			found[gc.Name] = fresh[0]
		}
	}
	for class, ns := range found {
		if g.others[class] != ns {
			g.Log.Error("another control plane serves this GatewayClass too; this version supports one per cluster and the two overwrite each other's status: keep one",
				"gatewayClass", class, "otherNamespace", ns)
		}
	}
	g.others = found
	g.mu.Unlock()

	var errs []error
	for _, gc := range classes.Items {
		if string(gc.Spec.ControllerName) != ControllerName {
			continue
		}
		errs = append(errs, g.stamp(ctx, gc.Name, found[gc.Name], now))
	}
	return errors.Join(errs...)
}

// stamp writes this control plane's conditions on a class, retrying once on
// a write conflict with the class as it is now.
func (g *Guard) stamp(ctx context.Context, name, other string, now time.Time) error {
	var err error
	for attempt := range 2 {
		var reader client.Reader = g.Client
		if attempt > 0 && g.Reader != nil {
			reader = g.Reader
		}
		var gc gatewayv1.GatewayClass
		if err = reader.Get(ctx, types.NamespacedName{Name: name}, &gc); err != nil {
			return err
		}
		updated := gc.DeepCopy()
		// Accepted turns True from the API's default (Unknown, "Waiting
		// for controller") or an older generation's; a False written by
		// whatever else judges the class is left alone.
		accepted := metav1.Condition{
			Type: string(gatewayv1.GatewayClassConditionStatusAccepted), Status: metav1.ConditionTrue,
			Reason: string(gatewayv1.GatewayClassReasonAccepted), ObservedGeneration: gc.Generation,
		}
		problem, unread := "", false
		if g.Parameters != nil {
			var using string
			var perr error
			problem, using, perr = g.Parameters(ctx, &gc)
			// A passing failure to read them says nothing either way.
			unread = perr != nil
			if using != "" {
				accepted.Message = "proxies made with the parameters in ConfigMap " + using
			}
		}
		c := meta.FindStatusCondition(updated.Status.Conditions, string(gatewayv1.GatewayClassConditionStatusAccepted))
		switch {
		case unread:
		case problem != "":
			accepted.Status, accepted.Reason, accepted.Message = metav1.ConditionFalse, string(gatewayv1.GatewayClassReasonInvalidParameters), problem
			meta.SetStatusCondition(&updated.Status.Conditions, accepted)
		case c == nil || c.Status == metav1.ConditionUnknown || c.Status == metav1.ConditionTrue && (c.ObservedGeneration != gc.Generation || c.Message != accepted.Message) ||
			g.Parameters != nil && c.Status == metav1.ConditionFalse && c.Reason == string(gatewayv1.GatewayClassReasonInvalidParameters):
			// Ours to turn True: from the default, an older generation, or,
			// where this guard judges parameters, its own refusal of them.
			meta.SetStatusCondition(&updated.Status.Conditions, accepted)
		}
		meta.SetStatusCondition(&updated.Status.Conditions, metav1.Condition{
			Type: conditionControlPlane, Status: metav1.ConditionTrue, Reason: "Serving",
			Message: controlPlanePrefix + g.Namespace, ObservedGeneration: gc.Generation,
		})
		// The time is the heartbeat: set on every beat, not only on change.
		meta.FindStatusCondition(updated.Status.Conditions, conditionControlPlane).LastTransitionTime = metav1.NewTime(now)
		single := metav1.Condition{Type: conditionSingle, Status: metav1.ConditionTrue, Reason: "OneControlPlane", ObservedGeneration: gc.Generation}
		if other != "" {
			// Both control planes write the same words: the namespaces in
			// order, not "the other one".
			pair := []string{g.Namespace, other}
			slices.Sort(pair)
			single.Status, single.Reason = metav1.ConditionFalse, "SecondControlPlane"
			single.Message = "control planes in namespaces " + strings.Join(pair, " and ") + " both serve this GatewayClass; this version supports one per cluster: keep one"
		}
		meta.SetStatusCondition(&updated.Status.Conditions, single)
		if g.Features != nil {
			updated.Status.SupportedFeatures = slices.SortedFunc(slices.Values(g.Features), func(a, b gatewayv1.SupportedFeature) int {
				return strings.Compare(string(a.Name), string(b.Name))
			})
		}
		if err = g.Client.Status().Update(ctx, updated); !apierrors.IsConflict(err) {
			return err
		}
	}
	return err
}

// StampClass writes a class's conditions now, as a beat would: its
// parameters changed, and the status should not wait for the next beat.
func (g *Guard) StampClass(ctx context.Context, name string) error {
	return g.stamp(ctx, name, g.Other(name), g.Now())
}

// Other names the namespace of another control plane serving the class, if
// one was seen.
func (g *Guard) Other(class string) string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.others[class]
}
