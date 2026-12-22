// Package controller connects the control plane to a Kubernetes cluster: it
// watches the resources a Gateway depends on, rebuilds the Gateway's
// snapshot when any of them changes, and reports the outcome in the status
// of the resources involved.
package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	kptr "k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/challenge"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/keyrotation"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
	"github.com/matrixplusio/mxwaf/controlplane/xds"
)

// ControllerName identifies this implementation in GatewayClasses and in
// route status. Gateways of any other class are not touched.
const ControllerName = "mxwaf.matrixplus.io/gateway-controller"

// maxMessage bounds a status message; status is shown to tenants and stored
// in etcd.
const maxMessage = 1024

// The permissions below are what the controller needs cluster-wide, and all
// it gets there: it reads the resources a Gateway depends on and writes only
// status. What it makes for each Gateway (package provision) it writes in its
// own namespace alone, under a namespaced Role next to the deployment.
//
// It reads Secrets, for the certificates of HTTPS listeners. RBAC cannot
// narrow that to one Secret type, so the manager's cache asks only for
// kubernetes.io/tls Secrets (see TLSSecretSelector), and the code below
// drops any other type it is handed. Keys are kept in memory, sent only to
// the proxies of the Gateway that uses them, and never logged or written to
// status.
//
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=referencegrants,verbs=get;list;watch
//
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gatewayclasses;gateways;httproutes;grpcroutes;tlsroutes;tcproutes;backendtlspolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gatewayclasses/status;gateways/status;httproutes/status;grpcroutes/status;tlsroutes/status;tcproutes/status;backendtlspolicies/status,verbs=update
// +kubebuilder:rbac:groups=mxwaf.matrixplus.io,resources=wafpolicies;accesspolicies;backendpolicies;authpolicies;gatewaypolicies;ipgroups,verbs=get;list;watch
// +kubebuilder:rbac:groups=mxwaf.matrixplus.io,resources=wafpolicies/status;accesspolicies/status;backendpolicies/status;authpolicies/status;gatewaypolicies/status,verbs=update
// +kubebuilder:rbac:groups="",resources=services;namespaces,verbs=get;list;watch
//
// The ConfigMaps BackendTLSPolicies name, cluster-wide, are read under a
// ClusterRole of their own that the chart renders only when backend TLS is
// on, and cached with their ca.crt alone (CAConfigMapTransform).
//
// Leader election needs to write Leases, but only in the controller's own
// namespace. That belongs in a namespaced Role next to the deployment, not
// in this cluster-wide one, where it would let the controller rewrite any
// Lease in the cluster, including those of other controllers' elections.

// Reconciler rebuilds one Gateway at a time.
type Reconciler struct {
	Client client.Client
	// Reader reads what the cache does not hold, the interface definitions'
	// ConfigMaps; the API server directly. Client when nil.
	Reader client.Reader
	Store  *snapshot.Store
	// Rules are the rule files the WAF module loads on every Gateway.
	Rules []dataplane.RuleFile
	// Events is where every gateway's WAF module writes decision events.
	Events dataplane.Events
	// NamespaceWAFQuota is what one namespace's routes may hold of WAF
	// configuration; 0 is the default.
	NamespaceWAFQuota int
	// Quotas are the per-namespace processing quotas: past them a
	// namespace's newest objects are left out of every build, saying so in
	// their status (kube.PastQuota). A kind missing has none.
	Quotas kube.Quotas
	// MaxGateways and MaxGatewaysPerNamespace bound the Gateways built, the
	// oldest first, when there is no Provisioner; with one its bounds apply,
	// the same as those on proxies. 0 is none.
	MaxGateways, MaxGatewaysPerNamespace int
	// AccessTotal, when above 0, bounds the access rules of every gateway
	// together: each gets an equal share of it for each place among the
	// Gateways served (snapshot.GatewayAccessBudget).
	AccessTotal int
	// Challenge is the challenge service every gateway routes
	// /.mxwaf/challenge to, or nil for none.
	Challenge *snapshot.ChallengeService
	// ChallengeKeys, when set, gives the WAF module of one Gateway the keys
	// it checks challenge passes with.
	ChallengeKeys *ChallengeKeys
	// Releases, when set, is where the bans to lift are kept; nil sends none
	// (the installation's modules may not take them).
	Releases *Releases
	// RoomHolds, if set, keeps the waiting rooms held across restarts.
	RoomHolds *RoomHolds
	// accessCache keeps expanded access policies from one build to the next.
	accessCache kube.AccessCache
	// Appearance, when set, is where the block page's look is read; nil
	// leaves the module's defaults.
	Appearance *Appearance
	// Defaults, when set, is where the installation's defaults are read;
	// nil leaves the built-in defaults and no default trusted proxies.
	Defaults *Defaults
	// Publish, if set, receives the snapshot in effect after every
	// successful build, changed or not: delivery that failed once is retried
	// on the next reconcile instead of being skipped as "unchanged".
	Publish func(context.Context, *snapshot.Snapshot) error
	// Remove, if set, is told when a Gateway is gone or no longer ours.
	Remove func(gateway string)
	// Rejected, if set, says which versions of a gateway the proxies
	// refused, or "": see xds.Server.Rejected. Rejections, if set, is
	// signalled when that may have changed, and ChangedRejections names the
	// gateways it may have changed for.
	Rejected          func(gateway string) string
	Rejections        <-chan struct{}
	ChangedRejections func() []string
	// Standing, if set, says how a gateway's proxies connected to this replica
	// stand: all that Rejected can speak for. Replicas is how many replicas
	// run, each with proxies of its own; zero means one.
	Standing func(gateway string) xds.Standing
	Replicas int
	// Preflight, if set, checks definitions with the module's own code
	// before they are delivered.
	Preflight *preflight.Checker
	// IsLeader, if set, says whether this replica writes status. Every
	// replica builds snapshots, because every replica serves the proxies
	// connected to it; only one writes status, so that replicas do not
	// overwrite each other.
	IsLeader func() bool
	// Elected, if set, is closed when this replica becomes leader. Every
	// Gateway is then looked at again at once: until then this replica made
	// no proxies and wrote no status, and waiting for the follower resync
	// would leave a new Gateway, or one whose proxies were just replaced by
	// an upgrade, without any for up to a minute longer.
	Elected <-chan struct{}
	// GRPCRoutes says whether the cluster has the GRPCRoute resource. A
	// cluster with only the HTTPRoute part of Gateway API must still be
	// served; there GRPCRoutes are neither watched nor listed.
	GRPCRoutes bool
	// TLSRoutes, TCPRoutes and BackendTLSPolicies say the same of those
	// resources: those missing are neither watched nor listed.
	TLSRoutes, TCPRoutes, BackendTLSPolicies bool
	// BackendPolicies: the BackendPolicy CRD is installed. Without it none
	// is watched or listed, and backends keep Envoy's defaults.
	BackendPolicies bool
	// GatewayPolicies: the GatewayPolicy CRD is installed. Without it none
	// is watched or listed, and listeners keep what the install and class
	// layers give them: the hardened defaults, unless those layers tighten
	// or widen within bounds.
	GatewayPolicies bool
	// AuthPolicies: the AuthPolicy CRD is installed. Without it none can
	// exist, so none is watched or listed.
	AuthPolicies bool
	// IPGroups: the IPGroup CRD is installed. Without it none is watched,
	// and an access policy that refers to a group is invalid.
	IPGroups bool
	// GroupNamespace is the control plane's namespace, whose IP groups are
	// global: every access policy may refer to them.
	GroupNamespace string
	// GroupSlim, when set, is the cache's slimmer of IP groups; the groups
	// it holds without their entries are read whole with Reader.
	GroupSlim *kube.GroupSlimmer
	// JWKSAllowedHosts are the hosts AuthPolicies may fetch keys from
	// outside the cluster; empty allows none.
	JWKSAllowedHosts kube.HostAllowlist
	// OIDCAllowedHosts are the hosts sign-in providers may be on; OIDCKey is
	// the master key sign-in cookie keys are derived from, without which no
	// sign-in is applied; OIDCSecrets reads sign-in Secrets from OIDCCache,
	// the cache of that type alone (OIDCSecretSelector), which is watched.
	OIDCAllowedHosts kube.HostAllowlist
	OIDCKey          []byte
	OIDCSecrets      client.Reader
	OIDCCache        cache.Cache
	// AuthAccepted says what each proxy of a gateway runs, by kind
	// (xds.Server.AcceptedVersions); AuthSettle is how long a listener
	// replaced keeps serving (the proxies' drain time). Routes asking for
	// authentication answer 503 until their filters are known to be in
	// effect (authgate.go); without AuthAccepted they always do.
	AuthAccepted func(gateway string) []map[string]string
	AuthSettle   time.Duration
	// Now, when set, replaces the clock for the above.
	Now      func() time.Time
	authGate authGate
	// roomsBuiltFor: by store key, the UID of the Gateway its snapshot was
	// built for. A snapshot of another Gateway of the same name, deleted
	// and made again between two builds, holds no rooms for this one.
	roomsBuiltFor sync.Map
	// touched: by store key, the Gateways a build was started for, until
	// forgotten: a build leaves state in memory (pending, the auth gate,
	// definitions, endpoint metrics) before any snapshot is stored, and a
	// deletion must find its way to the cleanup even with the class gone.
	touched sync.Map
	// statusAsks asks for the policies' status alone (policyStatusRequest)
	// through the queue, which folds many asks into one. Nil outside a
	// manager: written at once then.
	statusAsks chan event.GenericEvent
	// BackendTLS: the installation does TLS to backends. Off, every
	// BackendTLSPolicy is refused and the ports it targets are not served,
	// rather than reached in plain text (kube.ResolveBackendTLS).
	BackendTLS bool
	// CAConfigMaps reads the ConfigMaps BackendTLSPolicies, Gateways'
	// client certificate validation and AuthPolicies name, each held with
	// its ca.crt and jwks.json alone (CAConfigMapTransform); CACache is that
	// cache, watched. Nil with BackendTLS off, which refuses what needs them.
	CAConfigMaps client.Reader
	// Resolver resolves the names of ExternalName Services the classes
	// allow; nil resolves none, and their backends answer 503.
	Resolver *Resolver
	// DirectResponses is the budget of direct response keys CAConfigMaps'
	// cache keeps (directresponse.go); nil when it keeps none.
	DirectResponses *DirectResponseBudget
	CACache         cache.Cache
	// Provisioner, when set, makes each Gateway's proxies; their state is
	// then part of the Gateway's status. Without it the proxies are someone
	// else's to run.
	Provisioner *provision.Provisioner
	// ClassConflict, if set, names the namespace of another control plane
	// serving a GatewayClass (Guard.Other): its Gateways' proxies are then
	// neither made nor removed, or the two would fight over them.
	ClassConflict func(class string) string
	// Parameters are the ConfigMaps GatewayClasses may take parameters
	// from; nil takes none, and a class naming any is refused.
	Parameters *ClassParameters
	// ClassStatus, if set, writes a class's status at once (Guard.StampClass).
	ClassStatus func(ctx context.Context, class string) error
	// ClusterIPBackends sends a backend's requests to its Service's cluster
	// IP, as before EndpointSlices were read, instead of to its ready
	// endpoints; nothing switches to it by itself.
	ClusterIPBackends bool
	// UnmanagedEndpointSlices lets EndpointSlices that the endpointslice
	// controller did not make count too (see kube.Endpoints for why they do
	// not by default).
	UnmanagedEndpointSlices bool
	// WebSocketOff stops the gateways from taking WebSocket upgrades (see
	// envoycfg.Gateway.WebSocketOff).
	WebSocketOff bool

	// endpointThrottle, once running, takes endpoint changes to a Gateway.
	endpointThrottle *gatewayThrottle

	// pending holds, per Gateway whose last build or delivery failed, the
	// attachments of that attempt: the policies on them are not in effect
	// there yet, and their status must not say otherwise.
	mu        sync.Mutex
	pending   map[string][]policy.Attachment
	defMemory *definitionMemory
	// recheck, once running, reconciles a gateway again soon.
	recheck func(key string)
	// enqueue, once running, reconciles a Gateway; admitted is the last
	// admission, to see whose place changed.
	enqueue  func(types.NamespacedName)
	admitted map[string]bool
	// paramState is the last of each class's parameters said in its status.
	paramState map[string]string
}

func (r *Reconciler) setPending(gateway string, atts []policy.Attachment) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		r.pending = map[string][]policy.Attachment{}
	}
	if atts == nil {
		delete(r.pending, gateway)
		return
	}
	r.pending[gateway] = atts
}

func (r *Reconciler) pendingAttachments() []policy.Attachment {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, 0, len(r.pending))
	for name := range r.pending {
		names = append(names, name)
	}
	slices.Sort(names)
	var out []policy.Attachment
	for _, name := range names {
		out = append(out, r.pending[name]...)
	}
	return out
}

// resyncWhileFollower is how soon a replica that is not the leader
// reconciles again, so that status is written soon after it becomes leader.
const resyncWhileFollower = time.Minute

func (r *Reconciler) leader() bool { return r.IsLeader == nil || r.IsLeader() }

func (r *Reconciler) forget(key string) {
	r.touched.Delete(key)
	endpointsCut.DeleteLabelValues(key)
	r.Store.Delete(key)
	r.roomsBuiltFor.Delete(key)
	r.setPending(key, nil)
	r.definitionMemory().forget(key)
	r.authGate.forget(key)
	if r.Remove != nil {
		r.Remove(key)
	}
}

// SetupWithManager registers the reconciler and what it watches.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.RoomHolds != nil && r.RoomHolds.Ours == nil {
		r.RoomHolds.Ours = func(ctx context.Context, gw *gatewayv1.Gateway) bool {
			ours, err := r.ownsClass(ctx, string(gw.Spec.GatewayClassName))
			// Not known: kept, as before.
			return err != nil || (ours && gw.DeletionTimestamp == nil)
		}
	}
	// Missing until the Gateway that mounts them has been looked at: a
	// gauge left at 0 would say all is well before anything was checked.
	if r.ChallengeKeys != nil {
		challengeKeysMissing.Set(1)
	}
	if err := r.indexFields(context.Background(), mgr.GetFieldIndexer()); err != nil {
		return err
	}
	b := ctrl.NewControllerManagedBy(mgr).
		Named("gateway").
		// Not only on the leader: see IsLeader.
		WithOptions(controller.Options{NeedLeaderElection: kptr.To(false)}).
		// Only the Gateways this controller has to do with: see gatewayEvents.
		For(&gatewayv1.Gateway{}, builder.WithPredicates(r.gatewayEvents())).
		// A class's status changes every minute (see Guard) and says nothing
		// a Gateway is built from; only changes to its spec matter.
		Watches(&gatewayv1.GatewayClass{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfClass), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&gatewayv1.HTTPRoute{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfRoute)).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfService)).
		// Namespace labels decide admission; they change rarely, so they
		// simply rebuild all of this controller's Gateways.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.ownedGateways)).
		// Only its spec: this controller writes its status, and each write
		// would reconcile again. Only the Gateways its target reaches: a
		// tenant's policy must not rebuild everybody's.
		Watches(&v1alpha1.WAFPolicy{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfPolicy), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysUsingSecret)).
		// Grants decide both Secret and backend references: the Gateways
		// referring from the namespaces a grant names are rebuilt.
		Watches(&gatewayv1.ReferenceGrant{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfGrant)).
		Watches(&v1alpha1.AccessPolicy{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfAccessPolicy), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	if r.IPGroups {
		// Only its spec, and only the Gateways of the policies naming it.
		b = b.Watches(&v1alpha1.IPGroup{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfIPGroup), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	if r.BackendPolicies {
		// Only its spec, as for WAFPolicy.
		b = b.Watches(&v1alpha1.BackendPolicy{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfBackendPolicy), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	if r.GatewayPolicies {
		b = b.Watches(&v1alpha1.GatewayPolicy{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfGatewayPolicy), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	if r.GRPCRoutes {
		b = b.Watches(&gatewayv1.GRPCRoute{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfRoute))
	}
	if r.TLSRoutes {
		b = b.Watches(&gatewayv1.TLSRoute{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfRoute))
	}
	if r.TCPRoutes {
		b = b.Watches(&gatewayv1.TCPRoute{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfRoute))
	}
	if r.BackendTLSPolicies {
		// Only its spec: this controller writes its status.
		b = b.Watches(&gatewayv1.BackendTLSPolicy{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfBackendTLSPolicy), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	if r.CACache != nil {
		b = b.WatchesRawSource(source.Kind(r.CACache, &corev1.ConfigMap{}, handler.TypedEnqueueRequestsFromMapFunc(r.gatewaysOfCAConfigMap)))
	}
	if r.AuthPolicies {
		// Only its spec, as for WAFPolicy.
		b = b.Watches(&v1alpha1.AuthPolicy{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfAuthPolicy), builder.WithPredicates(predicate.GenerationChangedPredicate{}))
	}
	if r.OIDCCache != nil {
		b = b.WatchesRawSource(source.Kind(r.OIDCCache, &corev1.Secret{}, handler.TypedEnqueueRequestsFromMapFunc(r.gatewaysOfOIDCSecret)))
	}
	if cp := r.Parameters; cp != nil {
		// One cache per listed name, each seeing that ConfigMap alone.
		for _, name := range slices.Sorted(maps.Keys(cp.Caches)) {
			b = b.WatchesRawSource(source.Kind(cp.Caches[name], &corev1.ConfigMap{}, handler.TypedEnqueueRequestsFromMapFunc(r.gatewaysOfParameters)))
		}
	}
	if r.Provisioner != nil {
		// The cache holds only what the provisioner made (see main): their
		// changes, readiness and deletion by hand among them, go back to
		// their Gateway.
		for _, o := range ProxyObjects() {
			b = b.Watches(o, handler.EnqueueRequestsFromMapFunc(r.gatewayOfProxyObject))
		}
	}
	if r.ranks() {
		// A Gateway's place in the quota changes with others'.
		events := make(chan event.GenericEvent, 256)
		r.enqueue = func(nn types.NamespacedName) {
			ev := event.GenericEvent{Object: &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: nn.Namespace, Name: nn.Name}}}
			select {
			case events <- ev:
			default:
				go func() { events <- ev }()
			}
		}
		b = b.WatchesRawSource(source.Channel(events, handler.EnqueueRequestsFromMapFunc(gatewayRequest)))
	}
	if r.Resolver != nil {
		b = b.WatchesRawSource(source.Channel(r.Resolver.Changed(), handler.EnqueueRequestsFromMapFunc(r.ownedGateways)))
	}
	if h := r.RoomHolds; h != nil && h.Source != nil {
		b = b.WatchesRawSource(source.Kind(h.Source, &corev1.ConfigMap{}, r.roomHoldsEvents()))
	}
	if d := r.Defaults; d != nil && d.Source != nil {
		events := make(chan event.GenericEvent)
		d.throttle = newGatewayThrottle(releaseCoalesce, func(key string) { events <- releaseEvent(key) })
		b = b.WatchesRawSource(source.Kind(d.Source, &corev1.ConfigMap{}, r.defaultsEvents())).
			WatchesRawSource(source.Channel(events, handler.EnqueueRequestsFromMapFunc(gatewayRequest)))
	}
	if a := r.Appearance; a != nil && a.Source != nil {
		events := make(chan event.GenericEvent)
		a.throttle = newGatewayThrottle(releaseCoalesce, func(key string) { events <- releaseEvent(key) })
		b = b.WatchesRawSource(source.Kind(a.Source, &corev1.ConfigMap{}, r.appearanceEvents())).
			WatchesRawSource(source.Channel(events, handler.EnqueueRequestsFromMapFunc(gatewayRequest)))
	}
	if r.Elected != nil {
		b = b.WatchesRawSource(source.Channel(electionEvents(r.Elected), handler.EnqueueRequestsFromMapFunc(r.electedRequests)))
	}
	{
		r.statusAsks = make(chan event.GenericEvent, 1)
		b = b.WatchesRawSource(source.Channel(r.statusAsks, handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
			return []reconcile.Request{policyStatusRequest}
		})))
	}
	if !r.ClusterIPBackends {
		// Through the throttle: a rolling update is one rebuild a second at
		// most, per Gateway.
		events := make(chan event.GenericEvent)
		r.endpointThrottle = newGatewayThrottle(endpointCoalesce, func(key string) { events <- releaseEvent(key) })
		b = b.Watches(&discoveryv1.EndpointSlice{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfEndpointSlice)).
			WatchesRawSource(source.Channel(events, handler.EnqueueRequestsFromMapFunc(gatewayRequest)))
	}
	if r.Releases != nil {
		// The cache holds only the releases' ConfigMap (see main), so this
		// watches nothing else. Its changes reach a Gateway through the
		// throttle: a burst of releases is one listener update.
		events := make(chan event.GenericEvent)
		r.Releases.throttle = newGatewayThrottle(releaseCoalesce, func(key string) { events <- releaseEvent(key) })
		b = b.Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysOfReleases)).
			WatchesRawSource(source.Channel(events, handler.EnqueueRequestsFromMapFunc(gatewayRequest)))
	}
	if r.Rejections != nil {
		// A proxy chooses what it sends here: only its own gateway is looked
		// at again, and not often, so that one taken over cannot keep the
		// control plane reconciling.
		events := make(chan event.GenericEvent)
		throttle := newGatewayThrottle(rejectionRecheck, func(key string) {
			events <- event.GenericEvent{Object: &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: key}}}
		})
		r.recheck = throttle.signal
		go func() {
			for range r.Rejections {
				for _, key := range r.ChangedRejections() {
					throttle.signal(key)
				}
			}
		}()
		b = b.WatchesRawSource(source.Channel(events, handler.EnqueueRequestsFromMapFunc(r.gatewayOfKey)))
	}
	return b.Complete(r)
}

// electedRequests are what a new leader builds: every Gateway, and the
// policies' status alone, which a follower left unwritten.
func (r *Reconciler) electedRequests(ctx context.Context, obj client.Object) []reconcile.Request {
	return append(r.allGateways(ctx, obj), policyStatusRequest)
}

// electionEvents gives one event once elected is closed, which the
// controller maps to every Gateway.
func electionEvents(elected <-chan struct{}) <-chan event.GenericEvent {
	out := make(chan event.GenericEvent, 1)
	go func() {
		<-elected
		out <- event.GenericEvent{Object: &gatewayv1.Gateway{}}
	}()
	return out
}

// HasGRPCRoutes reports whether the cluster serves the GRPCRoute resource.
// Only "no such resource" is an answer; any other error is returned, so that
// a passing API server failure does not switch GRPCRoutes off for the life
// of the process.
func HasGRPCRoutes(mapper meta.RESTMapper) (bool, error) { return HasKind(mapper, "GRPCRoute") }

// HasKind reports, as HasGRPCRoutes does, whether the cluster serves a kind
// of Gateway API's v1.
func HasKind(mapper meta.RESTMapper, kind string) (bool, error) {
	_, err := mapper.RESTMapping(schema.GroupKind{Group: gatewayv1.GroupName, Kind: kind}, gatewayv1.GroupVersion.Version)
	switch {
	case err == nil:
		return true, nil
	case meta.IsNoMatchError(err):
		return false, nil
	}
	return false, err
}

// Reconcile rebuilds the snapshot of one Gateway and reports the outcome.
func (r *Reconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	if req == policyStatusRequest {
		return reconcile.Result{}, r.refreshPolicyStatus(ctx)
	}
	var gw gatewayv1.Gateway
	if err := r.Client.Get(ctx, req.NamespacedName, &gw); err != nil {
		if apierrors.IsNotFound(err) {
			gone := &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: req.Namespace, Name: req.Name}}
			// Asked first: what is kept in memory is part of the answer.
			known := r.knows(ctx, gone)
			// What memory holds of it goes in any case, at no cost: a
			// Gateway whose builds all failed has a pending entry and no
			// snapshot, and a follower may come after the leader has taken
			// the route status back.
			r.forget(storeKey(req.Namespace, req.Name))
			r.forgetThrottled(req.Namespace, req.Name)
			// A name no Gateway of this controller had (any route may name
			// one): no status to take back and nothing to come back for, but
			// an entry of its rooms, kept from before, goes.
			if !known {
				return r.dropHolds(ctx, req.Namespace, req.Name), nil
			}
			if r.RoomHolds != nil {
				r.RoomHolds.forget(req.Namespace, req.Name)
			}
			if !r.leader() {
				// Come back: if this replica becomes leader, it must still
				// take back the route status written about this Gateway.
				return reconcile.Result{RequeueAfter: resyncWhileFollower}, nil
			}
			var again reconcile.Result
			if r.RoomHolds != nil {
				// Its rooms are held no more: written at once, not held back,
				// and tried again until written.
				again.RequeueAfter = r.RoomHolds.store(ctx, r.Client, req.Namespace, req.Name, "", nil, true)
			}
			// Its policies' status too: with the last Gateway gone, no build
			// would write it. Asked for, once for many.
			r.askPolicyStatus(ctx)
			return again, errors.Join(r.forgetRouteEntries(ctx, gone), r.backendTLSStatus(ctx, gone, kube.Input{}, nil, nil), r.refreshGatewayPolicyStatus(ctx), r.collect(ctx))
		}
		return reconcile.Result{}, err
	}
	ours, err := r.ownsClass(ctx, string(gw.Spec.GatewayClassName))
	if err != nil {
		return reconcile.Result{}, err
	}
	// Being deleted counts as gone: a finalizer can hold the object for as
	// long as it likes, and its keys are not to be handed out meanwhile.
	if !ours || gw.DeletionTimestamp != nil {
		// Not ours, or no longer ours: forget it, and take back what this
		// controller said about it in route status. The Gateway's own status
		// is left to whoever owns it now. One this controller never had (an
		// Istio Gateway, say, at each of its status updates) has nothing to
		// take back, and is not come back for.
		known := r.knows(ctx, &gw)
		// Memory in any case, as for a Gateway gone.
		r.forget(storeKey(gw.Namespace, gw.Name))
		r.forgetThrottled(gw.Namespace, gw.Name)
		if !known {
			// Its place in the ranking goes too, known or not (after a
			// restart nothing is): back, it comes at the end (review H-1).
			var err error
			if r.leader() {
				err = r.dropAdmitted(ctx, &gw)
			}
			return r.dropHolds(ctx, gw.Namespace, gw.Name), err
		}
		if r.RoomHolds != nil {
			r.RoomHolds.forget(gw.Namespace, gw.Name)
		}
		if !r.leader() {
			return reconcile.Result{RequeueAfter: resyncWhileFollower}, nil
		}
		var again reconcile.Result
		if r.RoomHolds != nil {
			// Its rooms are held no more, as for a Gateway deleted: under
			// another class, or back under this one later with the same
			// UID, it inherits none.
			again.RequeueAfter = r.RoomHolds.store(ctx, r.Client, gw.Namespace, gw.Name, "", nil, true)
		}
		r.askPolicyStatus(ctx)
		return again, errors.Join(r.dropAdmitted(ctx, &gw), r.forgetRouteEntries(ctx, &gw), r.backendTLSStatus(ctx, &gw, kube.Input{}, nil, nil), r.refreshGatewayPolicyStatus(ctx), r.collect(ctx))
	}
	if res, done, err := r.unadmitted(ctx, &gw); done {
		return res, err
	}

	r.touched.Store(storeKey(gw.Namespace, gw.Name), struct{}{})
	in, routesPast, err := r.input(ctx, &gw)
	if err != nil {
		return reconcile.Result{}, err
	}
	if err := r.classOptions(ctx, string(gw.Spec.GatewayClassName), &in); err != nil {
		return reconcile.Result{}, err
	}
	in.GRPC, in.TLS, in.TCP = r.GRPCRoutes, r.TLSRoutes, r.TCPRoutes
	platform, platformKnown, platformNote := r.Defaults.settings(ctx)
	in.Platform = platformProxies(platform, platformKnown, r.Defaults != nil)
	tlsPolicies, tlsVerdicts, err := r.backendTLS(ctx, &in)
	if err != nil {
		return reconcile.Result{}, err
	}
	var backendList v1alpha1.BackendPolicyList
	if r.BackendPolicies {
		if err := r.Client.List(ctx, &backendList); err != nil {
			return reconcile.Result{}, err
		}
	}
	in.BackendPolicies = r.resolveBackendPolicies(backendList.Items, in.Services)
	gatewayPolicyList, gatewayPolicies, err := r.gatewayPolicies(ctx)
	if err != nil {
		return reconcile.Result{}, err
	}
	// The GatewayPolicy layer last, over what the install and class layers
	// left in in.Settings (classOptions).
	if s, ok := gatewayPolicies.For(policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name}); ok {
		in.Settings = in.Settings.WithListener(s)
	}
	authList, err := r.authInput(ctx, &gw, &in)
	if err != nil {
		return reconcile.Result{}, err
	}
	if r.Provisioner != nil {
		in.ReservedPorts = r.Provisioner.Defaults.ReservedPorts()
		// The same cap provisioning gives the proxies (-max-connections).
		pg := provision.Gateway{MaxConnections: gatewayPolicies.MaxConnections(policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name})}
		in.BackendConnections = uint32(min(pg.ConnectionLimit(r.Provisioner.Defaults), math.MaxUint32))
	}
	res := kube.Convert(in)
	var proxies []map[string]string
	if r.AuthAccepted != nil {
		proxies = r.AuthAccepted(storeKey(gw.Namespace, gw.Name))
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	authWait := r.authGate.hold(storeKey(gw.Namespace, gw.Name), &res.Gateway, res.RouteOwner, proxies, r.AuthSettle, now())
	endpointsCut.WithLabelValues(storeKey(gw.Namespace, gw.Name)).Set(float64(res.EndpointsCut))

	var wafList v1alpha1.WAFPolicyList
	if err := r.Client.List(ctx, &wafList); err != nil {
		return reconcile.Result{}, err
	}
	policies, wafPast := r.convertWAF(wafList.Items)

	accessList, access, err := r.accessPolicies(ctx)
	if err != nil {
		return reconcile.Result{}, err
	}

	build := snapshot.FromKube(res, policies, access, r.Rules)
	build.Location = gatewayPolicies.Location(policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name})
	build.Platform = platform.WAF()
	build.PoliciesPast = wafPast
	build.AccessBudget = r.accessBudget()
	var tracingNote string
	if r.Provisioner != nil {
		// The platform's, the same for every Gateway; nothing of a Gateway's
		// own reaches them.
		ops := r.Provisioner.Defaults.Operations()
		if ops != nil && ops.Tracing != nil && !ops.Tracing.Plaintext {
			pem, note, err := r.tracingCA(ctx)
			if err != nil {
				return reconcile.Result{}, err
			}
			if note != "" {
				// Without its CA no span is sent, never in plain text; said
				// in the Gateway's status, nothing else held up.
				ops.Tracing, tracingNote = nil, note
			} else {
				ops.Tracing.CAPEM = pem
			}
		}
		build.Gateway.Operations = ops
	}
	build.Events = r.Events
	build.NamespaceWAFQuota = r.NamespaceWAFQuota
	build.Challenge = r.Challenge
	keyFile, keysDue := r.challengeKeyFile(ctx, gw.Namespace, gw.Name)
	build.ChallengeKeyFile = keyFile
	defs := r.definitions(ctx, gw.Namespace, gw.Name)
	// What the provisioner mounts is the index: it is what the pods have.
	var mounted []string
	var mountErr error
	forbidden := 0
	if p := r.Provisioner; p != nil {
		if mounted, forbidden, mountErr = p.Definitions(ctx, gw.Namespace, gw.Name); mountErr != nil {
			defs.fixIndexError(mountErr)
		} else {
			defs.fixIndex(p.Namespace, mounted)
		}
	}
	build.Definitions = defs
	sendReleases, releaseNotes, releasesDue, err := r.releases(ctx, gw.Namespace, gw.Name)
	if err != nil {
		return reconcile.Result{}, err
	}
	build.Releases = sendReleases
	build.Appearance = r.Appearance.settings(ctx)
	build.Replicas = r.proxyReplicas(ctx, &gw)
	build.ProxiesSpread = r.proxiesSpread(ctx, &gw, build.Replicas)
	// Rooms in use are kept first: a route asking later, however old, does
	// not take one from a route its visitors are queueing on.
	build.HeldRooms = r.heldRooms(ctx, gw.Namespace, gw.Name, gw.UID, build.Gateway.Name)
	var snap *snapshot.Snapshot
	var buildErr error
	lookLeftOut := false
	if keepPrevious(res) {
		snap, buildErr = r.Store.Get(build.Gateway.Name), errNothingServed
	} else {
		snap, _, buildErr = r.Store.Update(build)
		// A look is never worth a gateway that stops taking updates: when the
		// gateway's WAF text is what failed, built again without the look.
		// Counted, alerted on and said in status only when that build
		// succeeds, which is when the look was the cause.
		if buildErr != nil && !build.Appearance.IsZero() && strings.Contains(buildErr.Error(), envoycfg.ProblemWAFText) {
			plain := build
			plain.Appearance = appearance.Settings{}
			if s2, _, err2 := r.Store.Update(plain); err2 == nil {
				appearanceErrors.WithLabelValues("build").Inc()
				snap, buildErr, lookLeftOut = s2, nil, true
			}
		}
		if buildErr == nil {
			r.roomsBuiltFor.Store(build.Gateway.Name, gw.UID)
			r.noteAccessTotal()
		}
	}
	if buildErr != nil {
		configRefused.WithLabelValues(storeKey(gw.Namespace, gw.Name)).Inc()
	} else {
		r.authGate.sent(storeKey(gw.Namespace, gw.Name), snap.Versions.Listeners, envoycfg.AuthFiltersIn(snap.Resources))
	}
	var errs []error
	// Returned, so that the build is tried again with backoff rather than
	// at the next resync.
	if buildErr != nil && defs.Unsettled() != nil {
		errs = append(errs, buildErr)
	}
	var deliveryErr error
	if buildErr == nil && r.Publish != nil {
		if err := r.Publish(ctx, snap); err != nil {
			deliveryErr = err
			errs = append(errs, fmt.Errorf("delivering %s: %w", snap.Gateway, err))
		}
	}
	// Keyed by the Gateway itself: a conversion that gave up returns a model
	// without a name or attachments. The proxies then still run the previous
	// snapshot, so its attachments are the ones whose policies are not
	// updated.
	key := storeKey(gw.Namespace, gw.Name)
	// Refused by a proxy counts too: it runs what it had, so what the policies
	// now ask for is not in effect there.
	// Taken once: what the status says, and when it is looked at again, must
	// agree, or silence that stops being new in between is never reported.
	var standing xds.Standing
	if r.Standing != nil {
		standing = r.Standing(key)
	}
	refused := r.Rejected != nil && r.Rejected(key) != "" || r.unconfirmed(standing)
	r.authGate.setRefused(key, r.Rejected != nil && r.Rejected(key) != "")
	if buildErr != nil || deliveryErr != nil || refused {
		atts := append([]policy.Attachment{}, res.Attachments...)
		if prev := r.Store.Get(key); prev != nil {
			atts = append(atts, prev.Attachments...)
		}
		// Never nil, so that a Gateway with no routes still counts as pending.
		r.setPending(key, atts)
	} else {
		r.setPending(key, nil)
	}
	if !r.leader() {
		return reconcile.Result{RequeueAfter: resyncWhileFollower}, errors.Join(errs...)
	}
	var prov *provisioned
	if r.Provisioner != nil {
		prov = &provisioned{}
		// A definition list that could not be read leaves the pods as they
		// are: rolling them on a guess could take a definition away.
		if mountErr == nil {
			p, err := r.provision(ctx, &gw, res, mounted, gatewayPolicies.MaxConnections(policy.ObjectRef{Namespace: gw.Namespace, Name: gw.Name}))
			if err != nil {
				errs = append(errs, err)
			}
			*prov = p
		} else {
			errs = append(errs, mountErr)
		}
	}

	// Status is written whatever happened above: a refused build is exactly
	// what the owners need to hear about.
	notes := releaseNotes
	if tracingNote != "" {
		notes = append(notes, tracingNote)
	}
	if forbidden > 0 {
		// A count, not names: the ConfigMaps are the platform's.
		notes = append(notes, fmt.Sprintf("interface definitions: %d listed ConfigMaps cannot be read by the control plane (permission denied) and are not mounted; names in the log", forbidden))
	}
	if buildErr == nil {
		if snap.ChallengeProblem != "" {
			// Otherwise invisible: without the challenge routes the path falls
			// through to the tenants' own routes.
			notes = append([]string{"challenge routes: " + snap.ChallengeProblem}, notes...)
		}
		if snap.ReleaseProblem != "" {
			notes = append(notes, snap.ReleaseProblem)
		}
	}
	if err := r.gatewayStatus(ctx, &gw, res, defs, standing, buildErr, deliveryErr, notes, prov, lookLeftOut, platformNote); err != nil {
		errs = append(errs, err)
	}
	var built *snapshot.Snapshot
	if buildErr == nil {
		built = snap
	}
	if err := r.routeStatus(ctx, &gw, res, built, refused, routesPast); err != nil {
		errs = append(errs, err)
	}
	if err := r.policyStatus(ctx, wafList.Items, policies); err != nil {
		errs = append(errs, err)
	}
	if err := r.backendTLSStatus(ctx, &gw, in, tlsPolicies, tlsVerdicts); err != nil {
		errs = append(errs, err)
	}
	if err := r.accessPolicyStatus(ctx, accessList, access); err != nil {
		errs = append(errs, err)
	}
	if err := r.backendPolicyStatus(ctx, backendList.Items, in.BackendPolicies); err != nil {
		errs = append(errs, err)
	}
	if err := r.gatewayPolicyStatus(ctx, gatewayPolicyList, gatewayPolicies); err != nil {
		errs = append(errs, err)
	}
	if err := r.authPolicyStatus(ctx, authList, in.Auth); err != nil {
		errs = append(errs, err)
	}
	// Definitions are read, not watched (the control plane may read
	// ConfigMaps only in the namespaces of Gateways that mount some): a
	// Gateway that uses them is looked at again, to see what changed.
	var again reconcile.Result
	// A definition annotated for the Gateway later is found only by looking.
	if defs.used || r.Provisioner != nil && len(r.Provisioner.Defaults.OpenAPIConfigMaps) > 0 {
		again.RequeueAfter = time.Minute
	}
	// Silence becomes reportable then, with no event to say so.
	if standing.Settling {
		again.RequeueAfter = xds.SettleTime
	}
	if keysDue > 0 && (again.RequeueAfter == 0 || keysDue < again.RequeueAfter) {
		again.RequeueAfter = keysDue
	}
	// A release held back coming due sends no event. Expiry is not waited
	// for (releases.Current): it would update the listener for nothing.
	if releasesDue > 0 && (again.RequeueAfter == 0 || releasesDue < again.RequeueAfter) {
		again.RequeueAfter = releasesDue
	}
	// Routes held for their authentication filters are released by time
	// and by the proxies' answers, which send no event of their own.
	if authWait > 0 && (again.RequeueAfter == 0 || authWait < again.RequeueAfter) {
		again.RequeueAfter = authWait
	}
	// What holds a room now is stored once it is served; a write held back
	// or refused for a conflict is tried again.
	if buildErr == nil {
		if holdsDue := r.storeHeldRooms(ctx, gw.Namespace, gw.Name, gw.UID, snap); holdsDue > 0 && (again.RequeueAfter == 0 || holdsDue < again.RequeueAfter) {
			again.RequeueAfter = holdsDue
		}
	}
	return again, errors.Join(errs...)
}

// How often the key Secret is looked at again: it is read, not watched (the
// cache holds TLS Secrets only), so neither its filling nor its emptying
// sends an event. Missing, it is looked at often, so that keys put in are
// taken up soon; present, often enough that keys removed are dropped from
// the configuration within a minute, about when the kubelet removes the
// file from the pods.
const (
	keysRecheckMissing = 15 * time.Second
	keysRecheckPresent = time.Minute
	keysRecheckError   = 30 * time.Second
)

// ChallengeKeys is where the listed Gateways' pods find the challenge keys:
// the key Secret is mounted into their pods, and only theirs. Any other
// Gateway of the class has no such file, and naming it would make its
// module refuse the whole configuration.
type ChallengeKeys struct {
	Gateways []types.NamespacedName
	Secret   types.NamespacedName
	// File is the key file's path inside the gateway's containers.
	File string
	// Settle is how long valid keys must have been seen before the file is
	// taken to be in the pods: the kubelet syncs a mounted Secret on its own
	// schedule.
	Settle time.Duration
	Now    func() time.Time
	Log    logr.Logger

	mu sync.Mutex
	// since is when valid keys were first seen without a break, zero while
	// there are none; version is the Secret's resourceVersion then, for the
	// log. It starts from the Secret's last write when the API server says
	// when that was, so a restart of the control plane does not start the
	// wait over: every restart used to cost Settle of the challenge action
	// recording only on every gateway. Without that time it starts from now.
	since   time.Time
	version string
	// named is the last decision, kept when the Secret cannot be read.
	named bool
	// lastErrLog limits the log of read errors.
	lastErrLog time.Time
}

// challengeKeyFile is the key file to name in the Gateway's configuration,
// or "" while there is none to read, with when to look again. A file named
// but not there makes the module refuse the configuration, and a proxy just
// starting would come up without routes: the file is named only once valid
// keys have been seen for Settle without a break. Gone or invalid, it is
// dropped at once; the challenge action then records. Any other error
// leaves the last decision as it was: an API server hiccup must neither
// take the checking of passes away nor give a file that may not be there.
func (r *Reconciler) challengeKeyFile(ctx context.Context, namespace, name string) (string, time.Duration) {
	k := r.ChallengeKeys
	if !k.mounts(namespace, name) {
		return "", 0
	}
	now := time.Now
	if k.Now != nil {
		now = k.Now
	}
	// Read directly: the manager's cache of Secrets holds TLS certificates
	// only, and this one is Opaque.
	rd := r.Reader
	if rd == nil {
		rd = r.Client
	}
	var s corev1.Secret
	err := rd.Get(ctx, k.Secret, &s)
	k.mu.Lock()
	defer k.mu.Unlock()
	missing := func(why string) (string, time.Duration) {
		if !k.since.IsZero() {
			k.Log.Info("challenge keys withdrawn from the gateway's configuration", "reason", why)
		}
		k.since, k.version, k.named = time.Time{}, "", false
		challengeKeysMissing.Set(1)
		return "", keysRecheckMissing
	}
	switch {
	case apierrors.IsNotFound(err):
		return missing("secret not found")
	case err != nil:
		// The type only: the message may quote the request.
		if t := now(); t.Sub(k.lastErrLog) >= time.Minute {
			k.lastErrLog = t
			k.Log.Info("challenge key Secret not read; keeping the last decision", "error", fmt.Sprintf("%T", err), "reason", string(apierrors.ReasonForError(err)))
		}
		if k.named {
			return k.File, keysRecheckError
		}
		return "", keysRecheckError
	}
	if _, err := challenge.ParseKeys(s.Data[keyrotation.DataKey]); err != nil {
		return missing("no valid key file")
	}
	t := now()
	if k.since.IsZero() {
		// The Secret's age says nothing of pods made before they mounted
		// it: turning the keys on restarts the control plane while the
		// proxies roll out to mount them, and an old pod named the file
		// refuses the whole configuration. So the age counts only once
		// every listed Gateway's pods are all of a mounting template.
		from := t
		if r.keysMountedEverywhere(ctx) {
			from = settleFrom(&s, t)
		}
		k.since, k.version = from, s.ResourceVersion
	}
	if wait := k.since.Add(k.Settle).Sub(t); wait > 0 {
		challengeKeysMissing.Set(1)
		return "", min(wait, keysRecheckMissing)
	}
	// The wait is over, but a rollout that began during it, or outlasted
	// it, may still leave pods that do not mount the file: looked at again
	// before the file is first named, and named once they are gone. A
	// rollout that never ends keeps the keys away, which the gauge shows,
	// rather than an old pod refusing the whole configuration unseen.
	// Without a provisioner nothing can say, and the wait alone decides.
	if !k.named && r.Provisioner != nil && !r.keysMountedEverywhere(ctx) {
		challengeKeysMissing.Set(1)
		return "", keysRecheckMissing
	}
	if !k.named {
		k.Log.Info("challenge keys given to the gateway's configuration", "seenAtVersion", k.version)
	}
	k.named = true
	challengeKeysMissing.Set(0)
	return k.File, keysRecheckPresent
}

// settleFrom is when the wait for the kubelet starts: the Secret's last
// write as its managed fields record it, the latest entry's time, since
// any field written may be the key data. Not the creation time: a Secret
// made empty and filled later is no older in the pods than its filling.
// No time recorded, or one ahead of now, waits from now: the wait is never
// shorter than the API server can account for, and never longer than
// Settle and the skew. The time is the API server's clock: settleSkew allows
// for it running behind this one; further behind, the wait is that much
// shorter, so the clocks are to be kept in step.
func settleFrom(s *corev1.Secret, now time.Time) time.Time {
	var last time.Time
	for _, f := range s.ManagedFields {
		if f.Time != nil && f.Time.After(last) {
			last = f.Time.Time
		}
	}
	if last.IsZero() || last.After(now) {
		return now
	}
	// The skew is added after the check: a write just before a restart
	// still waits until it plus the skew, which may be ahead of now.
	last = last.Add(settleSkew)
	// As an offset from now, which carries the monotonic clock: a time
	// decoded from the API has none, and the wait would follow the wall
	// clock, a step back taking the file away again.
	return now.Add(last.Sub(now))
}

// settleSkew is how far behind this control plane's clock the API server's
// may run without shortening the wait.
const settleSkew = 30 * time.Second

// keysMountedEverywhere says whether every listed Gateway's proxies are of a
// template that mounts the key Secret, none left of an older one: only then
// is the Secret's age the age of the file in the pods. Not made yet counts as
// mounted: its first pods get the keys as they start. Anything unknown (no
// provisioner, a read error, a Deployment of someone else's, a rollout under
// way) says no, and the wait starts from now as it would have.
func (r *Reconciler) keysMountedEverywhere(ctx context.Context) bool {
	p, k := r.Provisioner, r.ChallengeKeys
	if p == nil || k == nil {
		return false
	}
	for _, gw := range k.Gateways {
		var dep appsv1.Deployment
		name := provision.ObjectName(p.Defaults.NamePrefix, gw.Namespace, gw.Name)
		switch err := p.Client.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: name}, &dep); {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return false
		}
		if dep.Annotations[provision.AnnotationGatewayRef] != gw.Namespace+"/"+gw.Name {
			return false
		}
		// The status must be of this template, and count no pod of another.
		// Replicas leaves out pods shutting down, which still take the
		// configuration while they drain: none may be left, and without the
		// count (a cluster with its feature off) that is not known.
		st := dep.Status
		if st.ObservedGeneration < dep.Generation || st.UpdatedReplicas != st.Replicas ||
			st.TerminatingReplicas == nil || *st.TerminatingReplicas > 0 {
			return false
		}
		if !slices.ContainsFunc(dep.Spec.Template.Spec.Volumes, func(v corev1.Volume) bool {
			return v.Secret != nil && v.Secret.SecretName == k.Secret.Name
		}) {
			return false
		}
	}
	return true
}

// mounts says whether the Gateway's pods mount the keys.
func (k *ChallengeKeys) mounts(namespace, name string) bool {
	return k != nil && slices.Contains(k.Gateways, types.NamespacedName{Namespace: namespace, Name: name})
}

// SnapshotKey is the key a Gateway's snapshot is kept under in the store.
func SnapshotKey(namespace, name string) string { return storeKey(namespace, name) }

// storeKey must match the gateway name kube.Convert gives the model.
func storeKey(namespace, name string) string {
	return kube.Convert(kube.Input{Gateway: &gatewayv1.Gateway{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}}).Gateway.Name
}

func (r *Reconciler) ownsClass(ctx context.Context, name string) (bool, error) {
	var gc gatewayv1.GatewayClass
	if err := r.Client.Get(ctx, types.NamespacedName{Name: name}, &gc); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return string(gc.Spec.ControllerName) == ControllerName, nil
}

// input gathers what the conversion needs from the cache. past are the
// routes their namespace's quota leaves out, which it does not get.
func (r *Reconciler) input(ctx context.Context, gw *gatewayv1.Gateway) (in kube.Input, past map[policy.ObjectRef]string, err error) {
	in = kube.Input{Gateway: gw, Services: map[policy.ObjectRef]kube.Service{}, NamespaceLabels: map[string]map[string]string{}}

	routes, err := r.allRoutes(ctx)
	if err != nil {
		return in, nil, err
	}
	gateways, err := ourGateways(ctx, r.Client)
	if err != nil {
		return in, nil, err
	}
	past = r.routesPast(routes, gateways)
	var ours []routeObject
	for _, ro := range routes {
		if !routeRefersTo(ro, gw) {
			continue
		}
		if _, over := past[ro.ref]; over {
			continue
		}
		ours = append(ours, ro)
		switch o := ro.obj.(type) {
		case *gatewayv1.HTTPRoute:
			in.Routes = append(in.Routes, o)
		case *gatewayv1.GRPCRoute:
			in.GRPCRoutes = append(in.GRPCRoutes, o)
		case *gatewayv1.TLSRoute:
			in.TLSRoutes = append(in.TLSRoutes, o)
		case *gatewayv1.TCPRoute:
			in.TCPRoutes = append(in.TCPRoutes, o)
		}
	}

	services, families, err := r.services(ctx)
	if err != nil {
		return in, nil, err
	}
	in.Services = services
	in.WebSocketOff = r.WebSocketOff

	// Before the endpoints: those of a Service in another namespace are read
	// only when a grant lets the route refer to it.
	if in.Grants, err = r.grants(ctx); err != nil {
		return in, nil, err
	}

	if !r.ClusterIPBackends {
		in.UnmanagedEndpointSlices = r.UnmanagedEndpointSlices
		if in.Endpoints, err = r.endpoints(ctx, in, ours, families); err != nil {
			return in, nil, err
		}
	}

	// Only the Secrets this Gateway's listeners name, one by one: listing
	// every TLS Secret in the cluster on each reconcile would copy keys the
	// Gateway has nothing to do with, in amounts any namespace can inflate.
	in.Secrets = map[policy.ObjectRef]kube.TLSSecret{}
	for _, ref := range kube.SecretRefs(gw, in.Grants) {
		var sec corev1.Secret
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &sec); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return in, nil, err
		}
		// The cache only holds this type; checked again in case it is
		// configured otherwise.
		if sec.Type != corev1.SecretTypeTLS {
			continue
		}
		in.Secrets[ref] = kube.TLSSecret{Cert: sec.Data[corev1.TLSCertKey], Key: sec.Data[corev1.TLSPrivateKeyKey]}
	}

	var namespaces corev1.NamespaceList
	if err := r.Client.List(ctx, &namespaces); err != nil {
		return in, nil, err
	}
	for _, ns := range namespaces.Items {
		in.NamespaceLabels[ns.Name] = ns.Labels
	}
	return in, past, nil
}

// services are every Service of the cluster as the conversion reads them,
// with each one's first IP family.
func (r *Reconciler) services(ctx context.Context) (map[policy.ObjectRef]kube.Service, map[policy.ObjectRef]corev1.IPFamily, error) {
	var services corev1.ServiceList
	if err := r.Client.List(ctx, &services); err != nil {
		return nil, nil, err
	}
	out := map[policy.ObjectRef]kube.Service{}
	families := map[policy.ObjectRef]corev1.IPFamily{}
	for _, s := range services.Items {
		ref := policy.ObjectRef{Namespace: s.Namespace, Name: s.Name}
		svc := kube.Service{ClusterIP: s.Spec.ClusterIP, ExternalName: s.Spec.Type == corev1.ServiceTypeExternalName, PortNames: map[int32]string{},
			ExternalHost: strings.TrimSuffix(strings.ToLower(s.Spec.ExternalName), "."),
			Selector:     len(s.Spec.Selector) > 0}
		for _, p := range s.Spec.Ports {
			// Only TCP ports carry HTTP.
			if p.Protocol == "" || p.Protocol == corev1.ProtocolTCP {
				svc.Ports = append(svc.Ports, p.Port)
				svc.PortNames[p.Port] = p.Name
				if p.AppProtocol != nil {
					if svc.AppProtocols == nil {
						svc.AppProtocols = map[int32]string{}
					}
					svc.AppProtocols[p.Port] = *p.AppProtocol
				}
			}
		}
		if len(s.Spec.IPFamilies) > 0 {
			families[ref] = s.Spec.IPFamilies[0]
		}
		out[ref] = svc
	}
	return out, families, nil
}

// grants are the permissions every ReferenceGrant of the cluster gives.
func (r *Reconciler) grants(ctx context.Context) ([]kube.Grant, error) {
	var list gatewayv1.ReferenceGrantList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil, err
	}
	var out []kube.Grant
	for i := range list.Items {
		out = append(out, kube.GrantsOf(&list.Items[i])...)
	}
	return out, nil
}

// ourEntryFor reports whether a status entry is this controller's and is
// about the Gateway.
func ourEntryFor(p gatewayv1.RouteParentStatus, routeNamespace string, gw *gatewayv1.Gateway) bool {
	return string(p.ControllerName) == ControllerName && kube.RefersTo(p.ParentRef, routeNamespace, gw)
}

// forgetRouteEntries removes what this controller wrote about a Gateway from
// the status of every route, for a Gateway that is gone or no longer ours.
func (r *Reconciler) forgetRouteEntries(ctx context.Context, gw *gatewayv1.Gateway) error {
	routes, err := r.allRoutes(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, route := range routes {
		before := len(route.status.Parents)
		route.status.Parents = slices.DeleteFunc(route.status.Parents, func(p gatewayv1.RouteParentStatus) bool {
			return ourEntryFor(p, route.namespace, gw)
		})
		if len(route.status.Parents) == before {
			continue
		}
		if err := r.Client.Status().Update(ctx, route.obj); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// clip bounds a status message, on a character's boundary: a broken one comes
// back from JSON as another, and the status would never read as unchanged.
func clip(s string) string {
	if len(s) <= maxMessage {
		return s
	}
	cut := maxMessage - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func (r *Reconciler) gatewayStatus(ctx context.Context, gw *gatewayv1.Gateway, res kube.Result, defs *kubeDefinitions, s xds.Standing, buildErr, deliveryErr error, notes []string, prov *provisioned, lookLeftOut bool, platformNote string) error {
	refused := ""
	key := storeKey(gw.Namespace, gw.Name)
	if r.Rejected != nil {
		refused = r.Rejected(key)
	}
	updated := gw.DeepCopy()
	set := func(t gatewayv1.GatewayConditionType, ok bool, reason, msg string) {
		status := metav1.ConditionTrue
		if !ok {
			status = metav1.ConditionFalse
		}
		setCondition(&updated.Status.Conditions, metav1.Condition{
			Type: string(t), Status: status, Reason: reason, Message: clip(msg), ObservedGeneration: gw.Generation,
		})
	}
	unknown := func(msg string) {
		setCondition(&updated.Status.Conditions, metav1.Condition{
			Type: string(gatewayv1.GatewayConditionProgrammed), Status: metav1.ConditionUnknown, Reason: string(gatewayv1.GatewayReasonPending), ObservedGeneration: gw.Generation, Message: clip(msg),
		})
	}
	// keep leaves Programmed as it was but brings its observedGeneration up
	// to date: what it says still holds for this generation, and a stale
	// generation would read as a Gateway not yet looked at.
	keep := func() *metav1.Condition {
		c := meta.FindStatusCondition(updated.Status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		if c != nil {
			c.ObservedGeneration = gw.Generation
		}
		return c
	}
	var own []string
	for _, d := range res.Diagnostics {
		// A listener's own problems are in its status.
		if d.Object.Kind == "Gateway" && d.Listener == "" {
			own = append(own, d.Message)
		}
	}
	if gw.Spec.Infrastructure != nil {
		// Not silently: labels, annotations and parameters asked for here
		// are not given to the proxies.
		own = append(own, "spec.infrastructure is not supported and is ignored")
	}
	if !policy.UsingInventory() {
		// Said where the Gateway's owner looks: the guess is known to let a
		// few rules be excluded that should not be.
		own = append(own, "rule exclusions are judged by rule id ranges, not by a rule inventory: no inventory describes the rule files loaded")
	}
	own = append(own, notes...)
	own = append(own, r.indexProblems(gw.Namespace, gw.Name)...)
	_, unsupported := provision.RequestedAddresses(gw)
	if unsupported == "" && prov == nil && len(gw.Spec.Addresses) > 0 {
		// Proxies made otherwise (one Helm installation's) have a Service
		// this controller does not write.
		unsupported = "spec.addresses is not supported without proxies made per Gateway"
	}
	accepted := unsupported == ""
	valid, invalid := listenersAccepted(res)
	switch {
	case accepted && valid == 0 && invalid > 0:
		// Nothing could be served: Gateway API has the Gateway refused.
		accepted = false
		set(gatewayv1.GatewayConditionAccepted, false, string(gatewayv1.GatewayReasonListenersNotValid), strings.Join(append([]string{"no listener is accepted; the listeners' status says why"}, own...), "; "))
	case accepted && invalid > 0:
		set(gatewayv1.GatewayConditionAccepted, true, string(gatewayv1.GatewayReasonListenersNotValid), strings.Join(append([]string{fmt.Sprintf("%d of %d listeners are not accepted; the listeners' status says why", invalid, valid+invalid)}, own...), "; "))
	case accepted:
		set(gatewayv1.GatewayConditionAccepted, true, string(gatewayv1.GatewayReasonAccepted), strings.Join(own, "; "))
	default:
		// Addresses asked for cannot be given; Gateway API has the whole
		// Gateway refused rather than served at others.
		set(gatewayv1.GatewayConditionAccepted, false, string(gatewayv1.GatewayReasonUnsupportedAddress), strings.Join(append([]string{unsupported}, own...), "; "))
	}
	programmed, why := false, ""
	if prov != nil && prov.known {
		updated.Status.Addresses = prov.Addresses
	}
	switch {
	case prov != nil && prov.known && prov.Problem != "":
		set(gatewayv1.GatewayConditionProgrammed, false, prov.Reason, prov.Problem)
		why = "the Gateway has no proxies"
	case valid == 0 && invalid > 0:
		set(gatewayv1.GatewayConditionProgrammed, false, string(gatewayv1.GatewayReasonInvalid), "no listener is accepted; the proxies keep the previous configuration")
		why = "no listener of the Gateway is accepted"
	case buildErr != nil:
		set(gatewayv1.GatewayConditionProgrammed, false, "Invalid", "the configuration was refused and the previous one stays in effect: "+buildErr.Error())
		why = "the Gateway's configuration was refused"
	case deliveryErr != nil:
		// Built but not handed to the proxies: "programmed" would be a lie.
		set(gatewayv1.GatewayConditionProgrammed, false, "Pending", "the configuration was built but could not be delivered; retrying: "+deliveryErr.Error())
		why = "the configuration is not delivered yet"
	case refused != "":
		// Delivered, and refused: the proxies run what they had before.
		msg := "proxies refused the configuration and keep what they had: " + refused
		if defs.used {
			// The two ways a checked definition can still be refused, neither
			// of which can be seen from here.
			msg += ". A definition just listed reaches proxies when they restart; one re-created under the same name may not even then, for the node keeps immutable ConfigMaps: give it a new name"
		}
		set(gatewayv1.GatewayConditionProgrammed, false, "Invalid", msg+". The proxies' own words are in the log")
		why = "the proxies refused the configuration"
	case prov != nil && !prov.known:
		// This pass could not look at the proxies: what was said stands, for
		// the listeners too, so that the two do not tell different stories.
		c := keep()
		if c == nil {
			unknown("the Gateway's proxies could not be looked at yet")
		}
		programmed = c != nil && c.Status == metav1.ConditionTrue
		why = "the Gateway's proxies could not be looked at"
	case prov != nil && prov.Unassigned != "":
		set(gatewayv1.GatewayConditionProgrammed, false, string(gatewayv1.GatewayReasonAddressNotAssigned), prov.Unassigned)
		why = "the Gateway does not have the addresses it asks for"
	case prov != nil && len(prov.Addresses) == 0:
		set(gatewayv1.GatewayConditionProgrammed, false, string(gatewayv1.GatewayReasonAddressNotAssigned), "the proxies' Service has no address yet (none while no listener is accepted, or while a load balancer is pending)")
		why = "the Gateway has no address"
	case prov != nil && prov.ReadyReplicas == 0:
		unknown("no proxy of this Gateway is ready yet")
		why = "no proxy is ready"
	case r.Standing == nil:
		set(gatewayv1.GatewayConditionProgrammed, true, "Programmed", "")
		programmed = true
	default:
		// Only what connects here can be spoken for: with several replicas
		// others may be connected elsewhere, so none here is not a failure,
		// and is not a success either.
		why = "the proxies have not all confirmed the configuration"
		switch {
		case s.Connected == 0:
			unknown("the configuration was delivered, but no proxy of this Gateway is connected to this control plane replica, which alone writes status")
		case s.Confirmed == s.Connected:
			// No number: it would change with every proxy restarting.
			set(gatewayv1.GatewayConditionProgrammed, true, "Programmed", "confirmed by every proxy connected to this control plane replica")
			programmed = true
		case s.Settling:
			// Answers take a moment: left as it was, so that each update does
			// not flip it. Reconciled again when they come, or when it is over.
			c := keep()
			if c == nil {
				unknown("the proxies have not answered yet")
			}
			programmed = c != nil && c.Status == metav1.ConditionTrue
		default:
			unknown(fmt.Sprintf("%d of the %d proxies connected to this control plane replica have confirmed the configuration", s.Confirmed, s.Connected))
		}
	}
	if !accepted {
		programmed, why = false, "the Gateway is not accepted"
	}
	// A condition of its own, so that what reads it goes by its type and
	// reason, never by a message's words; there only while it holds.
	// Built, so admitted: its place is kept from the first time (review H-1).
	setAdmitted(gw, &updated.Status.Conditions)
	if lookLeftOut {
		setCondition(&updated.Status.Conditions, metav1.Condition{Type: ConditionPageLook, Status: metav1.ConditionFalse, Reason: ReasonPageLookLeftOut, ObservedGeneration: gw.Generation,
			Message: "the installation's page look is left out and the module's defaults are shown: with it this Gateway's WAF configuration would not be valid (too long beside the rule files)"})
	} else {
		meta.RemoveStatusCondition(&updated.Status.Conditions, ConditionPageLook)
	}
	if platformNote != "" {
		setCondition(&updated.Status.Conditions, metav1.Condition{Type: ConditionPlatformDefaults, Status: metav1.ConditionFalse, Reason: ReasonDefaultsUnreadable, ObservedGeneration: gw.Generation, Message: platformNote})
	} else {
		meta.RemoveStatusCondition(&updated.Status.Conditions, ConditionPlatformDefaults)
	}
	// Left as it was when the Gateway as a whole was not converted: its
	// previous configuration stays, and the Accepted message says why.
	if res.Listeners != nil || len(gw.Spec.Listeners) == 0 {
		updated.Status.Listeners = listenerStatus(gw, gw.Status.Listeners, res.Listeners, programmed, why)
	}
	if equality.Semantic.DeepEqual(gw.Status, updated.Status) {
		return nil
	}
	return r.Client.Status().Update(ctx, updated)
}

// listenersAccepted counts the Gateway's listeners that are accepted and
// those that are not; both are 0 when the Gateway as a whole was not
// converted, for nothing was judged then.
func listenersAccepted(res kube.Result) (valid, invalid int) {
	for _, l := range res.Listeners {
		if l.Accepted() {
			valid++
		} else {
			invalid++
		}
	}
	return valid, invalid
}

// routeStatus writes this controller's entries for this Gateway into the
// status of the routes. Each parent reference to the Gateway gets an entry;
// entries for references a route no longer has are removed, so a route moved
// to another Gateway does not keep claiming to be accepted here. Entries of
// other controllers, or for other Gateways, are left as they are.
//
// Routes that are served but degraded or closed say why: a 503 from a route
// whose owner sees "Accepted" and nothing else cannot be diagnosed.
func (r *Reconciler) routeStatus(ctx context.Context, gw *gatewayv1.Gateway, res kube.Result, snap *snapshot.Snapshot, refused bool, past map[policy.ObjectRef]string) error {
	served := map[policy.ObjectRef]bool{}
	for _, a := range res.Attachments {
		served[a.Route] = true
	}
	messages := map[policy.ObjectRef][]string{}
	for _, d := range res.Diagnostics {
		switch d.Object.Kind {
		case "HTTPRoute":
			ref := policy.ObjectRef{Namespace: d.Object.Namespace, Name: d.Object.Name}
			messages[ref] = append(messages[ref], d.Message)
		case "GRPCRoute":
			ref := kube.GRPCRouteRef(d.Object.Namespace, d.Object.Name)
			messages[ref] = append(messages[ref], d.Message)
		case "TLSRoute", "TCPRoute":
			ref := kube.L4RouteRef(d.Object.Kind, d.Object.Namespace, d.Object.Name)
			messages[ref] = append(messages[ref], d.Message)
		}
	}
	if snap != nil {
		names := make([]string, 0, len(snap.Routes))
		for name := range snap.Routes {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			rt := snap.Routes[name]
			for _, note := range rt.Notes {
				messages[rt.Owner] = append(messages[rt.Owner], "rule "+name+": "+note)
			}
			if rt.State == snapshot.Applied {
				continue
			}
			what := "degraded"
			switch rt.State {
			case snapshot.Unavailable:
				what = "closed (503)"
			case snapshot.Uninspected:
				what = "served uninspected"
			}
			messages[rt.Owner] = append(messages[rt.Owner], "rule "+name+" is "+what+": "+strings.Join(rt.Reasons, "; "))
		}
	}

	// First, for a limit on the message's length: without it a route's owner
	// reads the policy just written as being what the route does.
	view := r.proxyView(storeKey(gw.Namespace, gw.Name))
	if refused || view != "" {
		what := view
		if refused {
			what = "proxies of this Gateway have refused or not confirmed the latest configuration, so what is said here may not be in effect yet"
		}
		for ref := range served {
			messages[ref] = append([]string{what}, messages[ref]...)
		}
	}

	// All routes, not only those that refer to the Gateway now: one that
	// stopped referring to it may still carry an entry from before.
	routes, err := r.allRoutes(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, route := range routes {
		ref := route.ref
		original := route.status.DeepCopy()
		var current []gatewayv1.ParentReference
		for _, parent := range route.parents {
			if kube.RefersTo(parent, route.namespace, gw) {
				current = append(current, parent)
			}
		}
		route.status.Parents = slices.DeleteFunc(route.status.Parents, func(p gatewayv1.RouteParentStatus) bool {
			return ourEntryFor(p, route.namespace, gw) && !slices.ContainsFunc(current, func(c gatewayv1.ParentReference) bool {
				return equality.Semantic.DeepEqual(c, p.ParentRef)
			})
		})
		for _, parent := range current {
			j := slices.IndexFunc(route.status.Parents, func(p gatewayv1.RouteParentStatus) bool {
				return string(p.ControllerName) == ControllerName && equality.Semantic.DeepEqual(p.ParentRef, parent)
			})
			if j < 0 {
				route.status.Parents = append(route.status.Parents, gatewayv1.RouteParentStatus{ParentRef: parent, ControllerName: ControllerName})
				j = len(route.status.Parents) - 1
			}
			cond := metav1.Condition{
				Type: string(gatewayv1.RouteConditionAccepted), Status: metav1.ConditionTrue, Reason: string(gatewayv1.RouteReasonAccepted),
				Message: clip(strings.Join(messages[ref], "; ")), ObservedGeneration: route.generation,
			}
			// The conversion judged each reference. One it did not see (the
			// Gateway as a whole was not converted) is not accepted.
			reason := string(gatewayv1.RouteReasonNotAllowedByListeners)
			if k := slices.IndexFunc(res.Parents[ref], func(p kube.ParentStatus) bool { return equality.Semantic.DeepEqual(p.Ref, parent) }); k >= 0 {
				reason = res.Parents[ref][k].Reason
			}
			if why, over := past[ref]; over {
				// Not converted at all: the quota, not this Gateway, says no.
				reason, cond.Message = kube.ReasonOverQuota, clip("not served: "+why)
			}
			accepted := reason == ""
			if !accepted {
				cond.Status, cond.Reason = metav1.ConditionFalse, reason
				if cond.Message == "" {
					cond.Message = "not served by this Gateway"
				}
			}
			meta.SetStatusCondition(&route.status.Parents[j].Conditions, cond)
			// Gateway API asks for this condition on every reference,
			// accepted or not. A route whose backends were not looked at
			// (too big, or the Gateway not converted) is claimed neither way.
			if !res.RefsJudged[ref] {
				meta.RemoveStatusCondition(&route.status.Parents[j].Conditions, string(gatewayv1.RouteConditionResolvedRefs))
				continue
			}
			resolved := metav1.Condition{
				Type: string(gatewayv1.RouteConditionResolvedRefs), Status: metav1.ConditionTrue,
				Reason: string(gatewayv1.RouteReasonResolvedRefs), ObservedGeneration: route.generation,
			}
			if reason, bad := res.UnresolvedRefs[ref]; bad {
				resolved.Status, resolved.Reason = metav1.ConditionFalse, reason
				resolved.Message = "a backend reference is invalid; the Accepted condition's message says which and what the rule does"
				if !accepted {
					resolved.Message = "a backend reference is invalid"
				}
			}
			meta.SetStatusCondition(&route.status.Parents[j].Conditions, resolved)
		}
		if equality.Semantic.DeepEqual(original, route.status) {
			continue
		}
		if err := r.Client.Status().Update(ctx, route.obj); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// served gathers, from every snapshot in effect, the attachments and the
// routes closed for their access rules' size, by deciding access policy.
func (r *Reconciler) served() ([]policy.Attachment, map[policy.ObjectRef][]string) {
	var atts []policy.Attachment
	closed := map[policy.ObjectRef][]string{}
	for _, s := range r.Store.All() {
		atts = append(atts, s.Attachments...)
		names := make([]string, 0, len(s.Routes))
		for name := range s.Routes {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			rt := s.Routes[name]
			if rt.OverBudget && rt.AccessSource != nil && len(closed[*rt.AccessSource]) < maxRouteReports {
				closed[*rt.AccessSource] = append(closed[*rt.AccessSource],
					"route "+rt.Owner.String()+" is closed (503) on Gateway "+s.Gateway+": its access rules do not fit in the route table")
			}
		}
	}
	return atts, closed
}

// unconfirmed: proxies connected here have had their time, answered, and not
// all accepted the version in effect. None connected, or one saying nothing at
// all, says nothing of what runs: see proxyView.
func (r *Reconciler) unconfirmed(s xds.Standing) bool {
	return !s.Settling && s.Confirmed+s.Silent < s.Connected
}

// proxyView is the limit on what status can say of a gateway's proxies, or "":
// replicas do not share what proxies say to them. Without it a policy reads as
// in effect on the strength of proxies this replica cannot hear.
func (r *Reconciler) proxyView(key string) string {
	if r.Standing == nil {
		return ""
	}
	switch {
	case r.Standing(key).Connected == 0:
		return "no proxy of this Gateway is connected to this control plane replica, so whether they run this is not known here"
	case r.Replicas > 1:
		return "of this Gateway's proxies, only those connected to this control plane replica are known here"
	}
	return ""
}

// policyNotes says what a policy's owner should know though nothing is wrong:
// the limit above, and, for WAF policies, routes the context layer does not
// reach. Said to the policy as well: its owner need not be the route's.
func (r *Reconciler) policyNotes(contributors func(snapshot.Route) []policy.ObjectRef, grpc bool) map[policy.ObjectRef][]string {
	views := map[policy.ObjectRef]map[string]bool{}
	type off struct {
		count int
		names []string
	}
	offs := map[policy.ObjectRef]*off{}
	skips := map[policy.ObjectRef]*off{}
	for _, s := range r.Store.All() {
		view := r.proxyView(s.Gateway)
		for _, name := range slices.Sorted(maps.Keys(s.Routes)) {
			rt := s.Routes[name]
			if view != "" {
				for _, ref := range contributors(rt) {
					if views[ref] == nil {
						views[ref] = map[string]bool{}
					}
					views[ref][view] = true
				}
			}
			if !grpc || len(rt.Notes) == 0 {
				continue
			}
			if ns, n, ok := strings.Cut(rt.Origins["context"], "/"); ok {
				table := offs
				if rt.ContextSkipped != "" {
					table = skips
				}
				ref := policy.ObjectRef{Namespace: ns, Name: n}
				if table[ref] == nil {
					table[ref] = &off{}
				}
				table[ref].count++
				if len(table[ref].names) < maxRouteReports {
					table[ref].names = append(table[ref].names, rt.Owner.String())
				}
			}
		}
	}
	out := map[policy.ObjectRef][]string{}
	for ref, o := range offs {
		out[ref] = append(out[ref], fmt.Sprintf("%d gRPC routes have the context layer off, as it does not apply to gRPC routes; among them %s", o.count, strings.Join(o.names, ", ")))
	}
	for ref, o := range skips {
		out[ref] = append(out[ref], fmt.Sprintf("%d routes run without the context layer, its definition being unavailable; among them %s", o.count, strings.Join(o.names, ", ")))
	}
	for ref, v := range views {
		out[ref] = append(out[ref], slices.Sorted(maps.Keys(v))...)
	}
	return out
}

// maxRouteReports bounds how many routes a policy's status names.
const maxRouteReports = 3

// policyStatusOf is what one policy's status says.
type policyStatusOf struct {
	problems []string
	// notes: valid and applied, with something its owner should know.
	notes []string
	// closed: routes deciding on it are closed for a reason outside the
	// policy itself, such as the size of their access rules.
	closed []string
	// pending: a Gateway it applies to could not be built or delivered.
	pending bool
	// unmatched: the policy is valid but no served route resolves to it.
	unmatched bool
	// overQuota: its namespace's quota leaves it out, saying why.
	overQuota string
}

// policyProblems works out each policy's status over the routes of every
// Gateway this replica serves, so that reconciles of different Gateways
// give the same answer once all of them have been built. Until then a
// policy may briefly read as matching nothing.
//
// closed names, per policy, routes closed for reasons outside the policy
// model, such as access rules over the route table's budget.
func policyProblems[S policy.Spec[S]](policies []policy.Policy[S], attachments, pending []policy.Attachment, closed map[policy.ObjectRef][]string) map[policy.ObjectRef]*policyStatusOf {
	out := map[policy.ObjectRef]*policyStatusOf{}
	get := func(ref policy.ObjectRef) *policyStatusOf {
		if out[ref] == nil {
			out[ref] = &policyStatusOf{}
		}
		return out[ref]
	}
	effs, diags := policy.Resolve(policies, attachments)
	for _, d := range diags {
		switch {
		// Conflicts are reported below, whether or not the target is served.
		case d.Code == policy.CodeConflict:
		case d.Code == policy.CodeUnmatched:
			get(d.Object).unmatched = true
		case d.Severity == policy.Error && d.Code != policy.CodeInvalidAttachment:
			get(d.Object).problems = append(get(d.Object).problems, d.Message)
		}
	}
	// A policy can be valid on its own and still make the merge invalid,
	// e.g. an allow list wider than the one above it. The route is closed;
	// the policy that decided it is told which route and why.
	reported := map[policy.ObjectRef]int{}
	for _, e := range effs {
		if len(e.Invalid) == 0 || e.Source == nil {
			continue
		}
		src := e.Source.Ref()
		reported[src]++
		if reported[src] > maxRouteReports {
			continue
		}
		get(src).problems = append(get(src).problems, "route "+e.Attachment.Route.String()+": "+strings.Join(e.Invalid, "; "))
	}
	for ref, msgs := range closed {
		get(ref).closed = append(get(ref).closed, msgs...)
	}
	pendingEffs, _ := policy.Resolve(policies, pending)
	for _, e := range pendingEffs {
		refs := slices.Clone(e.NotApplied)
		if e.Source != nil {
			refs = append(refs, e.Source.Ref())
		}
		for _, m := range e.Shadowed {
			refs = append(refs, m.Ref())
		}
		for _, ref := range refs {
			get(ref).pending = true
		}
	}

	// Two valid policies on one target: the loser is not applied anywhere,
	// whatever the Gateway, so this can be said here without Gateways
	// disagreeing. The order is the one policy.Resolve uses. Policies only
	// target their own namespace, so naming the winner tells the loser's
	// owner nothing about another namespace.
	byTarget := map[string][]policy.Meta{}
	for _, p := range policies {
		if st := out[p.Meta.Ref()]; st != nil && len(st.problems) > 0 {
			continue
		}
		key := p.Meta.Namespace + "/" + strconv.Itoa(int(p.Meta.Target.Scope)) + "/" + p.Meta.Target.Name
		byTarget[key] = append(byTarget[key], p.Meta)
	}
	for _, metas := range byTarget {
		slices.SortStableFunc(metas, func(a, b policy.Meta) int {
			if az, bz := a.Created.IsZero(), b.Created.IsZero(); az != bz {
				if az {
					return 1
				}
				return -1
			}
			if c := a.Created.Compare(b.Created); c != 0 {
				return c
			}
			return strings.Compare(a.Name, b.Name)
		})
		for _, loser := range metas[min(1, len(metas)):] {
			st := get(loser.Ref())
			st.problems = append(st.problems, "policy "+metas[0].Name+" is attached to the same target and takes precedence")
		}
	}
	return out
}

// setAccepted writes a policy's Accepted condition. updated is a copy of the
// object whose conditions are conds; before are the conditions as read.
// outcome says what a rejection means for the policy's targets.
func (r *Reconciler) setAccepted(ctx context.Context, kind string, updated client.Object, conds *[]metav1.Condition, before []metav1.Condition, outcome string, st *policyStatusOf) error {
	cond := metav1.Condition{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted", ObservedGeneration: updated.GetGeneration()}
	switch {
	case st != nil && st.overQuota != "":
		cond.Status, cond.Reason = metav1.ConditionFalse, kube.ReasonOverQuota
		cond.Message = clip(outcome + ": " + st.overQuota)
	case st != nil && len(st.problems) > 0:
		cond.Status, cond.Reason = metav1.ConditionFalse, "Invalid"
		cond.Message = clip(outcome + ": " + strings.Join(st.problems, "; "))
	// Pending first: whatever else is said describes a configuration the
	// proxies do not run yet.
	case st != nil && st.pending:
		cond.Status, cond.Reason = metav1.ConditionFalse, "Pending"
		cond.Message = "a Gateway this policy applies to could not be updated, or its proxies refused the update; the policy is not in effect there yet"
	case st != nil && len(st.closed) > 0:
		cond.Status, cond.Reason = metav1.ConditionFalse, "RoutesClosed"
		cond.Message = clip(strings.Join(st.closed, "; "))
	case st != nil && st.unmatched:
		// Not an error, but a policy that does nothing must not read as
		// working: a misspelt target would otherwise go unnoticed.
		cond.Status, cond.Reason = metav1.ConditionFalse, "TargetNotFound"
		cond.Message = "the target matches no route served by this controller; the policy has no effect"
	case st != nil && len(st.notes) > 0:
		cond.Message = clip(strings.Join(st.notes, "; "))
	}
	meta.SetStatusCondition(conds, cond)
	if equality.Semantic.DeepEqual(before, *conds) {
		return nil
	}
	if err := r.Client.Status().Update(ctx, updated); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("status of %s %s/%s: %w", kind, updated.GetNamespace(), updated.GetName(), err)
	}
	return nil
}

// policyStatus reports whether each WAF policy is valid.
func (r *Reconciler) policyStatus(ctx context.Context, items []v1alpha1.WAFPolicy, policies []policy.Policy[policy.WAFSpec]) error {
	attachments, _ := r.served()
	notes := r.policyNotes(func(rt snapshot.Route) []policy.ObjectRef { return rt.Contributors }, true)
	problems := policyProblems(policies, attachments, r.pendingAttachments(), nil)
	past := kube.PastQuota(kube.QuotaWAFPolicies, kube.QuotaObjects(items), r.Quotas[kube.QuotaWAFPolicies])
	var errs []error
	for i := range items {
		p := &items[i]
		updated := p.DeepCopy()
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		st := withQuota(problems[ref], past[ref])
		if n := notes[ref]; len(n) > 0 {
			if st == nil {
				st = &policyStatusOf{}
			}
			st.notes = n
		}
		errs = append(errs, r.setAccepted(ctx, "WAFPolicy", updated, &updated.Status.Conditions, p.Status.Conditions, "not applied", st))
	}
	return errors.Join(errs...)
}

// accessPolicyStatus reports whether each access policy is valid. An invalid
// one closes the routes it targets rather than letting them fall back to
// rules without its deny entries.
func (r *Reconciler) accessPolicyStatus(ctx context.Context, items []v1alpha1.AccessPolicy, policies []policy.Policy[policy.AccessSpec]) error {
	attachments, closed := r.served()
	notes := r.policyNotes(func(rt snapshot.Route) []policy.ObjectRef { return rt.AccessContributors }, false)
	problems := policyProblems(policies, attachments, r.pendingAttachments(), closed)
	past := kube.AccessPoliciesPast(items, r.Quotas[kube.QuotaAccessPolicies])
	var errs []error
	for i := range items {
		p := &items[i]
		updated := p.DeepCopy()
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		st := withQuota(problems[ref], past[ref])
		if n := notes[ref]; len(n) > 0 {
			if st == nil {
				st = &policyStatusOf{}
			}
			st.notes = n
		}
		errs = append(errs, r.setAccepted(ctx, "AccessPolicy", updated, &updated.Status.Conditions, p.Status.Conditions,
			"not in effect; routes that resolve to it answer 503 rather than being served without it", st))
	}
	return errors.Join(errs...)
}

// gatewaysOfClass rebuilds the Gateways of a class that changed. Of this
// controller's class (as the object says, deleted included), all of them:
// they are, or stop being, this controller's. Of another's, only those this
// controller knows, which have their cleanup to do; the rest are not its
// business.
func (r *Reconciler) gatewaysOfClass(ctx context.Context, obj client.Object) []reconcile.Request {
	ours := true
	if gc, ok := obj.(*gatewayv1.GatewayClass); ok {
		ours = string(gc.Spec.ControllerName) == ControllerName
	}
	var gws gatewayv1.GatewayList
	if err := r.Client.List(ctx, &gws); err != nil {
		return nil
	}
	var out []reconcile.Request
	for i := range gws.Items {
		gw := &gws.Items[i]
		if string(gw.Spec.GatewayClassName) == obj.GetName() && (ours || r.knows(ctx, gw)) {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}})
		}
	}
	return out
}

// gatewaysOfRoute rebuilds the Gateways a route names as parents, those this
// controller builds alone: a route may name any Gateway, made up or
// another's, and each would otherwise be a reconcile on every replica. A
// Gateway deleted is rebuilt by its own deletion.
func (r *Reconciler) gatewaysOfRoute(ctx context.Context, obj client.Object) []reconcile.Request {
	route, ok := asRoute(obj)
	if !ok {
		return nil
	}
	var out []reconcile.Request
	for _, ref := range route.parents {
		ns := route.namespace
		if ref.Namespace != nil {
			ns = string(*ref.Namespace)
		}
		req := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: string(ref.Name)}}
		if !slices.Contains(out, req) {
			out = append(out, req)
		}
	}
	return r.ownedOnly(ctx, out)
}

// gatewaysUsingService rebuilds the Gateways of the routes that refer to a
// Service, so that a Service changing address or ports takes effect.
//
// The routes are those of every namespace, from the cache's index (a route
// may refer to a Service in another namespace, with a ReferenceGrant
// there), and those an AuthPolicy calling the Service targets: not every
// route, for every Service or EndpointSlice change in the cluster.
func (r *Reconciler) gatewaysUsingService(ctx context.Context, obj client.Object) []reconcile.Request {
	key := objectKey(obj.GetNamespace(), obj.GetName())
	routes, err := r.routesBy(ctx, indexRouteServices, key)
	var auth v1alpha1.AuthPolicyList
	if err == nil && r.AuthPolicies {
		err = r.Client.List(ctx, &auth, client.MatchingFields{indexAuthServices: key})
	}
	if err != nil {
		// Without the indexes (a client that has none): every route.
		return r.gatewaysUsingServiceScan(ctx, obj)
	}
	var out []reconcile.Request
	add := func(reqs ...reconcile.Request) {
		for _, req := range reqs {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	for _, route := range routes {
		add(r.gatewaysOfRoute(ctx, route.obj)...)
	}
	for i := range auth.Items {
		p := &auth.Items[i]
		var route gatewayv1.HTTPRoute
		if err := r.Client.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: p.Spec.TargetRef.Name}, &route); err == nil {
			add(r.gatewaysOfRoute(ctx, &route)...)
		}
	}
	return out
}

// gatewaysUsingServiceScan is gatewaysUsingService over every route.
func (r *Reconciler) gatewaysUsingServiceScan(ctx context.Context, obj client.Object) []reconcile.Request {
	routes, err := r.allRoutes(ctx)
	if err != nil {
		return nil
	}
	svc := policy.ObjectRef{Namespace: obj.GetNamespace(), Name: obj.GetName()}
	var out []reconcile.Request
	for _, route := range routes {
		if !slices.Contains(route.services, svc) {
			continue
		}
		for _, req := range r.gatewaysOfRoute(ctx, route.obj) {
			if !slices.Contains(out, req) {
				out = append(out, req)
			}
		}
	}
	return out
}

// TLSSecretSelector restricts the manager's cache of Secrets to TLS
// certificates; the controller has no use for any other Secret.
func TLSSecretSelector() fields.Selector {
	return fields.OneTermEqualSelector("type", string(corev1.SecretTypeTLS))
}

// gatewaysUsingSecret rebuilds the Gateways whose listeners refer to a
// Secret, so that a renewed certificate is delivered: this controller's
// alone, as another's naming the Secret is no reconcile of its.
func (r *Reconciler) gatewaysUsingSecret(ctx context.Context, obj client.Object) []reconcile.Request {
	var gws gatewayv1.GatewayList
	if err := r.Client.List(ctx, &gws); err != nil {
		return nil
	}
	var out []reconcile.Request
	for _, gw := range gws.Items {
		if kube.RefersToSecret(&gw, obj.GetNamespace(), obj.GetName()) {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}})
		}
	}
	return r.ownedOnly(ctx, out)
}

// gatewayOfKey finds the Gateway a store key stands for, carried as the
// object's name. A key does not give back its object: it joins namespace and
// name with a dot both may contain, and a long name is replaced by a digest.
func (r *Reconciler) gatewayOfKey(ctx context.Context, o client.Object) []reconcile.Request {
	var out []reconcile.Request
	for _, req := range r.allGateways(ctx, o) {
		if storeKey(req.Namespace, req.Name) == o.GetName() {
			out = append(out, req)
		}
	}
	return out
}

// ownedGateways is allGateways for what concerns this controller's
// Gateways alone. allGateways stays for what may need a cleanup: an
// election, the waiting room holds.
func (r *Reconciler) ownedGateways(ctx context.Context, obj client.Object) []reconcile.Request {
	return r.ownedOnly(ctx, r.allGateways(ctx, obj))
}

func (r *Reconciler) allGateways(ctx context.Context, _ client.Object) []reconcile.Request {
	var gws gatewayv1.GatewayList
	if err := r.Client.List(ctx, &gws); err != nil {
		return nil
	}
	out := make([]reconcile.Request, 0, len(gws.Items))
	for _, gw := range gws.Items {
		out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}})
	}
	return out
}

// tracingCA reads the collector's CA from the installation's ConfigMap, to be
// inlined into each Gateway's collector cluster: a file mounted into the
// pods would be named by snapshots before every pod had it, and Envoy refuses
// a whole cluster update over one missing file. note says why there is
// none (missing, not readable, not a CA): tracing then stays off for the
// Gateway. err is a passing failure, to try again without changing anything.
func (r *Reconciler) tracingCA(ctx context.Context) (pem []byte, note string, err error) {
	p := r.Provisioner
	name := p.Defaults.TracingCAConfigMap()
	var cm corev1.ConfigMap
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch err := p.Reader.Get(rctx, types.NamespacedName{Namespace: p.Namespace, Name: name}, &cm); {
	case apierrors.IsNotFound(err):
		return nil, "tracing: the collector's CA ConfigMap " + name + " does not exist; no spans are sent", nil
	case apierrors.IsForbidden(err):
		return nil, "tracing: the control plane may not read the collector's CA ConfigMap " + name + "; no spans are sent", nil
	case err != nil:
		return nil, "", fmt.Errorf("reading the tracing CA ConfigMap %s: %w", name, err)
	}
	ca := []byte(cm.Data["ca.crt"])
	if len(ca) == 0 {
		ca = cm.BinaryData["ca.crt"]
	}
	if err := envoycfg.CheckCABundle(ca); err != nil {
		log.FromContext(ctx).Info("tracing CA unusable", "configMap", name, "error", err.Error())
		return nil, "tracing: the collector's CA ConfigMap " + name + " holds no usable ca.crt; no spans are sent", nil
	}
	return ca, "", nil
}
