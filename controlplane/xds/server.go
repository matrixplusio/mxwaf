// Package xds serves snapshots to Envoy over the aggregated discovery
// service. Every proxy of one gateway receives that gateway's snapshot, and
// a proxy is only ever told about the gateway its certificate is of.
package xds

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	alsv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/matrixplusio/mxwaf/controlplane/gatewayid"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
	"github.com/prometheus/client_golang/prometheus"
)

// gatewayHash files every proxy under the gateway it says it serves
// (node.cluster), so that all replicas of a gateway share one snapshot. What
// a proxy says is checked against its certificate before anything is sent.
type gatewayHash struct{}

func (gatewayHash) ID(node *corev3.Node) string { return node.GetCluster() }

// cacheLog passes the cache's warnings on. One matters in particular: over
// ADS the cache does not answer a request naming a resource the snapshot
// lacks, and with no logger that wait is invisible. Its messages name
// resources, never their content.
type cacheLog struct{}

func (cacheLog) Debugf(string, ...any) {}
func (cacheLog) Infof(string, ...any)  {}
func (cacheLog) Warnf(format string, args ...any) {
	slog.Warn("xds cache: " + fmt.Sprintf(format, args...))
}
func (cacheLog) Errorf(format string, args ...any) {
	slog.Error("xds cache: " + fmt.Sprintf(format, args...))
}

// Server holds the snapshots in effect and serves them.
type Server struct {
	cache cachev3.SnapshotCache

	mu sync.Mutex
	// ends holds what ends an open stream, so that Remove can.
	ends map[int64]context.CancelFunc
	// served names the gateways with a snapshot, for countOrphans: asking
	// the cache there would wait on its lock under mu, while the cache, in
	// SetSnapshot, can be waiting on a stream that waits on mu.
	served map[string]bool
	// streams holds, per open stream, the gateway its client certificate
	// is of and how that proxy answered.
	streams map[int64]*stream
	// dirty names the gateways whose refusals may read differently.
	dirty map[string]bool
	// changed is signalled, without waiting, when dirty gains a gateway.
	changed chan struct{}
	// published is closed and replaced when a snapshot is put into effect,
	// waking the streams waiting after a refusal.
	published chan struct{}
	// refusalWait is what a stream waits after its nth refusal in a row.
	refusalWait func(n int) time.Duration
	// publishedAt is when each gateway's version last changed.
	publishedAt map[string]time.Time
	// versions is the version in effect for each gateway, as a whole; the
	// cache holds those of each kind of resource.
	versions map[string]string
	// warned is when each refusal was last logged.
	warned map[string]time.Time
}

// Standing is what a gateway's proxies connected here have said of the version
// in effect.
type Standing struct {
	Connected int
	// Confirmed: connected proxies that accepted the version in effect.
	Confirmed int
	// Silent: connected proxies that have answered nothing at all. Says
	// nothing of what they run, so it does not make a policy pending.
	Silent int
	// Settling: the version, or a stream, is too new for silence to mean
	// anything.
	Settling bool
}

// Acceptance says in a word what Standing and Rejected come to for a viewer:
// from this replica's connections only.
func (s *Server) Acceptance(gateway string) string {
	if s.Rejected(gateway) != "" {
		return "refused"
	}
	st := s.Standing(gateway)
	switch {
	case st.Connected == 0:
		return "unknown"
	case st.Confirmed < st.Connected:
		return "unconfirmed"
	}
	return "no"
}

const (
	// SettleTime is how long proxies get to answer a new version before their
	// silence is reported, so that every update does not flip the status.
	SettleTime = 5 * time.Second
	// warnEvery bounds the log over one refused version: proxies reconnecting
	// refuse it anew.
	warnEvery = time.Minute
	maxWarned = 1024
)

// Standing says how a gateway's proxies connected here stand.
func (s *Server) Standing(gateway string) Standing {
	current := s.inEffect(gateway)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Standing{Settling: time.Since(s.publishedAt[gateway]) < SettleTime}
	for _, st := range s.streams {
		if st.gateway != gateway {
			continue
		}
		out.Connected++
		switch {
		case st.confirmed(current):
			out.Confirmed++
		case time.Since(st.opened) < SettleTime:
			out.Settling = true
		case len(st.accepted) == 0:
			out.Silent++
		}
	}
	return out
}

// AcceptedVersions gives, for each proxy of the gateway connected here, the
// version it last said it runs of each kind ("" or absent for none yet).
func (s *Server) AcceptedVersions(gateway string) []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]string
	for _, st := range s.streams {
		if st.gateway == gateway {
			out = append(out, maps.Clone(st.accepted))
		}
	}
	return out
}

// confirmed: it runs the version in effect of every kind that takes part in
// serving a request, listeners, route tables, clusters and endpoints, and of
// any other it has answered about. Not having refused is not enough: it may
// not have answered. A kind the snapshot holds nothing of is not waited for:
// a proxy is asked for no endpoints when no cluster takes any.
func (st *stream) confirmed(current inEffect) bool {
	if current.version[resourcev3.ListenerType] == "" {
		return false
	}
	for _, t := range required {
		// Listeners always: there is no snapshot without them.
		if (current.held[t] || t == resourcev3.ListenerType) && st.accepted[t] != current.version[t] {
			return false
		}
	}
	for t, v := range st.accepted {
		if current.held[t] && v != current.version[t] {
			return false
		}
	}
	return true
}

// required are the kinds every proxy must have accepted for a version to be
// in effect there: a route table without its listener, or a cluster without
// its endpoints, does not serve what was configured.
var required = []string{resourcev3.ListenerType, resourcev3.RouteType, resourcev3.ClusterType, resourcev3.EndpointType}

// inEffect is a gateway's snapshot in effect, kind by kind: its version, and
// whether it holds any resources of the kind.
type inEffect struct {
	version map[string]string
	held    map[string]bool
}

// inEffect reads the cache, and so must not be called with mu held.
func (s *Server) inEffect(gateway string) inEffect {
	out := inEffect{version: map[string]string{}, held: map[string]bool{}}
	snap, err := s.cache.GetSnapshot(gateway)
	if err != nil {
		return out
	}
	for t := range answered {
		out.version[t] = snap.GetVersion(t)
		out.held[t] = len(snap.GetResources(t)) > 0
	}
	return out
}

// stream is one proxy's standing. Kept per stream: a proxy that accepts says
// nothing of another that refused, which keeps running what it had. It goes
// with the stream, for a proxy that is gone runs nothing.
type stream struct {
	// commonName is the client certificate's. gateway is "" until the
	// first request claims one that the certificate is of.
	commonName string
	gateway    string
	accepted   map[string]string
	// refused is the version in effect when it refused, by resource type.
	refused map[string]string
	// nacks counts the refusals of that version in a row, by resource type.
	nacks map[string]int
	// ctx ends with the stream.
	ctx    context.Context
	opened time.Time
}

const (
	// maxRejectionMessage bounds what of a proxy's message is logged.
	maxRejectionMessage = 512
	// maxVersionInfo bounds what is kept of a version a proxy claims. Ours
	// are far shorter, so a longer one matches nothing anyway.
	maxVersionInfo = 256
)

// answered lists the resource types this server sends. A proxy names the type
// it answers about, so anything else would let it grow the table at will.
var answered = map[string]bool{
	resourcev3.ListenerType: true, resourcev3.RouteType: true, resourcev3.ClusterType: true,
	resourcev3.EndpointType: true, resourcev3.SecretType: true, resourcev3.ExtensionConfigType: true,
}

// New returns a server with no snapshots.
func New() *Server {
	return &Server{
		cache:       cachev3.NewSnapshotCache(true, gatewayHash{}, cacheLog{}),
		streams:     map[int64]*stream{},
		ends:        map[int64]context.CancelFunc{},
		served:      map[string]bool{},
		dirty:       map[string]bool{},
		changed:     make(chan struct{}, 1),
		published:   make(chan struct{}),
		publishedAt: map[string]time.Time{},
		versions:    map[string]string{},
		warned:      map[string]time.Time{},
		refusalWait: refusalBackoff,
	}
}

const (
	firstRefusalWait = time.Second
	maxRefusalWait   = 30 * time.Second
)

// refusalBackoff doubles from a second to the longest wait.
func refusalBackoff(n int) time.Duration {
	if n > 5 {
		return maxRefusalWait
	}
	return min(firstRefusalWait<<(n-1), maxRefusalWait)
}

// afterRefusal holds a refusing stream back. A proxy that refuses names the
// version it still runs, which the cache takes for one out of date and answers
// at once with the same refused configuration: left alone the two go round as
// fast as they can, measured at hundreds of times a second. It runs in that
// stream's own request handling, so no other stream waits, and ends early for
// a new configuration and with the stream, which cannot close while this runs.
func (s *Server) afterRefusal(id int64, req *discoveryv3.DiscoveryRequest) {
	t := req.GetTypeUrl()
	if req.GetErrorDetail() == nil || !answered[t] {
		return
	}
	s.mu.Lock()
	st, ok := s.streams[id]
	var n int
	if ok {
		n = st.nacks[t]
	}
	wait := s.refusalWait
	s.mu.Unlock()
	if !ok || n == 0 {
		return
	}
	s.mu.Lock()
	refused := st.refused[t]
	s.mu.Unlock()
	timer := time.NewTimer(wait(n))
	defer timer.Stop()
	for {
		s.mu.Lock()
		published := s.published
		s.mu.Unlock()
		// After taking the channel, so that a publish just now is not missed.
		if s.inEffect(st.gateway).version[t] != refused {
			return
		}
		select {
		case <-timer.C:
			return
		case <-st.ctx.Done():
			return
		case <-published:
		}
	}
}

// Rejections is signalled when ChangedRejections has something to return.
func (s *Server) Rejections() <-chan struct{} { return s.changed }

// ChangedRejections returns and forgets the gateways for which what Rejected
// returns may have changed.
func (s *Server) ChangedRejections() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Sorted(maps.Keys(s.dirty))
	clear(s.dirty)
	return out
}

// Rejected says, for a gateway, which versions the proxies connected here
// refused and are not running the version in effect instead of, or "". A
// refusing proxy keeps running the configuration it had, so a refusal is
// otherwise seen in a metric only.
func (s *Server) Rejected(gateway string) string {
	current := s.inEffect(gateway).version
	s.mu.Lock()
	counts := map[string]int{}
	connected := 0
	for _, st := range s.streams {
		if st.gateway != gateway {
			continue
		}
		connected++
		for t, version := range st.refused {
			// Of another version it says nothing about this one: put back on
			// what it runs a proxy is sent nothing, and a new one is not
			// answered yet.
			if version != "" && version == current[t] && st.accepted[t] != current[t] {
				counts[t]++
			}
		}
	}
	s.mu.Unlock()
	// Type, version and number only: this goes into a status. A proxy's own
	// words can quote routes and definitions, and are in the log.
	var out []string
	for _, t := range slices.Sorted(maps.Keys(counts)) {
		out = append(out, fmt.Sprintf("version %s of the %s resources, by %d of the %d proxies connected to this control plane replica", current[t], typeLabel(t), counts[t], connected))
	}
	return strings.Join(out, "; ")
}

// observe records a proxy's answer to what it was sent.
func (s *Server) observe(id int64, req *discoveryv3.DiscoveryRequest) {
	t := req.GetTypeUrl()
	if !answered[t] {
		return
	}
	s.mu.Lock()
	st, ok := s.streams[id]
	s.mu.Unlock()
	if !ok {
		return
	}
	// The version of this kind: the others may well not have changed.
	current := s.inEffect(st.gateway).version[t]
	s.mu.Lock()
	defer s.mu.Unlock()
	version := req.GetVersionInfo()
	if len(version) > maxVersionInfo {
		version = ""
	}
	before := st.accepted[t]
	st.accepted[t] = version
	refusedBefore, had := st.refused[t]
	if d := req.GetErrorDetail(); d != nil {
		if refusedBefore == current {
			st.nacks[t]++
		} else {
			st.nacks[t] = 1
		}
		st.refused[t] = current
		// Only when the version changes: a proxy chooses the words, and could
		// otherwise fill the log, or the queue, by varying them.
		if !had || refusedBefore != current {
			key := st.gateway + "\x00" + t + "\x00" + current
			if time.Since(s.warned[key]) >= warnEvery {
				if len(s.warned) >= maxWarned {
					clear(s.warned)
				}
				s.warned[key] = time.Now()
				slog.Warn("a proxy refused the configuration", "gateway", st.gateway, "type", typeLabel(t), "version", current, "message", printable(d.GetMessage(), maxRejectionMessage))
			}
			s.markDirty(st.gateway)
		}
	} else if had && current != "" && version == current {
		// The version in effect accepted: what was refused is behind.
		delete(st.refused, t)
		delete(st.nacks, t)
		s.markDirty(st.gateway)
	} else if current != "" && version == current && before != current {
		// Newly confirmed: the status is waiting to say so.
		s.markDirty(st.gateway)
	}
}

// markDirty is called with mu held.
func (s *Server) markDirty(gateway string) {
	s.dirty[gateway] = true
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// printable keeps a message from elsewhere to one line of printable text.
func printable(msg string, limit int) string {
	var b strings.Builder
	for _, r := range msg {
		if b.Len() >= limit {
			b.WriteString("...")
			break
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune(' ')
		}
	}
	return b.String()
}

// Publish puts a snapshot into effect for the proxies of its gateway. They
// receive it at once if connected, or when they connect.
func (s *Server) Publish(ctx context.Context, snap *snapshot.Snapshot) error {
	out, err := prepare(snap)
	changed := s.Version(snap.Gateway) != snap.Version
	if err == nil {
		err = s.cache.SetSnapshot(ctx, snap.Gateway, out)
	}
	if err != nil {
		publishes.WithLabelValues(snap.Gateway, "refused").Inc()
		return err
	}
	publishes.WithLabelValues(snap.Gateway, "published").Inc()
	skipped, uninspected, degraded, refused := 0, 0, 0, 0
	for _, route := range snap.Routes {
		if route.ContextSkipped != "" {
			skipped++
		}
		if route.Rejected {
			refused++
		}
		switch route.State {
		case snapshot.Uninspected:
			uninspected++
		case snapshot.Degraded:
			degraded++
		}
	}
	contextSkipped.WithLabelValues(snap.Gateway).Set(float64(skipped))
	uninspectedRoutes.WithLabelValues(snap.Gateway).Set(float64(uninspected))
	degradedRoutes.WithLabelValues(snap.Gateway).Set(float64(degraded))
	// Rebuilt whole: a namespace back within the budget leaves no series.
	rejectedRoutes.WithLabelValues(snap.Gateway).Set(float64(refused))
	quotaEvicted.DeletePartialMatch(prometheus.Labels{"gateway": snap.Gateway})
	for _, ns := range snap.QuotaEvicted {
		quotaEvicted.WithLabelValues(snap.Gateway, ns).Inc()
	}
	totalEvicted.DeletePartialMatch(prometheus.Labels{"gateway": snap.Gateway})
	for _, ns := range snap.TotalEvicted {
		totalEvicted.WithLabelValues(snap.Gateway, ns).Inc()
	}
	s.mu.Lock()
	s.served[snap.Gateway] = true
	s.versions[snap.Gateway] = snap.Version
	if changed {
		s.publishedAt[snap.Gateway] = time.Now()
	}
	close(s.published)
	s.published = make(chan struct{})
	s.mu.Unlock()
	s.countOrphans(snap.Gateway)
	return nil
}

// Check reports whether a snapshot would be accepted by Publish, without
// putting it into effect. A caller that must deliver several snapshots
// together checks them all first, so that one refusal does not leave the
// others half delivered.
func (s *Server) Check(snap *snapshot.Snapshot) error {
	_, err := prepare(snap)
	return err
}

func prepare(snap *snapshot.Snapshot) (*cachev3.Snapshot, error) {
	// Every type a proxy asks for is in the snapshot, empty or not. A type
	// left out has no version, and the cache never answers a proxy's first
	// request for it: a Gateway without routes has no clusters, one whose
	// backends have no ready endpoints none of those, and its proxies, which
	// wait for their first configuration without end (see render), would
	// never become ready.
	v := snap.Versions
	if v.Listeners == "" || v.Routes == "" || v.Clusters == "" || v.Endpoints == "" || v.Secrets == "" || v.Extensions == "" {
		return nil, errors.New("the snapshot has no version for some kind of resource")
	}
	out := &cachev3.Snapshot{}
	// Each kind under its own version, so that the cache sends a proxy only
	// the kinds that changed: a listener sent again unchanged is not drained,
	// but one sent with another version is answered, and counted, anew.
	set := func(t resourcev3.Type, version string, items []types.Resource) error {
		i := cachev3.GetResponseType(t)
		if i == types.UnknownType {
			return errors.New("unknown resource type: " + t)
		}
		out.Resources[i] = cachev3.NewResources(version, items)
		return nil
	}
	err := errors.Join(
		set(resourcev3.ListenerType, v.Listeners, asResources(snap.Resources.Listeners)),
		set(resourcev3.RouteType, v.Routes, asResources(snap.Resources.Routes)),
		set(resourcev3.ClusterType, v.Clusters, asResources(snap.Resources.Clusters)),
		set(resourcev3.EndpointType, v.Endpoints, asResources(snap.Resources.Endpoints)),
		// Keys go only into this gateway's snapshot, which only proxies whose
		// client certificate is the gateway's can fetch.
		set(resourcev3.SecretType, v.Secrets, asResources(snap.Resources.Secrets)),
		// The JWT filter's configuration, when a route asks for a token.
		set(resourcev3.ExtensionConfigType, v.Extensions, asResources(snap.Resources.Extensions)),
	)
	if err != nil {
		return nil, err
	}
	// Every name a listener or cluster refers to must be in the snapshot, and
	// nothing else of those kinds; Envoy would otherwise wait for it, and the
	// gateway would not come up.
	if err := out.Consistent(); err != nil {
		return nil, err
	}
	return out, nil
}

// Remove is told that a gateway no longer exists. Its snapshot goes, private
// keys included: a holder of the gateway's certificate must not be able to
// fetch what was deleted. Its proxies keep the configuration they have; they
// are not sent an empty one, which would take down whatever they still serve.
//
// Clearing the cache entry also drops the watches of the proxies connected,
// and a gateway re-created under the same name would never reach them: having
// acknowledged the last version, they ask for nothing more. So their streams
// are ended. They reconnect and wait, as at a control plane's start, until a
// snapshot exists; a gateway that has none has nothing to take from them, and
// is called here again and again while it stays gone, so it is left alone.
//
// The caller runs Publish and Remove of one gateway one at a time, as the
// reconciler and the file runner both do; a Publish overlapping a Remove could
// otherwise leave a snapshot behind or lose one.
func (s *Server) Remove(gateway string) {
	if _, err := s.cache.GetSnapshot(gateway); err != nil {
		return
	}
	s.cache.ClearSnapshot(gateway)
	s.mu.Lock()
	delete(s.served, gateway)
	streams := 0
	delete(s.publishedAt, gateway)
	delete(s.versions, gateway)
	contextSkipped.DeleteLabelValues(gateway)
	uninspectedRoutes.DeleteLabelValues(gateway)
	degradedRoutes.DeleteLabelValues(gateway)
	rejectedRoutes.DeleteLabelValues(gateway)
	quotaEvicted.DeletePartialMatch(prometheus.Labels{"gateway": gateway})
	totalEvicted.DeletePartialMatch(prometheus.Labels{"gateway": gateway})
	for id, st := range s.streams {
		if st.gateway == gateway {
			streams++
			if end := s.ends[id]; end != nil {
				end()
			}
		}
	}
	s.mu.Unlock()
	removedGateways.WithLabelValues(gateway).Inc()
	s.countOrphans(gateway)
	slog.Info("gateway removed from xDS: its snapshot is dropped and its proxies' streams ended", "gateway", gateway, "streams", streams)
}

// countOrphans brings proxiesWithoutSnapshot up to date for a gateway. Such
// proxies are otherwise invisible: they go on serving, on configuration
// nothing here can update any more. All under mu, or two calls could count in
// one order and set the gauge in the other, and leave it wrong.
func (s *Server) countOrphans(gateway string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	streams := 0
	for _, st := range s.streams {
		if st.gateway == gateway {
			streams++
		}
	}
	if s.served[gateway] || streams == 0 {
		proxiesWithoutSnapshot.DeleteLabelValues(gateway)
		return
	}
	proxiesWithoutSnapshot.WithLabelValues(gateway).Set(float64(streams))
}

func asResources[R types.Resource](rs []R) []types.Resource {
	out := make([]types.Resource, len(rs))
	for i, r := range rs {
		out[i] = r
	}
	return out
}

// Version returns the version in effect for a gateway as a whole, or "".
func (s *Server) Version(gateway string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.versions[gateway]
}

var errIdentity = errors.New("the client certificate is not of the gateway claimed")

const (
	maxStreamsPerConnection = 16
	// maxConnectionAge bounds how long a certificate checked once keeps
	// counting: a connection can open new streams long after its certificate
	// expired or its CA was replaced, and a gateway re-created under the name
	// would hand it the new keys. gRPC adds up to 10% either way.
	maxConnectionAge = time.Hour
	// maxConnectionAgeGrace is how long a stream outlives the GOAWAY before
	// the connection is closed. ADS streams never end by themselves, so this
	// is when it really happens; the proxy reconnects and keeps what it runs.
	maxConnectionAgeGrace = time.Minute
	// stopGrace is how long streams are given at shutdown; a proxy that
	// stopped reading would otherwise hold GracefulStop for good.
	stopGrace       = 5 * time.Second
	maxRequestBytes = 1 << 20
	// MaxConnections bounds the connections the listener accepts at once.
	MaxConnections = 1024
)

func (s *Server) callbacks() serverv3.Callbacks {
	return serverv3.CallbackFuncs{
		StreamOpenFunc: func(ctx context.Context, id int64, _ string) error {
			end, _ := ctx.Value(endStreamKey{}).(context.CancelFunc)
			cn, err := clientIdentity(ctx)
			if err != nil {
				refusedStreams.Inc()
				return err
			}
			s.mu.Lock()
			s.ends[id] = end
			s.streams[id] = &stream{commonName: cn, accepted: map[string]string{}, refused: map[string]string{}, nacks: map[string]int{}, ctx: ctx, opened: time.Now()}
			s.mu.Unlock()
			return nil
		},
		StreamClosedFunc: func(id int64, _ *corev3.Node) {
			s.mu.Lock()
			st, ok := s.streams[id]
			delete(s.streams, id)
			delete(s.ends, id)
			// Whether refused or not: the status says how many are connected.
			// One that never claimed a gateway was counted nowhere.
			bound := ok && st.gateway != ""
			if bound {
				s.markDirty(st.gateway)
			}
			s.mu.Unlock()
			if bound {
				connectedProxies.WithLabelValues(st.gateway).Dec()
				s.countOrphans(st.gateway)
			}
		},
		// A proxy may only ask for the gateway its certificate is of.
		// Otherwise any holder of a valid certificate could read every
		// gateway's routes and backends.
		StreamRequestFunc: func(id int64, req *discoveryv3.DiscoveryRequest) error {
			s.mu.Lock()
			st, ok := s.streams[id]
			s.mu.Unlock()
			if !ok {
				refusedStreams.Inc()
				return errIdentity
			}
			// Before the cache sees it. A proxy of ours asks for these types
			// only, while the cache would keep an entry for any name, and
			// answer a stream at once for an unknown one with its lock held,
			// which enough of them would block for good: every gateway then
			// stops being updated.
			if !answered[req.GetTypeUrl()] {
				refusedStreams.Inc()
				return status.Errorf(codes.InvalidArgument, "resource type %q is not offered", clip(req.GetTypeUrl()))
			}
			name, err := s.bind(id, st, req.GetNode())
			if err != nil {
				refusedStreams.Inc()
				return err
			}
			// A request carrying an error detail is the proxy refusing the
			// version it was sent.
			if req.GetErrorDetail() != nil {
				rejected.WithLabelValues(name, typeLabel(req.GetTypeUrl())).Inc()
			}
			s.observe(id, req)
			s.afterRefusal(id, req)
			return nil
		},
		// Only the state-of-the-world protocol is offered; the incremental
		// one is not used by the configuration this control plane writes,
		// and what is not offered cannot be got wrong.
		DeltaStreamOpenFunc: func(context.Context, int64, string) error {
			return errors.New("incremental xDS is not offered")
		},
	}
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

// bind returns the gateway a stream's proxy serves. The first request must
// claim one (node.cluster: namespace.name, or in file mode the gateway's
// name), and the certificate must be of
// it; every later request that carries a node must claim the same. The
// claim is the client's, so nothing is taken from it that the certificate
// does not confirm.
func (s *Server) bind(id int64, st *stream, node *corev3.Node) (string, error) {
	s.mu.Lock()
	name := st.gateway
	s.mu.Unlock()
	if name != "" {
		if node != nil && node.GetCluster() != name {
			return "", fmt.Errorf("%w: it names %q, the request %q", errIdentity, name, clip(node.GetCluster()))
		}
		return name, nil
	}
	if node == nil {
		return "", fmt.Errorf("%w: the first request names no gateway", errIdentity)
	}
	claimed := node.GetCluster()
	if !gatewayid.Matches(st.commonName, claimed) {
		return "", fmt.Errorf("%w: the certificate is %q, the request names %q", errIdentity, clip(st.commonName), clip(claimed))
	}
	s.mu.Lock()
	if _, open := s.streams[id]; !open {
		s.mu.Unlock()
		return "", errIdentity
	}
	st.gateway = claimed
	s.markDirty(claimed)
	s.mu.Unlock()
	connectedProxies.WithLabelValues(claimed).Inc()
	s.countOrphans(claimed)
	return claimed, nil
}

// clientIdentity returns the verified client certificate's common name;
// which gateway it is of is known only when the proxy claims one (see bind).
// Only certificates verified against the configured client CA and marked
// for client authentication count, so that CA must issue no other client
// certificates: any it issues would be taken as a proxy of the gateway its
// common name spells, or whose hash it is. It also signs the control
// plane's and the challenge service's server certificates, which
// requireClientAuth keeps from counting.
func clientIdentity(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", errIdentity
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return "", errIdentity
	}
	// With several common names Go keeps the last; the control plane's own
	// Certificates carry one, so there is no other to choose.
	cn := info.State.VerifiedChains[0][0].Subject.CommonName
	if cn == "" {
		return "", errIdentity
	}
	return cn, nil
}

// GRPCServer returns a gRPC server that offers the aggregated discovery
// service, and what the options add, over mutual TLS.
func (s *Server) GRPCServer(ctx context.Context, tlsConfig *tls.Config, opts ...Option) *grpc.Server {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	g := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsConfig)),
		grpc.StreamInterceptor(endableStream),
		// A proxy needs one stream and sends small requests. The limits
		// keep one holder of a valid certificate from exhausting the server.
		grpc.MaxConcurrentStreams(maxStreamsPerConnection),
		grpc.MaxRecvMsgSize(maxRequestBytes),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionAge: maxConnectionAge, MaxConnectionAgeGrace: maxConnectionAgeGrace}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
	)
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(g, serverv3.NewServer(ctx, s.cache, s.callbacks()))
	if o.accessLog != nil {
		alsv3.RegisterAccessLogServiceServer(g, &accessLogService{s: s, r: o.accessLog, slots: make(chan struct{}, maxAccessLogStreams)})
	}
	return g
}

// Stop ends the server: gracefully, then within stopGrace at any rate.
func Stop(g *grpc.Server) {
	timer := time.AfterFunc(stopGrace, g.Stop)
	defer timer.Stop()
	g.GracefulStop()
}

type endStreamKey struct{}

// endableStream gives a stream a way to be ended from outside. Cancelling a
// context is not enough by itself: the discovery server leaves a stream only
// when its Recv fails, and not while its Send waits on a proxy that stopped
// reading, so both have to see the cancellation.
func endableStream(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	ctx, cancel := context.WithCancel(ss.Context())
	defer cancel()
	err := handler(srv, &stoppableStream{ServerStream: ss, ctx: context.WithValue(ctx, endStreamKey{}, cancel)})
	if ctx.Err() != nil && ss.Context().Err() == nil {
		// Not a clean end: the proxy is to come back, not to think it is done.
		return status.Error(codes.Unavailable, "the gateway is no longer served")
	}
	return err
}

type stoppableStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *stoppableStream) Context() context.Context { return s.ctx }

// SendMsg refuses once the stream is ended, so that what was computed before
// the gateway went is not sent after. A send already waiting for flow control
// is left behind: the handler's return finishes the stream, which almost
// always fails it without sending (it can win the race by a hair), and gRPC
// keeps the status written once. What gRPC has already queued goes out if the
// proxy opens its window; only closing the connection could take that back.
func (s *stoppableStream) SendMsg(m any) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- s.ServerStream.SendMsg(m) }()
	select {
	case err := <-done:
		return err
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func (s *stoppableStream) RecvMsg(m any) error {
	done := make(chan error, 1)
	go func() { done <- s.ServerStream.RecvMsg(m) }()
	select {
	case err := <-done:
		return err
	case <-s.ctx.Done():
		// The read left behind ends with the stream, and its message is
		// dropped by the caller along with this error.
		return s.ctx.Err()
	}
}

// TLSConfig loads the server's certificate and the CA that client
// certificates must chain to. There is no plaintext mode: the configuration
// names every backend of every route, and a proxy's identity is its
// certificate.
func TLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	c := &certFiles{
		certFile: certFile, keyFile: keyFile, caFile: clientCAFile,
		recheck: certRecheck, now: time.Now,
		log: func(err error) { slog.Error("xDS TLS", "error", err) },
	}
	// The first set must be good: there is nothing to fall back on.
	stamp, err := c.stampOf()
	if err != nil {
		return nil, err
	}
	cfg, err := c.load()
	if err != nil {
		return nil, err
	}
	c.config, c.stamp, c.checked = cfg, stamp, c.now()
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Every connection gets the settings in effect when it arrives;
		// established ones keep theirs.
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return c.current(), nil
		},
	}, nil
}
