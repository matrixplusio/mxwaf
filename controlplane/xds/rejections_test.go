package xds

import (
	"context"
	"fmt"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"

	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func answering(s *Server, id int64, gateway string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.streams[id] = &stream{gateway: gateway, accepted: map[string]string{}, refused: map[string]string{}, nacks: map[string]int{}, ctx: context.Background(), opened: time.Now().Add(-time.Hour)}
}

func ack(s *Server, id int64, v string) {
	s.observe(id, &discoveryv3.DiscoveryRequest{TypeUrl: resourcev3.ListenerType, VersionInfo: v})
}

// ackAll accepts every kind of a snapshot, as a proxy that took it all does.
func ackAll(s *Server, id int64, snap *snapshot.Snapshot) {
	v := snap.Versions
	for t, version := range map[string]string{
		resourcev3.ListenerType: v.Listeners, resourcev3.RouteType: v.Routes,
		resourcev3.ClusterType: v.Clusters, resourcev3.EndpointType: v.Endpoints,
	} {
		s.observe(id, &discoveryv3.DiscoveryRequest{TypeUrl: t, VersionInfo: version})
	}
}

// nack refuses route tables: what a route's WAF settings change.
func nack(s *Server, id int64, running, msg string) {
	s.observe(id, &discoveryv3.DiscoveryRequest{TypeUrl: resourcev3.RouteType, VersionInfo: running, ErrorDetail: &rpcstatus.Status{Message: msg}})
}

// A refusal is kept, cleaned of what does not belong in a status, until the
// version in effect is accepted; an acceptance of an older one does not
// clear it.
func TestRejectionsLastUntilTheCurrentVersionIsAccepted(t *testing.T) {
	s := New()
	answering(s, 1, "edge")
	first := buildSnapshot(t, "edge", "Observe")
	second := buildSnapshot(t, "edge", "Block")
	_ = s.Publish(context.Background(), first)
	ackAll(s, 1, first)
	_ = s.Publish(context.Background(), second)
	nack(s, 1, first.Versions.Routes, "bad\nconfig "+strings.Repeat("x", 2000))
	select {
	case <-s.Rejections():
	default:
		t.Error("not signalled")
	}
	if got := s.ChangedRejections(); len(got) != 1 || got[0] != "edge" {
		t.Errorf("changed: %v", got)
	}
	got := s.Rejected("edge")
	if !strings.Contains(got, "version "+second.Versions.Routes+" of the route resources, by 1 of the 1 proxies") || strings.Contains(got, "bad") {
		t.Errorf("rejected: %q", got)
	}
	if s.Rejected("other") != "" {
		t.Error("another gateway is rejected")
	}
	ackAll(s, 1, first)
	if s.Rejected("edge") == "" {
		t.Error("cleared by the older version")
	}
	ackAll(s, 1, second)
	if got := s.Rejected("edge"); got != "" {
		t.Errorf("not cleared: %q", got)
	}
}

// The reviewer's case: one proxy accepting says nothing of another.
func TestOneProxyAcceptingDoesNotClearAnothersRefusal(t *testing.T) {
	s := New()
	answering(s, 1, "edge")
	answering(s, 2, "edge")
	first := buildSnapshot(t, "edge", "Observe")
	second := buildSnapshot(t, "edge", "Block")
	_ = s.Publish(context.Background(), first)
	_ = s.Publish(context.Background(), second)
	nack(s, 1, first.Versions.Routes, "refused")
	ackAll(s, 2, second)
	if s.Rejected("edge") == "" {
		t.Fatal("cleared by the other proxy")
	}
	// A proxy that is gone runs nothing.
	s.ChangedRejections()
	s.callbacks().OnStreamClosed(1, nil)
	if got := s.Rejected("edge"); got != "" {
		t.Errorf("kept after the stream closed: %q", got)
	}
	if got := s.ChangedRejections(); len(got) != 1 {
		t.Errorf("closing not signalled: %v", got)
	}
}

// Put back on the version it runs, a proxy is sent nothing and answers
// nothing, so the refusal has to end without an answer.
func TestPuttingBackTheRunningVersionEndsTheRefusal(t *testing.T) {
	s := New()
	answering(s, 1, "edge")
	first := buildSnapshot(t, "edge", "Observe")
	second := buildSnapshot(t, "edge", "Block")
	_ = s.Publish(context.Background(), first)
	ackAll(s, 1, first)
	_ = s.Publish(context.Background(), second)
	nack(s, 1, first.Versions.Routes, "refused")
	_ = s.Publish(context.Background(), first)
	if got := s.Rejected("edge"); got != "" {
		t.Errorf("still refused: %q", got)
	}
}

// What a proxy may send does not grow the table, reach the status, or, by
// varying its words, keep the control plane reconciling.
func TestWhatAProxySaysIsBounded(t *testing.T) {
	s := New()
	first := buildSnapshot(t, "edge", "Observe")
	_ = s.Publish(context.Background(), first)
	answering(s, 1, "edge")
	s.observe(1, &discoveryv3.DiscoveryRequest{TypeUrl: "made.up/type", ErrorDetail: &rpcstatus.Status{Message: "x"}})
	if len(s.streams[1].refused) != 0 || s.Rejected("edge") != "" {
		t.Error("an unknown type was recorded")
	}
	nack(s, 1, "", "/etc/mxwaf/openapi/secret/spec.json: bad")
	if got := s.Rejected("edge"); strings.Contains(got, "secret") || !strings.Contains(got, "by 1 of the 1 proxies") {
		t.Errorf("rejected: %q", got)
	}
	s.ChangedRejections()
	for i := range 10 {
		nack(s, 1, "", fmt.Sprintf("other words %d", i))
	}
	if got := s.ChangedRejections(); len(got) != 0 {
		t.Errorf("signalled by words alone: %v", got)
	}
}

// A refusal of a version gone by says nothing of the next one, which comes
// back only if the refused version does.
func TestStaleRefusalDoesNotComeBack(t *testing.T) {
	s := New()
	answering(s, 1, "edge")
	first := buildSnapshot(t, "edge", "Observe")
	second := buildSnapshot(t, "edge", "Block")
	third := buildSnapshot(t, "edge", "Off")
	_ = s.Publish(context.Background(), first)
	ackAll(s, 1, first)
	_ = s.Publish(context.Background(), second)
	nack(s, 1, first.Versions.Routes, "refused")
	_ = s.Publish(context.Background(), third)
	if got := s.Rejected("edge"); got != "" {
		t.Errorf("before the answer to the next version: %q", got)
	}
}

// Not having refused is not having accepted.
func TestStandingCountsOnlyWhatAnswered(t *testing.T) {
	s := New()
	answering(s, 1, "edge")
	answering(s, 2, "edge")
	answering(s, 3, "other")
	first := buildSnapshot(t, "edge", "Observe")
	_ = s.Publish(context.Background(), first)
	if got := s.Standing("edge"); got.Connected != 2 || got.Confirmed != 0 || !got.Settling {
		t.Errorf("no answers: %+v", got)
	}
	ackAll(s, 1, first)
	if got := s.Standing("edge"); got.Confirmed != 1 {
		t.Errorf("one answer: %+v", got)
	}
	s.ChangedRejections()
	ackAll(s, 2, first)
	if got := s.ChangedRejections(); len(got) != 1 {
		t.Errorf("a new confirmation not signalled: %v", got)
	}
	if got := s.Standing("edge"); got.Confirmed != 2 {
		t.Errorf("two answers: %+v", got)
	}
	// The same again, as each reconcile does, is no new version.
	s.mu.Lock()
	s.publishedAt["edge"] = s.publishedAt["edge"].Add(-time.Hour)
	s.mu.Unlock()
	_ = s.Publish(context.Background(), first)
	if got := s.Standing("edge"); got.Settling {
		t.Errorf("settling on the same version: %+v", got)
	}
	// One type behind is not confirmed.
	s.mu.Lock()
	s.streams[1].accepted[resourcev3.ClusterType] = "older"
	s.mu.Unlock()
	if got := s.Standing("edge"); got.Confirmed != 1 {
		t.Errorf("a type behind: %+v", got)
	}
	if got := s.Standing("none"); got.Connected != 0 {
		t.Errorf("none: %+v", got)
	}
}

// A new stream gets its time, one that has said nothing is told apart from one
// that is behind, and only the first keeps the status waiting.
func TestStandingCountsSilenceApart(t *testing.T) {
	s := New()
	first := buildSnapshot(t, "edge", "Observe")
	_ = s.Publish(context.Background(), first)
	s.mu.Lock()
	s.publishedAt["edge"] = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	answering(s, 1, "edge")
	if got := s.Standing("edge"); got.Silent != 1 || got.Settling {
		t.Errorf("long silent: %+v", got)
	}
	answering(s, 2, "edge")
	s.mu.Lock()
	s.streams[2].opened = time.Now()
	s.mu.Unlock()
	if got := s.Standing("edge"); got.Silent != 1 || !got.Settling {
		t.Errorf("one new: %+v", got)
	}
	ack(s, 2, "older")
	s.mu.Lock()
	s.streams[2].opened = time.Now().Add(-time.Hour)
	s.mu.Unlock()
	if got := s.Standing("edge"); got.Silent != 1 || got.Confirmed != 0 || got.Connected != 2 || got.Settling {
		t.Errorf("one behind: %+v", got)
	}
}

func TestAcceptanceSaysWhichIsWhich(t *testing.T) {
	s := New()
	first := buildSnapshot(t, "edge", "Observe")
	_ = s.Publish(context.Background(), first)
	if got := s.Acceptance("edge"); got != "unknown" {
		t.Errorf("none: %s", got)
	}
	answering(s, 1, "edge")
	if got := s.Acceptance("edge"); got != "unconfirmed" {
		t.Errorf("no answer: %s", got)
	}
	ackAll(s, 1, first)
	if got := s.Acceptance("edge"); got != "no" {
		t.Errorf("accepted: %s", got)
	}
	_ = s.Publish(context.Background(), buildSnapshot(t, "edge", "Block"))
	nack(s, 1, first.Versions.Routes, "no")
	if got := s.Acceptance("edge"); got != "refused" {
		t.Errorf("refused: %s", got)
	}
}

func TestSkippedRoutesAreCountedAndForgotten(t *testing.T) {
	s := New()
	snap := buildSnapshot(t, "counted", "Observe")
	for name, route := range snap.Routes {
		route.ContextSkipped = "none"
		snap.Routes[name] = route
		break
	}
	_ = s.Publish(context.Background(), snap)
	if got := testutil.ToFloat64(contextSkipped.WithLabelValues("counted")); got != 1 {
		t.Errorf("counted %v", got)
	}
	before := testutil.CollectAndCount(contextSkipped)
	s.Remove("counted")
	if got := testutil.CollectAndCount(contextSkipped); got != before-1 {
		t.Errorf("%d series, %d before", got, before)
	}
}

func TestRouteStateMetricsFollowTheSnapshot(t *testing.T) {
	s := New()
	snap := buildSnapshot(t, "evict", "Observe")
	snap.QuotaEvicted = []string{"a", "a", "b"}
	snap.TotalEvicted = []string{"c"}
	for name, route := range snap.Routes {
		route.Rejected = true
		snap.Routes[name] = route
		break
	}
	_ = s.Publish(context.Background(), snap)
	if a, c := testutil.ToFloat64(quotaEvicted.WithLabelValues("evict", "a")), testutil.ToFloat64(totalEvicted.WithLabelValues("evict", "c")); a != 2 || c != 1 {
		t.Errorf("quota %v, total %v", a, c)
	}
	if got := testutil.ToFloat64(rejectedRoutes.WithLabelValues("evict")); got != 1 {
		t.Errorf("rejected %v", got)
	}
	// The next snapshot says what is true now: nothing left of a namespace back
	// within its quota.
	next := buildSnapshot(t, "evict", "Block")
	next.QuotaEvicted = []string{"b"}
	before := testutil.CollectAndCount(quotaEvicted)
	_ = s.Publish(context.Background(), next)
	if got := testutil.CollectAndCount(quotaEvicted); got != before-1 {
		t.Errorf("%d series, %d before", got, before)
	}
	beforeQuota, beforeTotal := testutil.CollectAndCount(quotaEvicted), testutil.CollectAndCount(rejectedRoutes)
	s.Remove("evict")
	if testutil.CollectAndCount(quotaEvicted) != beforeQuota-1 || testutil.CollectAndCount(rejectedRoutes) != beforeTotal-1 {
		t.Error("series left behind a removed gateway")
	}
}

// The reviewer's case: a stream naming unknown types, with versions the cache
// would answer at once with its lock held, past what the stream's buffer takes.
// It ends at the first, and every gateway goes on being updated.
func TestUnknownTypesEndTheStreamAndLeaveTheCacheAlone(t *testing.T) {
	s := New()
	p := newPKI(t)
	addr := serve(t, s, p)
	_ = s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Observe"))
	stream := proxyStream(t, addr, p, "infra.edge")
	node := &corev3.Node{Id: "p", Cluster: "infra.edge"}
	for i := range 50 {
		if err := stream.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: fmt.Sprintf("made.up/type%d", i), VersionInfo: "x"}); err != nil {
			break
		}
	}
	if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Errorf("stream ended with %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Publish(context.Background(), buildSnapshot(t, "infra.edge", "Block")) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the cache is stuck")
	}
}
