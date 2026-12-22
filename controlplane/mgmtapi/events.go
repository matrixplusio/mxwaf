package mgmtapi

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// EventQuerier reads the event store.
type EventQuerier interface {
	ListEvents(ctx context.Context, q eventstore.Query) ([]eventstore.Event, error)
	Summary(ctx context.Context, q eventstore.Query) ([]eventstore.ReasonCount, error)
	Counts(ctx context.Context, q eventstore.Query) (eventstore.Counts, error)
	Unattributed(ctx context.Context, q eventstore.Query) (bool, error)
}

// Why a tenant's answer may lack events, said in it: empty must not read as
// nothing having happened.
const (
	incompleteNoRoute = "events-without-route-identity"
	incompleteNoSnap  = "gateway-not-ready"
	// No gateway serves it now, so nothing can be shown, whatever happened
	// while one did.
	incompleteNotServed = "not-served-now"
)

const (
	// A query can hold a database connection for 10 seconds, and the reader has
	// 8. So a caller gets a part of them, and past the whole an answer at once
	// beats a wait.
	eventQueriesPerCaller = 2
	eventQueriesAtOnce    = 16
)

// eventSlots counts the event queries under way.
type eventSlots struct {
	mu     sync.Mutex
	all    int
	caller map[string]int
}

func (e *eventSlots) take(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.all >= eventQueriesAtOnce || e.caller[key] >= eventQueriesPerCaller {
		return false
	}
	if e.caller == nil {
		e.caller = map[string]int{}
	}
	e.all++
	e.caller[key]++
	return true
}

func (e *eventSlots) give(key string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.all--
	if e.caller[key]--; e.caller[key] == 0 {
		delete(e.caller, key)
	}
}

// eventLimited holds a handler to the caller's share of the event queries.
func (s *server) eventLimited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := userOf(r).key()
		if !s.eventQueries.take(key) {
			w.Header().Set("Retry-After", "1")
			problem(w, r, http.StatusTooManyRequests, "")
			return
		}
		defer s.eventQueries.give(key)
		next(w, r)
	}
}

const (
	// maxEventRange bounds what one query scans; the default looks back
	// defaultEventRange.
	maxEventRange     = 31 * 24 * time.Hour
	defaultEventRange = 24 * time.Hour
	// Counting reads every row of the range: kept shorter than a listing,
	// which stops at a page.
	maxCountRange = 7 * 24 * time.Hour
	// countSlack is how far past maxCountRange a range may be: a page asks for
	// "the last 7 days" from its own clock, refreshed every 30 seconds, and
	// the server ends the range at its own now.
	countSlack = time.Minute
)

var eventReason = regexp.MustCompile(`^[a-z0-9][-a-z0-9_.]{0,63}$`)

var eventParams = []string{"type", "reason", "route", "since", "until"}

// listEventParams are those of a list: the summary and counts take no
// requestId, as one request is no count worth asking for.
var listEventParams = append(slices.Clone(eventParams), "requestId")

// eventRequestID is what the gateway writes, a UUID, with room to spare;
// anything else is no id it made.
var eventRequestID = regexp.MustCompile(`^[0-9A-Za-z-]{1,64}$`)

// eventQuery reads the filters; false means the problem was answered.
func eventQuery(w http.ResponseWriter, r *http.Request) (eventstore.Query, bool) {
	var q eventstore.Query
	values := r.URL.Query()
	for _, k := range listEventParams {
		if len(values[k]) > 1 {
			problem(w, r, http.StatusBadRequest, k+" is given more than once")
			return q, false
		}
	}
	switch t := values.Get("type"); t {
	case "":
	case "decision":
		q.Kind = eventstore.KindDecision
	case "blocked":
		q.Kind = eventstore.KindBlocked
	case "uninspected":
		q.Kind = eventstore.KindUninspected
	case "release":
		q.Kind = eventstore.KindRelease
	default:
		problem(w, r, http.StatusBadRequest, "type is decision, blocked, uninspected or release")
		return q, false
	}
	if v := values.Get("reason"); v != "" {
		if !eventReason.MatchString(v) {
			problem(w, r, http.StatusBadRequest, "reason is not valid")
			return q, false
		}
		// Reasons are those of passes; a blocking decision has none, so the
		// answer would be empty whatever was stopped.
		if q.Kind == eventstore.KindBlocked {
			problem(w, r, http.StatusBadRequest, "reason does not apply to type blocked")
			return q, false
		}
		q.Reason = v
	}
	if v := values.Get("route"); v != "" {
		if len(v) > 253 || !objectName.MatchString(v) {
			problem(w, r, http.StatusBadRequest, "route is not a valid name")
			return q, false
		}
		q.Route = v
	}
	if v := values.Get("requestId"); v != "" {
		if !eventRequestID.MatchString(v) {
			problem(w, r, http.StatusBadRequest, "requestId is 1 to 64 letters, digits or hyphens")
			return q, false
		}
		q.RequestID = v
	}
	q.Until = time.Now()
	if v := values.Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			problem(w, r, http.StatusBadRequest, "until is an RFC 3339 time")
			return q, false
		}
		q.Until = t
	}
	q.Since = q.Until.Add(-defaultEventRange)
	if v := values.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			problem(w, r, http.StatusBadRequest, "since is an RFC 3339 time")
			return q, false
		}
		q.Since = t
	}
	if !q.Since.Before(q.Until) || q.Until.Sub(q.Since) > maxEventRange {
		problem(w, r, http.StatusBadRequest, "since must be before until and at most 31 days from it")
		return q, false
	}
	return q, true
}

func canonicalEventQuery(scope string, r *http.Request) string {
	values := r.URL.Query()
	parts := []string{"events", scope}
	for _, k := range listEventParams {
		parts = append(parts, values.Get(k))
	}
	return strings.Join(parts, "\x00")
}

// tenantGateways are the gateways that serve a route of the namespace. A
// gateway says itself what namespace and route an event belongs to; a
// tenant sees an event only from a gateway that really serves that
// namespace's routes, so that a gateway taken over cannot write into the
// view of a tenant it has nothing to do with. Taken from what is in effect
// now: a tenant no longer on a gateway no longer sees its events.
func (s *server) tenantGateways(r *http.Request, namespace, route string) ([]string, bool, error) {
	all, err := s.ours(r)
	if err != nil {
		return nil, false, err
	}
	var keys []string
	unknown := false
	for _, g := range all {
		snap := s.cfg.Snapshots.Snapshot(g.Namespace, g.Name)
		if snap == nil {
			// Whether it serves the namespace is not known yet.
			unknown = true
			continue
		}
		if slices.ContainsFunc(snap.Attachments, func(a policy.Attachment) bool {
			return a.Route.Namespace == namespace && (route == "" || a.Route.Name == route)
		}) {
			keys = append(keys, snap.Gateway)
		}
	}
	return keys, unknown, nil
}

func (s *server) eventsReady(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Events == nil || s.cfg.Snapshots == nil {
		problem(w, r, http.StatusServiceUnavailable, "no event store is configured")
		return false
	}
	return true
}

// tenantScope authorises a namespace's reader and narrows the query to it.
// Reading a namespace's events takes what reading its routes takes. Events
// that name no namespace can never match, so they stay with the platform; the
// list of what the answer may lack says so.
func (s *server) tenantScope(w http.ResponseWriter, r *http.Request) (eventstore.Query, string, []string, bool) {
	var q eventstore.Query
	ns, _, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return q, "", nil, false
	}
	if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "list", Namespace: ns}) != 0 || !s.eventsReady(w, r) {
		return q, "", nil, false
	}
	if q, ok = eventQuery(w, r); !ok {
		return q, "", nil, false
	}
	q.Namespace, q.Tenant = ns, true
	// A namespace's name can come back with another owner: what was written
	// under it before it was created is not this one's to read.
	var object corev1.Namespace
	err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Name: ns}, &object)
	if err != nil && !apierrors.IsNotFound(err) {
		s.cfg.Log.Error(err, "reading", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return q, "", nil, false
	}
	if err != nil {
		return q, "namespace\x00" + ns, []string{incompleteNotServed}, true
	}
	if q.Since.Before(object.CreationTimestamp.Time) {
		q.Since = object.CreationTimestamp.Time
	}
	if !q.Since.Before(q.Until) {
		return q, "namespace\x00" + ns, nil, true
	}
	var unknown bool
	if q.Gateways, unknown, err = s.tenantGateways(r, ns, q.Route); err != nil {
		s.cfg.Log.Error(err, "listing", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return q, "", nil, false
	}
	var incomplete []string
	if unknown {
		incomplete = append(incomplete, incompleteNoSnap)
	} else if len(q.Gateways) == 0 {
		incomplete = append(incomplete, incompleteNotServed)
	}
	unattributed, err := s.cfg.Events.Unattributed(r.Context(), q)
	if err != nil {
		s.cfg.Log.Error(err, "reading events", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return q, "", nil, false
	}
	if unattributed {
		incomplete = append(incomplete, incompleteNoRoute)
	}
	return q, "namespace\x00" + ns, incomplete, true
}

// platformScope authorises a Gateway's reader: all of its events, also those
// that name no route. A permission of its own, on a subresource: a shared
// Gateway is often readable by its tenants, and its events hold theirs and
// each other's clients.
func (s *server) platformScope(w http.ResponseWriter, r *http.Request) (eventstore.Query, string, bool) {
	var q eventstore.Query
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return q, "", false
	}
	if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "gateways", Subresource: "events", Verb: "get", Namespace: ns, Name: name}) != 0 || !s.eventsReady(w, r) {
		return q, "", false
	}
	if q, ok = eventQuery(w, r); !ok {
		return q, "", false
	}
	// The Gateway as it is now, and only the events since it was made, as
	// for its traffic: a later owner of the same names holds the same
	// permission, and what a predecessor's clients sent is not theirs.
	var object gatewayv1.Gateway
	if err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &object); err != nil {
		if apierrors.IsNotFound(err) {
			problem(w, r, http.StatusNotFound, "")
		} else {
			s.cfg.Log.Error(err, "reading", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
		}
		return q, "", false
	}
	if q.Since.Before(object.CreationTimestamp.Time) {
		q.Since = object.CreationTimestamp.Time
	}
	scope := "gateway\x00" + ns + "/" + name
	if !q.Since.Before(q.Until) {
		// No Gateways: the store answers nothing.
		return q, scope, true
	}
	snap := s.cfg.Snapshots.Snapshot(ns, name)
	if snap == nil {
		problem(w, r, http.StatusNotFound, "")
		return q, "", false
	}
	q.Gateways = []string{snap.Gateway}
	return q, scope, true
}

func (s *server) namespaceEvents(w http.ResponseWriter, r *http.Request) {
	if q, scope, incomplete, ok := s.tenantScope(w, r); ok {
		s.writeEvents(w, r, q, scope, false, incomplete)
	}
}

func (s *server) gatewayEvents(w http.ResponseWriter, r *http.Request) {
	if q, scope, ok := s.platformScope(w, r); ok {
		s.writeEvents(w, r, q, scope, true, nil)
	}
}

func (s *server) namespaceSummary(w http.ResponseWriter, r *http.Request) {
	if q, _, incomplete, ok := s.tenantScope(w, r); ok {
		s.writeSummary(w, r, q, incomplete)
	}
}

func (s *server) namespaceCounts(w http.ResponseWriter, r *http.Request) {
	if !countParams(w, r) {
		return
	}
	if q, _, incomplete, ok := s.tenantScope(w, r); ok {
		s.writeCounts(w, r, q, incomplete)
	}
}

// platformCounts counts every namespace's events: global administrators
// alone, as the platform's traffic view (a cluster-wide list of WAF
// policies).
func (s *server) platformCounts(w http.ResponseWriter, r *http.Request) {
	if !countParams(w, r) {
		return
	}
	if s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: "list"}) != 0 || !s.eventsReady(w, r) {
		return
	}
	q, ok := eventQuery(w, r)
	if !ok {
		return
	}
	if q.Route != "" {
		problem(w, r, http.StatusBadRequest, "route needs a namespace")
		return
	}
	all, err := s.ours(r)
	if err != nil {
		s.cfg.Log.Error(err, "listing", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	var incomplete []string
	for _, g := range all {
		snap := s.cfg.Snapshots.Snapshot(g.Namespace, g.Name)
		if snap == nil {
			incomplete = append(incomplete, incompleteNoSnap)
			continue
		}
		q.Gateways = append(q.Gateways, snap.Gateway)
	}
	slices.Sort(incomplete)
	s.writeCounts(w, r, q, slices.Compact(incomplete))
}

// countParams checks a count request's parameters and range before
// anything is read for it: a request refused for them costs no query.
func countParams(w http.ResponseWriter, r *http.Request) bool {
	for k := range r.URL.Query() {
		if k == "type" || k == "reason" || !slices.Contains(eventParams, k) {
			problem(w, r, http.StatusBadRequest, "unknown query parameter")
			return false
		}
	}
	q, ok := eventQuery(w, r)
	if !ok {
		return false
	}
	if q.Until.Sub(q.Since) > maxCountRange+countSlack {
		problem(w, r, http.StatusBadRequest, "since must be at most 7 days before until")
		return false
	}
	return true
}

// writeCounts answers the events of a query counted by what they came to.
// partial says the counts may be short (see incomplete).
func (s *server) writeCounts(w http.ResponseWriter, r *http.Request, q eventstore.Query, incomplete []string) {
	counts, err := s.cfg.Events.Counts(r.Context(), q)
	if err != nil {
		s.cfg.Log.Error(err, "reading events", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	body := map[string]any{
		"since":   q.Since.UTC().Format(time.RFC3339),
		"until":   q.Until.UTC().Format(time.RFC3339),
		"counts":  counts,
		"partial": len(incomplete) > 0,
	}
	if len(incomplete) > 0 {
		body["incomplete"] = incomplete
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) gatewaySummary(w http.ResponseWriter, r *http.Request) {
	if q, _, ok := s.platformScope(w, r); ok {
		s.writeSummary(w, r, q, nil)
	}
}

func (s *server) writeEvents(w http.ResponseWriter, r *http.Request, q eventstore.Query, scope string, platform bool, incomplete []string) {
	limit, after, query, ok := s.paging(w, r, canonicalEventQuery(scope, r), listEventParams...)
	if !ok {
		return
	}
	q.Limit = limit
	if after != "" {
		micros, id, found := strings.Cut(after, ":")
		m, err1 := strconv.ParseInt(micros, 10, 64)
		n, err2 := strconv.ParseInt(id, 10, 64)
		if !found || err1 != nil || err2 != nil {
			problem(w, r, http.StatusBadRequest, "the continue token is not valid here")
			return
		}
		q.AfterTime, q.AfterID = time.UnixMicro(m), n
	}
	items, err := s.cfg.Events.ListEvents(r.Context(), q)
	if err != nil {
		s.cfg.Log.Error(err, "reading events", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	if items == nil {
		items = []eventstore.Event{}
	}
	body := map[string]any{}
	if len(items) == limit {
		last := items[len(items)-1]
		body["continue"] = s.pages.token(userOf(r), query, strconv.FormatInt(last.Time.UnixMicro(), 10)+":"+strconv.FormatInt(last.ID, 10))
	}
	if !platform {
		// Which gateway it came through is the platform's business.
		for i := range items {
			items[i].Gateway = ""
		}
	}
	body["items"] = items
	if incomplete != nil {
		body["incomplete"] = incomplete
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) writeSummary(w http.ResponseWriter, r *http.Request, q eventstore.Query, incomplete []string) {
	for k := range r.URL.Query() {
		if k == "type" || !slices.Contains(eventParams, k) {
			problem(w, r, http.StatusBadRequest, "unknown query parameter")
			return
		}
	}
	items, err := s.cfg.Events.Summary(r.Context(), q)
	if err != nil {
		s.cfg.Log.Error(err, "reading events", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	if items == nil {
		items = []eventstore.ReasonCount{}
	}
	body := map[string]any{"items": items}
	if incomplete != nil {
		body["incomplete"] = incomplete
	}
	writeJSON(w, http.StatusOK, body)
}

// listNamespaces gives the namespaces whose routes or policies the caller may
// read, each decided by its own check.
func (s *server) listNamespaces(w http.ResponseWriter, r *http.Request) {
	for range r.URL.Query() {
		problem(w, r, http.StatusBadRequest, "unknown query parameter")
		return
	}
	var list corev1.NamespaceList
	if err := s.cfg.Reader.List(r.Context(), &list); err != nil {
		s.cfg.Log.Error(err, "listing", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	names := make([]string, 0, len(list.Items))
	for i := range list.Items {
		names = append(names, list.Items[i].Name)
	}
	slices.Sort(names)
	truncated := len(names) > maxNamespaceChecks
	if truncated {
		names = names[:maxNamespaceChecks]
	}
	items := []string{}
	for _, ns := range names {
		for _, a := range []Attributes{
			{Group: gatewayGroup, Resource: "httproutes", Verb: "list", Namespace: ns},
			{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: "list", Namespace: ns},
		} {
			ok, err := s.cfg.Authz.Allowed(r.Context(), userOf(r), a)
			if err != nil {
				s.unanswered(w, r, err)
				return
			}
			if ok {
				items = append(items, ns)
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "truncated": truncated})
}
