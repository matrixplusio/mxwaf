package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/sitelocation"

	appsv1 "k8s.io/api/apps/v1"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// Snapshots gives the snapshot in effect for a Gateway, or nil.
type Snapshots interface {
	Snapshot(namespace, name string) *snapshot.Snapshot
}

// KubeSnapshots are the reconciler's.
type KubeSnapshots struct{ Store *snapshot.Store }

func (k KubeSnapshots) Snapshot(namespace, name string) *snapshot.Snapshot {
	return k.Store.Get(controller.SnapshotKey(namespace, name))
}

const (
	gatewayGroup = "gateway.networking.k8s.io"
	// maxNamespaceChecks bounds the per-namespace checks of a Gateway list
	// for a caller who may not list Gateways cluster-wide.
	maxNamespaceChecks = 100
)

type listenerView struct {
	Name     string `json:"name"`
	Port     int32  `json:"port"`
	Protocol string `json:"protocol"`
	Hostname string `json:"hostname,omitempty"`
	// Served is from the Gateway's status when it is of the current
	// generation (accepted, and not refused for programming); before the
	// status catches up, by protocol and TLS mode, as the conversion goes.
	Served bool `json:"served"`
	// Programmed is the listener's Programmed condition, left out while the
	// status is of an older generation or has no entry for it.
	Programmed *bool `json:"programmed,omitempty"`
	// TLSMode is Terminate or Passthrough, for HTTPS and TLS listeners.
	TLSMode string `json:"tlsMode,omitempty"`
	// ClientValidation is the client certificate check of an HTTPS
	// listener's port (Gateway spec.tls.frontend), as written: the CA
	// ConfigMaps by name only.
	ClientValidation *clientValidationView `json:"clientValidation,omitempty"`
	// Certificates are the names of the Secrets a terminating listener
	// serves, as its spec names them (namespace/name from another
	// namespace); their contents are never read here.
	Certificates []string `json:"certificates,omitempty"`
	// CertificateExpiry is when each of them expires, in a single
	// Gateway's view; never a key.
	CertificateExpiry []certificateView `json:"certificateExpiry,omitempty"`
	// RoutesFrom is the listener's allowedRoutes.namespaces.from: Same,
	// All or Selector. The wizard offers a listener only where its route
	// can attach.
	RoutesFrom string `json:"routesFrom"`
}

type clientValidationView struct {
	Mode           string   `json:"mode"`
	CACertificates []string `json:"caCertificates"`
}

type gatewayView struct {
	Metadata       objectMeta      `json:"metadata"`
	Listeners      []listenerView  `json:"listeners"`
	Conditions     []conditionView `json:"conditions,omitempty"`
	ConfigVersion  string          `json:"configVersion,omitempty"`
	TrustedProxies []string        `json:"trustedProxies,omitempty"`
	// CertificatesMeasured is when the certificates' expiry shown was read;
	// CertificatesStale says a read since failed (single Gateway view).
	CertificatesMeasured time.Time `json:"certificatesMeasured,omitzero"`
	CertificatesStale    bool      `json:"certificatesStale,omitempty"`
	// TrustedProxiesFrom is gateway (its annotation, which may trust none),
	// platform (the installation's defaults) or absent (none trusted).
	TrustedProxiesFrom string `json:"trustedProxiesFrom,omitempty"`
	// Proxies are the replicas of the proxy Deployment this control plane made
	// for the Gateway, asked for and ready; absent when it made none (another
	// installation's, file mode) or it could not be read.
	Proxies *proxyCount `json:"proxies,omitempty"`
	// PageLookLeftOut: the Gateway serves the module's default pages, the
	// installation's look not fitting its configuration. From its condition
	// controller.ConditionPageLook, by type and reason alone.
	PageLookLeftOut bool `json:"pageLookLeftOut,omitempty"`
	// Location is where the Gateway's sites are, for the dashboard.
	Location *sitelocation.Location `json:"location,omitempty"`
}

type proxyCount struct {
	Desired int32 `json:"desired"`
	Ready   int32 `json:"ready"`
}

// proxyCounts reads the proxy Deployments this control plane made, by the
// Gateway each serves. Nothing on a failure: the count is a convenience.
func (s *server) proxyCounts(r *http.Request) map[string]proxyCount {
	if !s.cfg.ProvisionsProxies || s.cfg.OwnNamespace == "" {
		return nil
	}
	var list appsv1.DeploymentList
	if err := s.cfg.Reader.List(r.Context(), &list, client.InNamespace(s.cfg.OwnNamespace), client.MatchingLabels{provision.LabelManagedBy: provision.ManagedBy}); err != nil {
		return nil
	}
	out := map[string]proxyCount{}
	for _, d := range list.Items {
		ref := d.Annotations[provision.AnnotationGatewayRef]
		if ref == "" {
			continue
		}
		c := proxyCount{Ready: d.Status.ReadyReplicas}
		if d.Spec.Replicas != nil {
			c.Desired = *d.Spec.Replicas
		}
		out[ref] = c
	}
	return out
}

func (v *gatewayView) withProxies(counts map[string]proxyCount) {
	if c, ok := counts[v.Metadata.Namespace+"/"+v.Metadata.Name]; ok {
		v.Proxies = &c
	}
}

func conditions(cs []metav1.Condition) []conditionView {
	var out []conditionView
	for _, c := range cs {
		msg := c.Message
		if len(msg) > 1024 {
			msg = msg[:1024]
		}
		out = append(out, conditionView{Type: c.Type, Status: string(c.Status), Reason: c.Reason, Message: msg})
	}
	return out
}

func (s *server) gatewayView(gw *gatewayv1.Gateway) gatewayView {
	v := gatewayView{Metadata: view(gw.ObjectMeta, nil, nil).Metadata, Conditions: conditions(gw.Status.Conditions)}
	if c := meta.FindStatusCondition(gw.Status.Conditions, controller.ConditionPageLook); c != nil && c.Status == metav1.ConditionFalse && c.Reason == controller.ReasonPageLookLeftOut {
		v.PageLookLeftOut = true
	}
	for _, l := range gw.Spec.Listeners {
		lv := listenerView{Name: string(l.Name), Port: int32(l.Port), Protocol: string(l.Protocol)}
		if l.Hostname != nil {
			lv.Hostname = string(*l.Hostname)
		}
		mode := ""
		if l.Protocol == gatewayv1.HTTPSProtocolType || l.Protocol == gatewayv1.TLSProtocolType {
			mode = string(gatewayv1.TLSModeTerminate)
			if l.TLS != nil && l.TLS.Mode != nil {
				mode = string(*l.TLS.Mode)
			}
			lv.TLSMode = mode
		}
		lv.Served, lv.Programmed = listenerServed(gw, l, mode)
		if l.Protocol == gatewayv1.HTTPSProtocolType {
			lv.ClientValidation = clientValidationOf(gw, l.Port)
		}
		if l.TLS != nil && mode == string(gatewayv1.TLSModeTerminate) {
			for _, c := range l.TLS.CertificateRefs {
				name := string(c.Name)
				if c.Namespace != nil && string(*c.Namespace) != gw.Namespace {
					name = string(*c.Namespace) + "/" + name
				}
				lv.Certificates = append(lv.Certificates, name)
			}
		}
		// The API server's default, when the Gateway does not say.
		lv.RoutesFrom = string(gatewayv1.NamespacesFromSame)
		if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil && l.AllowedRoutes.Namespaces.From != nil {
			lv.RoutesFrom = string(*l.AllowedRoutes.Namespaces.From)
		}
		v.Listeners = append(v.Listeners, lv)
	}
	if s.cfg.Snapshots != nil {
		if snap := s.cfg.Snapshots.Snapshot(gw.Namespace, gw.Name); snap != nil {
			v.ConfigVersion = snap.Version
			for _, p := range snap.TrustedProxies {
				v.TrustedProxies = append(v.TrustedProxies, p.String())
			}
			v.TrustedProxiesFrom = snap.TrustedProxiesFrom
			v.Location = snap.Location
		}
	}
	return v
}

// listenerServed says whether a listener is served, and its Programmed
// condition, from the Gateway's status when that is of the current
// generation. Until then it goes by what the conversion serves: HTTP and
// HTTPS, TCP, and TLS in Passthrough mode.
func listenerServed(gw *gatewayv1.Gateway, l gatewayv1.Listener, tlsMode string) (bool, *bool) {
	i := slices.IndexFunc(gw.Status.Listeners, func(st gatewayv1.ListenerStatus) bool { return st.Name == l.Name })
	if i >= 0 {
		conds := gw.Status.Listeners[i].Conditions
		acc := meta.FindStatusCondition(conds, string(gatewayv1.ListenerConditionAccepted))
		prog := meta.FindStatusCondition(conds, string(gatewayv1.ListenerConditionProgrammed))
		if acc != nil && prog != nil && acc.ObservedGeneration == gw.Generation && prog.ObservedGeneration == gw.Generation {
			programmed := prog.Status == metav1.ConditionTrue
			// Pending is served but not yet in effect; Invalid is not served.
			served := acc.Status == metav1.ConditionTrue && (programmed || prog.Reason != string(gatewayv1.ListenerReasonInvalid))
			return served, &programmed
		}
	}
	switch l.Protocol {
	case gatewayv1.HTTPProtocolType, gatewayv1.HTTPSProtocolType, gatewayv1.TCPProtocolType:
		return true, nil
	case gatewayv1.TLSProtocolType:
		return tlsMode == string(gatewayv1.TLSModePassthrough), nil
	}
	return false, nil
}

// clientValidationOf is the client certificate check spec.tls.frontend asks
// of a port: its perPort entry, or the default; nil when none.
func clientValidationOf(gw *gatewayv1.Gateway, port gatewayv1.PortNumber) *clientValidationView {
	if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
		return nil
	}
	f := gw.Spec.TLS.Frontend
	v := f.Default.Validation
	for _, pp := range f.PerPort {
		if pp.Port == port {
			v = pp.TLS.Validation
			break
		}
	}
	if v == nil {
		return nil
	}
	out := &clientValidationView{Mode: string(v.Mode), CACertificates: []string{}}
	if out.Mode == "" {
		out.Mode = string(gatewayv1.AllowValidOnly)
	}
	for _, ref := range v.CACertificateRefs {
		name := string(ref.Name)
		if ref.Namespace != nil && *ref.Namespace != "" && string(*ref.Namespace) != gw.Namespace {
			name = string(*ref.Namespace) + "/" + name
		}
		out.CACertificates = append(out.CACertificates, name)
	}
	return out
}

// ours are the Gateways of classes this control plane serves.
func (s *server) ours(r *http.Request) ([]gatewayv1.Gateway, error) {
	var classes gatewayv1.GatewayClassList
	if err := s.cfg.Reader.List(r.Context(), &classes); err != nil {
		return nil, err
	}
	served := map[string]bool{}
	for _, c := range classes.Items {
		if string(c.Spec.ControllerName) == controller.ControllerName {
			served[c.Name] = true
		}
	}
	var gws gatewayv1.GatewayList
	if err := s.cfg.Reader.List(r.Context(), &gws); err != nil {
		return nil, err
	}
	var out []gatewayv1.Gateway
	for _, g := range gws.Items {
		if served[string(g.Spec.GatewayClassName)] {
			out = append(out, g)
		}
	}
	// Sorted by the key pages continue from, not by (namespace, name):
	// "a-b/y" sorts before "a/x" as a string but after it as a pair, and
	// paging by one order through the other would skip Gateways.
	slices.SortFunc(out, func(a, b gatewayv1.Gateway) int { return strings.Compare(gatewayKey(a), gatewayKey(b)) })
	return out, nil
}

func gatewayKey(g gatewayv1.Gateway) string { return g.Namespace + "/" + g.Name }

// listGateways lists the Gateways the caller may read. A caller who may not
// list them cluster-wide is checked per namespace that has Gateways, up to
// a bound; beyond it the answer is 503 rather than a list with gaps.
func (s *server) listGateways(w http.ResponseWriter, r *http.Request) {
	limit, after, query, ok := s.paging(w, r, "gateways")
	if !ok {
		return
	}
	all, err := s.ours(r)
	if err != nil {
		s.cfg.Log.Error(err, "listing", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	visible := all
	clusterWide, err := s.cfg.Authz.Allowed(r.Context(), userOf(r), Attributes{Group: gatewayGroup, Resource: "gateways", Verb: "list"})
	if err != nil {
		s.unanswered(w, r, err)
		return
	}
	if !clusterWide {
		allowed := map[string]bool{}
		visible = nil
		for _, g := range all {
			ok, seen := allowed[g.Namespace]
			if !seen {
				if len(allowed) >= maxNamespaceChecks {
					problem(w, r, http.StatusServiceUnavailable, "too many namespaces to check one by one; this needs the permission to list gateways cluster-wide")
					return
				}
				ok, err = s.cfg.Authz.Allowed(r.Context(), userOf(r), Attributes{Group: gatewayGroup, Resource: "gateways", Verb: "get", Namespace: g.Namespace})
				if err != nil {
					s.unanswered(w, r, err)
					return
				}
				allowed[g.Namespace] = ok
			}
			if ok {
				visible = append(visible, g)
			}
		}
	}
	key := gatewayKey
	start := 0
	for start < len(visible) && after != "" && key(visible[start]) <= after {
		start++
	}
	visible = visible[start:]
	items := []gatewayView{}
	counts := s.proxyCounts(r)
	for i := 0; i < len(visible) && i < limit; i++ {
		v := s.gatewayView(&visible[i])
		v.withProxies(counts)
		items = append(items, v)
	}
	body := map[string]any{"items": items}
	if len(visible) > limit {
		body["continue"] = s.pages.token(userOf(r), query, key(visible[limit-1]))
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) getGateway(w http.ResponseWriter, r *http.Request) {
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "gateways", Verb: "get", Namespace: ns, Name: name}) != 0 {
		return
	}
	gw, ok := s.servedGatewayObject(w, r, ns, name)
	if !ok {
		return
	}
	v := s.gatewayView(gw)
	v.withProxies(s.proxyCounts(r))
	if s.cfg.Certificates != nil && slices.ContainsFunc(v.Listeners, func(l listenerView) bool { return len(l.Certificates) > 0 }) {
		ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
		defer cancel()
		now := time.Now()
		if l, err := s.cfg.Certificates.List(ctx, now); err == nil {
			// Only what this Gateway may use, as the list counts it: its
			// spec's names are never matched against others' (review 2 H-A).
			list := l.ForGateway(gw.Namespace + "/" + gw.Name)
			v.CertificatesMeasured, v.CertificatesStale = l.At, l.Stale
			warn, critical := s.certDays(ctx)
			left := maxListenerCertificates
			for i := range v.Listeners {
				var full []string
				for _, c := range v.Listeners[i].Certificates {
					if !strings.Contains(c, "/") {
						c = gw.Namespace + "/" + c
					}
					full = append(full, c)
				}
				v.Listeners[i].CertificateExpiry = listenerCertificates(list, full, now, warn, critical, &left)
			}
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// unanswered answers 503 for a review that did not come back, asking to
// retry when the reason is only that too many are under way.
func (s *server) unanswered(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrBusy) {
		w.Header().Set("Retry-After", "1")
	} else {
		s.cfg.Log.Error(err, "authorising", "request", requestID(r))
	}
	problem(w, r, http.StatusServiceUnavailable, "")
}

// servedGatewayObject reads a Gateway of a class this control plane
// serves, answering 404 or 503 itself otherwise.
func (s *server) servedGatewayObject(w http.ResponseWriter, r *http.Request, ns, name string) (*gatewayv1.Gateway, bool) {
	served, err := s.servedGateway(r, ns, name)
	if err != nil {
		s.cfg.Log.Error(err, "reading", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return nil, false
	}
	if !served {
		problem(w, r, http.StatusNotFound, "")
		return nil, false
	}
	var gw gatewayv1.Gateway
	if err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &gw); err != nil {
		problem(w, r, http.StatusServiceUnavailable, "")
		return nil, false
	}
	return &gw, true
}

// paging reads limit and continue, checked against the query they belong
// to; it answers 400 itself.
func (s *server) paging(w http.ResponseWriter, r *http.Request, query string, otherParams ...string) (limit int, after, fullQuery string, ok bool) {
	q := r.URL.Query()
	for k := range q {
		if k != "limit" && k != "continue" && !slices.Contains(otherParams, k) {
			problem(w, r, http.StatusBadRequest, "unknown query parameter")
			return 0, "", "", false
		}
	}
	limit = defaultLimit
	if v := q["limit"]; len(v) > 0 {
		n, err := strconv.Atoi(v[0])
		if len(v) > 1 || err != nil || n < 1 || n > maxLimit {
			problem(w, r, http.StatusBadRequest, "limit is a number from 1 to 500")
			return 0, "", "", false
		}
		limit = n
	}
	fullQuery = query + "\x00" + strconv.Itoa(limit)
	if v := q["continue"]; len(v) > 0 {
		a, valid := s.pages.after(v[0], userOf(r), fullQuery)
		if len(v) > 1 || !valid {
			problem(w, r, http.StatusBadRequest, "the continue token is not valid here")
			return 0, "", "", false
		}
		after = a
	}
	return limit, after, fullQuery, true
}

// refView is an object reference as the contract spells it.
type refView struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func refOf(r policy.ObjectRef) refView { return refView{Namespace: r.Namespace, Name: r.Name} }

type routeGatewayView struct {
	Gateway  refView `json:"gateway"`
	Accepted bool    `json:"accepted"`
	// Served is false when this replica has no configuration for the
	// Gateway yet (or none was ever built): the counts are then unknown,
	// left out rather than given as 0.
	Served           bool `json:"served"`
	UnavailableRules *int `json:"unavailableRules,omitempty"`
	DegradedRules    *int `json:"degradedRules,omitempty"`
	UninspectedRules *int `json:"uninspectedRules,omitempty"`
	// SectionNames are the listeners the route names on the Gateway; left
	// out when an entry names none, attaching it to every listener it fits.
	SectionNames []string `json:"sectionNames,omitempty"`
	// WAFModes are the modes in effect over the route's inspected rules,
	// once each; present exactly when served and the kind is inspected.
	WAFModes []string `json:"wafModes,omitempty"`
}

type routeSummary struct {
	// Kind is left out for an HTTPRoute.
	Kind      string             `json:"kind,omitempty"`
	Metadata  objectMeta         `json:"metadata"`
	Hostnames []string           `json:"hostnames,omitempty"`
	Gateways  []routeGatewayView `json:"gateways"`
}

// parent is one Gateway of this control plane a route is attached to,
// from its status. A route attached to several listeners of a Gateway has
// one entry per listener there; they are one Gateway here, accepted only
// when every entry is.
type parent struct {
	gateway  policy.ObjectRef
	accepted bool
	message  string
	// sections are the listeners named; whole: some entry names none.
	sections []string
	whole    bool
}

func parents(rt *gatewayv1.HTTPRoute) []parent {
	return routeParents(rt.Namespace, rt.Status.Parents)
}

// routeParents are the Gateways of this control plane a route of any kind
// is attached to, from its status entries.
func routeParents(namespace string, ps []gatewayv1.RouteParentStatus) []parent {
	var out []parent
	index := map[policy.ObjectRef]int{}
	for _, p := range ps {
		if string(p.ControllerName) != controller.ControllerName {
			continue
		}
		if p.ParentRef.Kind != nil && *p.ParentRef.Kind != "Gateway" {
			continue
		}
		ns := namespace
		if p.ParentRef.Namespace != nil {
			ns = string(*p.ParentRef.Namespace)
		}
		gw := policy.ObjectRef{Namespace: ns, Name: string(p.ParentRef.Name)}
		acc, msg := accepted(p)
		i, ok := index[gw]
		if ok {
			out[i].accepted = out[i].accepted && acc
			if msg != "" && out[i].message != msg {
				out[i].message = strings.TrimPrefix(out[i].message+"; "+msg, "; ")
			}
		} else {
			i = len(out)
			index[gw] = i
			out = append(out, parent{gateway: gw, accepted: acc, message: msg})
		}
		if p.ParentRef.SectionName == nil || *p.ParentRef.SectionName == "" {
			out[i].whole = true
		} else if name := string(*p.ParentRef.SectionName); !slices.Contains(out[i].sections, name) {
			out[i].sections = append(out[i].sections, name)
		}
	}
	for i := range out {
		if out[i].whole {
			out[i].sections = nil
		}
		slices.Sort(out[i].sections)
	}
	return out
}

func accepted(p gatewayv1.RouteParentStatus) (bool, string) {
	for _, c := range p.Conditions {
		if c.Type == string(gatewayv1.RouteConditionAccepted) {
			return c.Status == metav1.ConditionTrue, c.Message
		}
	}
	return false, ""
}

func (s *server) snapshotOf(gw policy.ObjectRef) *snapshot.Snapshot {
	if s.cfg.Snapshots == nil {
		return nil
	}
	return s.cfg.Snapshots.Snapshot(gw.Namespace, gw.Name)
}

// attached says whether a snapshot was built with the owner attached: a
// route the status calls accepted may not be in this replica's snapshot
// yet (just attached, or the last build failed), and then it is unknown
// here, not a route without rules.
func attached(snap *snapshot.Snapshot, owner policy.ObjectRef) bool {
	return slices.ContainsFunc(snap.Attachments, func(a policy.Attachment) bool { return a.Route == owner })
}

// rulesOf are the generated rules of a route in a Gateway's snapshot, by
// name, or false when the snapshot does not tell.
func (s *server) rulesOf(gw policy.ObjectRef, owner policy.ObjectRef) ([]namedRule, bool) {
	snap := s.snapshotOf(gw)
	if snap == nil || !attached(snap, owner) {
		return nil, false
	}
	var out []namedRule
	for name, rt := range snap.Routes {
		if rt.Owner == owner {
			out = append(out, namedRule{name, rt, snap})
		}
	}
	slices.SortFunc(out, func(a, b namedRule) int { return strings.Compare(a.name, b.name) })
	return out, true
}

// stateCounts are, per Gateway, the unavailable and degraded rules of
// each owner, worked out once per request rather than once per route; nil
// for a Gateway without a snapshot.
type stateCounts map[policy.ObjectRef]map[policy.ObjectRef]ownerState

// ownerState is what an owner's rules on one Gateway come to: the
// unavailable, degraded and uninspected rules, and the WAF modes of the
// others, once each.
type ownerState struct {
	n     [3]int
	modes []string
}

func (c stateCounts) of(s *server, gw policy.ObjectRef) map[policy.ObjectRef]ownerState {
	if m, ok := c[gw]; ok {
		return m
	}
	var m map[policy.ObjectRef]ownerState
	if snap := s.snapshotOf(gw); snap != nil {
		m = map[policy.ObjectRef]ownerState{}
		// Every attached owner has an entry, so that one missing means
		// unknown rather than zero.
		for _, a := range snap.Attachments {
			m[a.Route] = ownerState{}
		}
		for _, rt := range snap.Routes {
			st := m[rt.Owner]
			switch rt.State {
			case snapshot.Unavailable:
				st.n[0]++
			case snapshot.Degraded:
				st.n[1]++
			case snapshot.Uninspected:
				st.n[2]++
			}
			if rt.State != snapshot.Unavailable && rt.State != snapshot.Uninspected {
				if mode := cap1(rt.Spec.Mode.String()); !slices.Contains(st.modes, mode) {
					st.modes = append(st.modes, mode)
					slices.Sort(st.modes)
				}
			}
			m[rt.Owner] = st
		}
	}
	c[gw] = m
	return m
}

// gatewayEntry is a route's entry for one Gateway, with the counts when the
// snapshot tells; inspected kinds also give their WAF modes.
func (c stateCounts) gatewayEntry(s *server, p parent, owner policy.ObjectRef, inspected bool) routeGatewayView {
	gv := routeGatewayView{Gateway: refOf(p.gateway), Accepted: p.accepted, SectionNames: p.sections}
	if st, ok := c.of(s, p.gateway)[owner]; ok {
		n := st.n
		gv.Served, gv.UnavailableRules, gv.DegradedRules, gv.UninspectedRules = true, &n[0], &n[1], &n[2]
		if inspected {
			gv.WAFModes = append([]string{}, st.modes...)
		}
	}
	return gv
}

type namedRule struct {
	name  string
	route snapshot.Route
	snap  *snapshot.Snapshot
}

func (s *server) listRoutes(w http.ResponseWriter, r *http.Request) {
	ns, _, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "list", Namespace: ns}) != 0 {
		return
	}
	limit, after, query, ok := s.paging(w, r, "httproutes\x00"+ns)
	if !ok {
		return
	}
	var list gatewayv1.HTTPRouteList
	if err := s.cfg.Reader.List(r.Context(), &list, client.InNamespace(ns)); err != nil {
		s.cfg.Log.Error(err, "listing", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	routes := list.Items
	slices.SortFunc(routes, func(a, b gatewayv1.HTTPRoute) int { return strings.Compare(a.Name, b.Name) })
	start := 0
	for start < len(routes) && after != "" && routes[start].Name <= after {
		start++
	}
	routes = routes[start:]
	counts := stateCounts{}
	items := []routeSummary{}
	for i := 0; i < len(routes) && i < limit; i++ {
		rt := &routes[i]
		sum := routeSummary{Metadata: view(rt.ObjectMeta, nil, nil).Metadata, Gateways: []routeGatewayView{}}
		for _, h := range rt.Spec.Hostnames {
			sum.Hostnames = append(sum.Hostnames, string(h))
		}
		owner := policy.ObjectRef{Namespace: rt.Namespace, Name: rt.Name}
		for _, p := range parents(rt) {
			sum.Gateways = append(sum.Gateways, counts.gatewayEntry(s, p, owner, true))
		}
		items = append(items, sum)
	}
	body := map[string]any{"items": items}
	if len(routes) > limit {
		body["continue"] = s.pages.token(userOf(r), query, routes[limit-1].Name)
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) getRoute(w http.ResponseWriter, r *http.Request) {
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	if s.authorize(w, r, Attributes{Group: gatewayGroup, Resource: "httproutes", Verb: "get", Namespace: ns, Name: name}) != 0 {
		return
	}
	var rt gatewayv1.HTTPRoute
	if err := s.cfg.Reader.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &rt); err != nil {
		if apierrors.IsNotFound(err) {
			problem(w, r, http.StatusNotFound, "")
			return
		}
		s.cfg.Log.Error(err, "reading", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	m := newMasker(s, r)
	out := map[string]any{"metadata": view(rt.ObjectMeta, nil, nil).Metadata}
	var hosts []string
	for _, h := range rt.Spec.Hostnames {
		hosts = append(hosts, string(h))
	}
	if hosts != nil {
		out["hostnames"] = hosts
	}
	owner := policy.ObjectRef{Namespace: rt.Namespace, Name: rt.Name}
	atts := []map[string]any{}
	for _, p := range parents(&rt) {
		att := map[string]any{"gateway": refOf(p.gateway), "accepted": p.accepted, "message": clipMessage(p.message)}
		if p.sections != nil {
			att["sectionNames"] = p.sections
		}
		named, served := s.rulesOf(p.gateway, owner)
		att["served"] = served
		if served {
			rules := []map[string]any{}
			for _, rule := range named {
				rules = append(rules, m.rule(rule))
				if m.bytes > maxViewBytes {
					break
				}
			}
			att["rules"] = rules
		}
		if m.failed {
			s.unanswered(w, r, m.err)
			return
		}
		atts = append(atts, att)
	}
	out["attachments"] = atts
	spec := raw(routeSpec(&rt))
	out["spec"] = spec
	m.bytes += len(spec)
	ed := s.routeEditable(&rt)
	out["edit"] = ed
	m.bytes += len(raw(ed))
	if m.bytes > maxViewBytes {
		problem(w, r, http.StatusServiceUnavailable, fmt.Sprintf("the view would be larger than %d MiB", maxViewBytes>>20))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// maxViewBytes bounds one route view. Rules of an owner share what was
// worked out for it, but each is written out in full; past this the view
// is refused rather than built without bound in the process that also
// serves the proxies.
const maxViewBytes = 8 << 20

func clipMessage(m string) string {
	if len(m) > 1024 {
		return m[:1024]
	}
	return m
}

// masker shows of each rule's effective settings what the caller may see.
// A contributing policy the caller may not get is named by its namespace
// only, its lists are left out, and that something was left out is said.
// Masking is not a confidentiality boundary (management-api.md, section 3):
// numeric and enumerated settings are given as they are.
type masker struct {
	s       *server
	r       *http.Request
	visible map[string]bool
	shared  map[ownerKey]shared
	reviews int
	// bytes counts what the view will write, so that one too large is
	// refused before it is written out in full.
	bytes  int
	failed bool
	err    error
}

// maxViewReviews bounds the reviews one route view makes, one per
// contributing policy: past it the view is refused rather than let one
// request hold the review slots every caller shares.
const maxViewReviews = 64

var errTooManyPolicies = errors.New("too many contributing policies to check")

func newMasker(s *server, r *http.Request) *masker {
	return &masker{s: s, r: r, visible: map[string]bool{}, shared: map[ownerKey]shared{}}
}

func (m *masker) may(resource string, ref policy.ObjectRef) bool {
	key := resource + "\x00" + ref.Namespace + "\x00" + ref.Name
	if v, ok := m.visible[key]; ok {
		return v
	}
	if m.failed {
		return false
	}
	if m.reviews++; m.reviews > maxViewReviews {
		m.failed, m.err = true, errTooManyPolicies
		return false
	}
	ok, err := m.s.cfg.Authz.Allowed(m.r.Context(), userOf(m.r), Attributes{Group: v1alpha1.GroupVersion.Group, Resource: resource, Verb: "get", Namespace: ref.Namespace, Name: ref.Name})
	if err != nil {
		// Unanswered: the whole view fails rather than show more or less
		// than the caller may see.
		m.failed, m.err = true, err
		return false
	}
	m.visible[key] = ok
	return ok
}

// masked names a policy for the view: whole when the caller may read it,
// by namespace otherwise.
func (m *masker) masked(resource, origin string) string {
	ns, name, ok := strings.Cut(origin, "/")
	if !ok {
		// Not a policy name: nothing to check it against, so nothing shown.
		return "masked"
	}
	if m.may(resource, policy.ObjectRef{Namespace: ns, Name: name}) {
		return origin
	}
	return ns
}

// ownerKey identifies what the rules of one owner on one Gateway share:
// they are generated from the same merged policies.
type ownerKey struct {
	snap  *snapshot.Snapshot
	owner policy.ObjectRef
}

// shared are the parts of a rule's view its owner's other rules have too,
// worked out once: a route with hundreds of rules would otherwise mask and
// build the same lists hundreds of times.
type shared struct {
	waf, access, origins, relaxations json.RawMessage
}

func (sh shared) size(withSettings bool) int {
	n := len(sh.origins) + len(sh.relaxations)
	if withSettings {
		n += len(sh.waf) + len(sh.access)
	}
	return n
}

func (m *masker) rule(nr namedRule) map[string]any {
	rt := nr.route
	reasons := rt.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	out := map[string]any{"name": nr.name, "state": rt.State.String(), "reasons": reasons}
	k := ownerKey{nr.snap, rt.Owner}
	sh, ok := m.shared[k]
	if !ok {
		sh = m.share(nr)
		m.shared[k] = sh
	}
	if len(rt.Notes) > 0 {
		out["notes"] = rt.Notes
		for _, x := range rt.Notes {
			m.bytes += len(x) + 8
		}
	}
	// Always there: absent would read as accepted. Replicas do not share what
	// proxies say, so it is one's view.
	out["notAcceptedByProxies"], out["notAcceptedByProxiesSeenFrom"] = "unknown", "this control plane replica"
	if m.s.cfg.Acceptance != nil {
		out["notAcceptedByProxies"] = m.s.cfg.Acceptance(nr.snap.Gateway)
	}
	withSettings := rt.State != snapshot.Unavailable
	if withSettings {
		out["access"] = sh.access
		// An uninspected route has no WAF settings in effect, whatever the
		// policies say.
		if rt.State != snapshot.Uninspected {
			out["waf"] = sh.waf
		}
	}
	out["origins"], out["relaxations"] = sh.origins, sh.relaxations
	m.bytes += sh.size(withSettings) + len(nr.name) + 64
	for _, x := range reasons {
		m.bytes += len(x) + 8
	}
	return out
}

func raw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func (m *masker) share(nr namedRule) shared {
	rt := nr.route
	sh := shared{waf: raw(m.effectiveWAF(rt, nr.snap)), access: raw(m.effectiveAccess(rt, nr.snap))}
	origins := map[string]string{}
	for field, origin := range rt.Origins {
		// The installation's defaults are no namespace's policy, and every
		// reader may know a field comes from them.
		if origin == policy.OriginPlatform {
			origins[field] = origin
			continue
		}
		origins[field] = m.masked("wafpolicies", origin)
	}
	for field, origin := range rt.AccessOrigins {
		origins["access."+field] = m.masked("accesspolicies", origin)
	}
	sh.origins = raw(origins)
	relax := []map[string]string{}
	for _, list := range []struct {
		resource     string
		items        []policy.Relaxation
		contributors []policy.ObjectRef
	}{{"wafpolicies", rt.Relaxations, rt.Contributors}, {"accesspolicies", rt.AccessRelaxations, rt.AccessContributors}} {
		for _, x := range list.items {
			against, from, to := x.Against, x.From, x.To
			if against != policy.AgainstDefaults {
				if shown := m.masked(list.resource, against); shown != against {
					against, from = shown, "masked"
				}
			}
			// A list relaxation spells out what every layer added, the
			// Gateway owner's too: shown only when the caller may read
			// every policy it was merged from.
			if listRelaxation(x) && !m.mayAll(list.resource, list.contributors) {
				to = "masked"
				if x.Field == "allow" {
					from = "masked"
				} else if head, _, ok := strings.Cut(x.To, " except "); ok {
					to = head + " except (masked)"
				}
			}
			// The definition put in place names the platform's ConfigMap, as
			// the one replaced does.
			if origin := rt.Origins["definition"]; x.Field == "definition" && (!strings.Contains(origin, "/") || m.masked("wafpolicies", origin) != origin) {
				to = "masked"
			}
			// So do the behaviour settings put in place: thresholds, the login
			// path and the exempt networks are shown only to those who may read
			// the policy that set them, as in the effective view.
			if origin := rt.Origins["behavior"]; list.resource == "wafpolicies" && strings.HasPrefix(x.Field, "behavior") && (!strings.Contains(origin, "/") || m.masked("wafpolicies", origin) != origin) {
				to = "masked"
			}
			relax = append(relax, map[string]string{"field": x.Field, "from": from, "to": to, "against": against})
		}
	}
	sh.relaxations = raw(relax)
	return sh
}

// listRelaxation is one whose values list rule ids, targets, classes or
// addresses rather than give a setting.
func listRelaxation(x policy.Relaxation) bool {
	switch x.Field {
	case "excludedRules", "excludedTargets", "excludedSemantic", "allow":
		return true
	case "semantic":
		return strings.Contains(x.To, " except ")
	}
	return false
}

func (m *masker) mayAll(resource string, refs []policy.ObjectRef) bool {
	for _, ref := range refs {
		if !m.may(resource, ref) {
			return false
		}
	}
	return true
}

func (m *masker) effectiveWAF(rt snapshot.Route, snap *snapshot.Snapshot) map[string]any {
	sp := rt.Spec
	out := map[string]any{
		"mode": cap1(sp.Mode.String()), "level": cap1(sp.Level.String()), "onEngineError": cap1(sp.OnEngineError.String()),
		"maxBodyBytes": sp.MaxBodyBytes, "inspectBodyBytes": sp.InspectBodyBytes,
		"overInspectLimit": overLimitName(sp.OverInspectLimit), "semantic": cap1(sp.Semantic.String()),
		"unparsedBody": cap1(sp.UnparsedBody.String()), "malformedBody": cap1(sp.MalformedBody.String()),
		"ambiguousContentType": cap1(sp.AmbiguousContentType.String()), "tooManyArguments": cap1(sp.TooManyArguments.String()),
		"encodedBody": cap1(sp.EncodedBody.String()), "rawScan": cap1(sp.RawScan.String()),
	}
	rules := []int64{}
	targets := []map[string]any{}
	semantic := []map[string]string{}
	seenRule := map[int64]bool{}
	seenTarget := map[string]bool{}
	seenSem := map[string]bool{}
	elsewhere := false
	for _, ref := range rt.Contributors {
		spec, ok := snap.WAFPolicies[ref]
		if !ok {
			// What it contributed is unknown here: said to come from
			// elsewhere rather than left out unmentioned.
			elsewhere = true
			continue
		}
		has := len(spec.ExcludedRules) > 0 || len(spec.ExcludedTargets) > 0 || len(spec.ExcludedSemantic) > 0
		if !m.may("wafpolicies", ref) {
			elsewhere = elsewhere || has
			continue
		}
		for _, id := range spec.ExcludedRules {
			if !seenRule[id] {
				seenRule[id] = true
				rules = append(rules, id)
			}
		}
		for _, t := range spec.ExcludedTargets {
			k := strconv.FormatInt(t.Rule, 10) + " " + strings.ToLower(t.Target)
			if !seenTarget[k] {
				seenTarget[k] = true
				targets = append(targets, map[string]any{"rule": t.Rule, "target": t.Target})
			}
		}
		for _, e := range spec.ExcludedSemantic {
			k := e.Kind + " " + strings.ToLower(e.Target)
			if !seenSem[k] {
				seenSem[k] = true
				semantic = append(semantic, map[string]string{"kind": e.Kind, "target": e.Target})
			}
		}
	}
	slices.Sort(rules)
	out["excludedRules"], out["excludedTargets"], out["excludedSemantic"], out["excludedElsewhere"] = rules, targets, semantic, elsewhere
	// The context layer's modes are given as they are, like the other
	// settings; the definition is named only when the policy that set it
	// may be read: its ConfigMap's name says something of the platform.
	ctx := map[string]any{"mode": cap1(sp.Context.String()), "unknownParameters": cap1(sp.UnknownParameters.String()), "onFailure": cap1(sp.ContextOnFailure.String())}
	if d := sp.Definition; d != nil {
		origin := rt.Origins["definition"]
		if origin != "" && strings.Contains(origin, "/") && m.masked("wafpolicies", origin) == origin {
			cm, key, _ := strings.Cut(d.Ref, "/")
			ctx["definition"] = map[string]any{"configMap": cm, "key": key, "base": d.Base}
		} else {
			ctx["definition"] = "masked"
		}
	}
	out["context"] = ctx
	out["behavior"] = m.effectiveBehavior(rt)
	// Load, not protection: shown to whoever sees the route.
	if w := rt.Spec.WaitingRoom; w.On() {
		room := map[string]any{"activeUsers": w.ActiveUsers, "idleTimeout": w.IdleTimeout.String()}
		if rt.WAF != nil && rt.WAF.WaitingRoom != nil {
			room["perProxy"] = rt.WAF.WaitingRoom.Share
		}
		out["waitingRoom"] = room
	}
	return out
}

// effectiveBehavior gives the behaviour layer's mode, and its thresholds
// and exempt networks only when the policy that set them may be read: a
// platform's exempt networks name its monitoring and egress addresses.
func (m *masker) effectiveBehavior(rt snapshot.Route) map[string]any {
	b := rt.Spec.Behavior
	if !b.On() {
		return map[string]any{"mode": "Off"}
	}
	// What the data plane runs: rate rules alone, held back, leave the
	// layer off on the route whatever the policy says.
	if !b.InEffect() {
		return map[string]any{"mode": "Off", "notInEffect": "the policy switches the layer on with rate rules only, which the data plane does not take yet; the thresholds and bans of less specific policies do not apply either"}
	}
	out := map[string]any{"mode": "On"}
	origin := rt.Origins["behavior"]
	if origin == "" || !strings.Contains(origin, "/") || m.masked("wafpolicies", origin) != origin {
		out["settings"] = "masked"
		return out
	}
	threshold := func(t policy.Threshold) map[string]any {
		v := map[string]any{"threshold": t.Limit, "action": cap1(t.Act.String())}
		if t.Act == policy.ActBan {
			v["banSeconds"] = t.BanSeconds
		}
		return v
	}
	for _, f := range []struct {
		name string
		t    *policy.Threshold
	}{{"score", b.Score}, {"scan", b.Scan}, {"enumeration", b.Enumeration}} {
		if f.t != nil {
			out[f.name] = threshold(*f.t)
		}
	}
	if l := b.Login; l != nil {
		v := threshold(l.Threshold)
		v["method"], v["path"], v["failureStatuses"] = l.Method, l.Path, l.Statuses
		out["login"] = v
	}
	rate := []map[string]any{}
	for _, r := range b.Rate {
		v := threshold(r.Threshold)
		match := "Prefix"
		if r.Exact {
			match = "Exact"
		}
		v["name"], v["per"], v["pathMatch"], v["path"], v["windowSeconds"] = r.Name, cap1(r.Per.String()), match, r.Path, r.Window
		if len(r.Methods) > 0 {
			v["methods"] = r.Methods
		}
		rate = append(rate, v)
	}
	out["rate"] = rate
	// Rate rules are held back until the data plane takes them.
	out["rateApplied"] = len(b.Rate) > 0 && policy.BehaviorRateEnabled() && rt.State != snapshot.Unavailable && rt.State != snapshot.Uninspected
	out["exempt"] = append([]string{}, b.Exempt...)
	return out
}

func (m *masker) effectiveAccess(rt snapshot.Route, snap *snapshot.Snapshot) map[string]any {
	out := map[string]any{}
	switch {
	case rt.Access.Allow == nil:
		out["allow"] = "unset"
	case len(rt.Access.Allow) == 0:
		out["allow"] = "nobody"
	default:
		// Without a known origin the list is masked: shown only when the
		// policy that set it is known and readable.
		origin := rt.AccessOrigins["allow"]
		if origin != "" && strings.Contains(origin, "/") && m.masked("accesspolicies", origin) == origin {
			out["allow"], out["allowEntries"] = "listed", rt.Access.Allow
		} else {
			out["allow"] = "masked"
		}
	}
	deny := []string{}
	seen := map[string]bool{}
	elsewhere := false
	for _, ref := range rt.AccessContributors {
		spec, ok := snap.AccessPolicies[ref]
		if !ok {
			elsewhere = true
			continue
		}
		if !m.may("accesspolicies", ref) {
			elsewhere = elsewhere || len(spec.Deny) > 0
			continue
		}
		for _, d := range spec.Deny {
			if !seen[d] {
				seen[d] = true
				deny = append(deny, d)
			}
		}
	}
	out["deny"], out["deniedElsewhere"] = deny, elsewhere
	return out
}

func cap1(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func overLimitName(o policy.OverLimitAction) string {
	if o == policy.OverLimitInspectPrefix {
		return "InspectPrefix"
	}
	return "Reject"
}

// editableView says whether the UI may change the route: by the same test
// a replace is held to, so the editor never offers what the write refuses.
// wizardSpec, when editable, is the stored spec in the form the replace
// takes, to start the editor from.
type editableView struct {
	Editable   bool         `json:"editable"`
	Reason     string       `json:"reason,omitempty"`
	WizardSpec *wizardRoute `json:"wizardSpec,omitempty"`
}

func (s *server) routeEditable(rt *gatewayv1.HTTPRoute) editableView {
	if s.cfg.Forwarder == nil || s.cfg.File != nil {
		return editableView{Reason: "this API serves reads only"}
	}
	spec, err := json.Marshal(rt.Spec)
	if err != nil {
		return editableView{Reason: "the route could not be read"}
	}
	if why := routeWrites.editable(spec); why != "" {
		return editableView{Reason: why}
	}
	var w wizardRoute
	if json.Unmarshal(spec, &w) != nil {
		return editableView{Reason: "the route could not be read"}
	}
	return editableView{Editable: true, WizardSpec: &w}
}
