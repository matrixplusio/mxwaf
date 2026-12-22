package mgmtapi

import (
	"context"
	"maps"
	"net/http"
	"slices"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// QuotaSource is what the quota views are worked out from: the
// installation's quotas, the kinds the cluster serves, and what the access
// rules of all gateways hold now.
type QuotaSource struct {
	Settings controller.QuotaSettings
	Served   map[string]bool
	// AccessTotal gives the access-list entries the gateways hold, their
	// limit and the routes closed for it; nil reports none.
	AccessTotal func() (held, limit, closed int)
}

type quotaUse struct {
	Kind  string `json:"kind"`
	Used  int    `json:"used"`
	Limit int    `json:"limit"`
	Over  int    `json:"over"`
	// Unknown: Used is a floor, a gateway's part not known (a host gateway
	// not built yet).
	Unknown bool `json:"unknown,omitempty"`
}

type namespaceQuota struct {
	Namespace string     `json:"namespace"`
	Quotas    []quotaUse `json:"quotas"`
}

type quotaView struct {
	Namespaces []namespaceQuota `json:"namespaces"`
	// Total is of the whole control plane: global administrators alone.
	Total []quotaUse `json:"total,omitempty"`
}

// namespaceQuota answers how one namespace stands against the quotas, to
// whoever may list its WAF policies (its tenant). Nothing of other
// namespaces is said: the Gateways' ranking crosses them, but only this
// namespace's counts come back.
func (s *server) namespaceQuota(w http.ResponseWriter, r *http.Request) {
	ns, _, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	if s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: "list", Namespace: ns}) != 0 || !s.quotaQuery(w, r) {
		return
	}
	v, err := s.quotaView(r.Context(), ns)
	if err != nil {
		s.cfg.Log.Error(err, "reading the quotas", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// platformQuota answers every namespace's standing and the control plane's
// totals: global administrators alone (a cluster-wide list of WAF
// policies), as the platform's views.
func (s *server) platformQuota(w http.ResponseWriter, r *http.Request) {
	if s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: wafPolicies.resource, Verb: "list"}) != 0 || !s.quotaQuery(w, r) {
		return
	}
	v, err := s.quotaView(r.Context(), "")
	if err != nil {
		s.cfg.Log.Error(err, "reading the quotas", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	set := s.cfg.Quota.Settings
	gw := quotaUse{Kind: "gateways_total", Limit: max(set.MaxGateways, 0)}
	for _, n := range v.Namespaces {
		for _, q := range n.Quotas {
			if q.Kind == "gateways" {
				gw.Used += q.Used
				gw.Over += q.Over
			}
		}
	}
	v.Total = append(v.Total, gw)
	if f := s.cfg.Quota.AccessTotal; f != nil {
		held, limit, closed := f()
		v.Total = append(v.Total, quotaUse{Kind: "access_entries_total", Used: held, Limit: limit, Over: closed})
	}
	writeJSON(w, http.StatusOK, v)
}

// quotaQuery takes no parameters, and answers 503 without a source.
func (s *server) quotaQuery(w http.ResponseWriter, r *http.Request) bool {
	if len(r.URL.Query()) > 0 {
		problem(w, r, http.StatusBadRequest, "unknown query parameter")
		return false
	}
	if s.cfg.Quota == nil {
		problem(w, r, http.StatusServiceUnavailable, "the quotas are not known here")
		return false
	}
	return true
}

func (s *server) quotaView(ctx context.Context, ns string) (quotaView, error) {
	q := s.cfg.Quota
	rep, err := controller.ReportQuota(ctx, s.cfg.Reader, q.Settings, q.Served, ns)
	if err != nil {
		return quotaView{}, err
	}
	got := map[string]map[string]kube.QuotaUsage{}
	for _, u := range rep.Usage {
		if got[u.Namespace] == nil {
			got[u.Namespace] = map[string]kube.QuotaUsage{}
		}
		got[u.Namespace][string(u.Kind)] = u
	}
	if ns != "" && got[ns] == nil {
		got[ns] = map[string]kube.QuotaUsage{}
	}
	var out quotaView
	for _, name := range slices.Sorted(maps.Keys(got)) {
		n := namespaceQuota{Namespace: name}
		for _, k := range quotaKinds(q) {
			u, ok := got[name][k.Kind]
			if !ok {
				n.Quotas = append(n.Quotas, k)
				continue
			}
			n.Quotas = append(n.Quotas, quotaUse{Kind: k.Kind, Used: u.Used, Limit: u.Limit, Over: u.Over})
		}
		out.Namespaces = append(out.Namespaces, n)
	}
	return out, nil
}

// quotaKinds are every per-namespace quota, in the order shown, held at
// nothing: a namespace lists each, whether or not it holds any.
func quotaKinds(q *QuotaSource) []quotaUse {
	var out []quotaUse
	for _, k := range kube.QuotaKinds {
		out = append(out, quotaUse{Kind: string(k), Limit: max(q.Settings.Namespaces[k], 0)})
	}
	if q.Served["IPGroup"] {
		out = append(out, quotaUse{Kind: "ipgroups", Limit: kube.MaxGroupsPerNamespace})
	}
	return append(out, quotaUse{Kind: "gateways", Limit: max(q.Settings.MaxGatewaysPerNamespace, 0)})
}

// fileQuota is GET /quota on a host: no quotas are set there, so it shows
// how near the file's gateways come to the limits the configuration is
// refused past. Each per-gateway kind is the largest gateway's use, as the
// limit holds for each gateway on its own.
func (s *server) fileQuota(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) {
		return
	}
	gws := s.cfg.File().Gateways
	view := quotaView{Namespaces: []namespaceQuota{{Namespace: fileconfig.Namespace, Quotas: fileQuotaUses(gws)}}}
	view.Total = []quotaUse{{Kind: "gateways_total", Used: len(gws), Limit: fileconfig.MaxGateways}}
	writeJSON(w, http.StatusOK, view)
}

func fileQuotaUses(gws []FileGateway) []quotaUse {
	var most envoycfg.Usage
	closed := 0
	// A gateway with no snapshot has its access entries counted nowhere: 0
	// would read as far from the limit (review L-D).
	entriesUnknown := false
	for _, g := range gws {
		if g.Snapshot == nil {
			entriesUnknown = true
		}
		u := g.Gateway.Model.Usage()
		most.Listeners = max(most.Listeners, u.Listeners)
		most.Routes = max(most.Routes, u.Routes)
		most.Hostnames = max(most.Hostnames, u.Hostnames)
		most.Backends = max(most.Backends, u.Backends)
		most.Endpoints = max(most.Endpoints, u.Endpoints)
		// The parsed model holds no access rules: they are resolved into
		// the snapshot, which counts what its kept routes cost.
		if g.Snapshot != nil {
			most.AccessEntries = max(most.AccessEntries, g.Snapshot.AccessEntries)
			n := 0
			for _, rt := range g.Snapshot.Routes {
				if rt.OverBudget {
					n++
				}
			}
			closed = max(closed, n)
		}
	}
	return []quotaUse{
		{Kind: "listeners", Used: most.Listeners, Limit: envoycfg.MaxListeners},
		{Kind: "routes", Used: most.Routes, Limit: envoycfg.MaxRoutes},
		{Kind: "hostnames", Used: most.Hostnames, Limit: envoycfg.MaxTotalHostnames},
		{Kind: "backends", Used: most.Backends, Limit: envoycfg.MaxTotalClusters},
		{Kind: "endpoints", Used: most.Endpoints, Limit: envoycfg.MaxTotalEndpoints},
		{Kind: "access_entries", Used: most.AccessEntries, Limit: envoycfg.MaxGatewayAccessEntries, Over: closed, Unknown: entriesUnknown},
	}
}
