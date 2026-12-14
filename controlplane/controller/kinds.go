package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/client-go/discovery"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
)

// OptionalKinds are the resources a cluster may not have. Each is looked up
// at start; the caches and watches are set up for those found.
// BackendPolicy and AuthPolicy are ours: Helm installs CRDs only on first
// install, so an upgrade may run before they are applied. An AuthPolicy
// CRD applied later restarts the control plane (KindWatch), so policies are
// never left unread while their routes are served.
var OptionalKinds = []string{"GRPCRoute", "TLSRoute", "TCPRoute", "BackendTLSPolicy", "BackendPolicy", "AuthPolicy", "GatewayPolicy", "IPGroup"}

// kindGroup is the group and the version read of each of OptionalKinds.
var kindGroup = map[string][2]string{
	"GRPCRoute":        {gatewayv1.GroupName, gatewayv1.GroupVersion.Version},
	"TLSRoute":         {gatewayv1.GroupName, gatewayv1.GroupVersion.Version},
	"TCPRoute":         {gatewayv1.GroupName, gatewayv1.GroupVersion.Version},
	"BackendTLSPolicy": {gatewayv1.GroupName, gatewayv1.GroupVersion.Version},
	"BackendPolicy":    {v1alpha1.GroupName, v1alpha1.GroupVersion.Version},
	"AuthPolicy":       {v1alpha1.GroupName, v1alpha1.GroupVersion.Version},
	"GatewayPolicy":    {v1alpha1.GroupName, v1alpha1.GroupVersion.Version},
	"IPGroup":          {v1alpha1.GroupName, v1alpha1.GroupVersion.Version},
}

// GatewayKinds lists, of OptionalKinds, the versions of each kind's group
// the API server serves it in, as discovery has it now.
func GatewayKinds(dc discovery.DiscoveryInterface) (map[string][]string, error) {
	groups, err := dc.ServerGroups()
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, g := range groups.Groups {
		if g.Name != gatewayv1.GroupName && g.Name != v1alpha1.GroupName {
			continue
		}
		for _, v := range g.Versions {
			list, err := dc.ServerResourcesForGroupVersion(v.GroupVersion)
			if err != nil {
				return nil, err
			}
			for _, r := range list.APIResources {
				if strings.Contains(r.Name, "/") || kindGroup[r.Kind][0] != g.Name || slices.Contains(out[r.Kind], v.Version) {
					continue
				}
				out[r.Kind] = append(out[r.Kind], v.Version)
			}
		}
	}
	for k := range out {
		slices.Sort(out[k])
	}
	return out, nil
}

// Served says which of OptionalKinds are served: those in the version this
// control plane reads.
func Served(kinds map[string][]string) map[string]bool {
	out := map[string]bool{}
	for _, k := range OptionalKinds {
		out[k] = slices.Contains(kinds[k], kindGroup[k][1])
	}
	return out
}

// KindProblem says why the control plane must not run with these
// resources: a BackendTLSPolicy in another version than v1. Not read, its
// policies would be ignored and their Services reached in plain text,
// where a missing TLSRoute or TCPRoute only leaves listeners unserved.
func KindProblem(kinds map[string][]string) string {
	v := kinds["BackendTLSPolicy"]
	if len(v) > 0 && !slices.Contains(v, gatewayv1.GroupVersion.Version) {
		return fmt.Sprintf("BackendTLSPolicy is installed as %s but not as v1, which this control plane reads; its policies would be ignored and their Services reached in plain text. Install Gateway API v1.6.3's standard channel (or remove the resource)", strings.Join(v, ", "))
	}
	return ""
}

// KindWatch looks at the resources again every Every and fails, ending the
// process, when they are no longer what the control plane was started
// with: its caches, watches and features were set up for that set, and a
// BackendTLSPolicy appearing unread would leave its Services in plain text.
// The Deployment restarts it with the right ones.
type KindWatch struct {
	Discovery discovery.DiscoveryInterface
	// Started is what GatewayKinds said at start.
	Started map[string][]string
	Every   time.Duration
	Log     logr.Logger
}

// NeedLeaderElection: every replica runs on what it was started with.
func (w *KindWatch) NeedLeaderElection() bool { return false }

// Start runs until ctx ends or the resources change. A failed lookup is
// logged and tried again: it says nothing of the resources.
func (w *KindWatch) Start(ctx context.Context) error {
	t := time.NewTicker(w.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if err := w.check(); err != nil {
			return err
		}
	}
}

func (w *KindWatch) check() error {
	now, err := GatewayKinds(w.Discovery)
	if err != nil {
		w.Log.Info("looking up Gateway API resources failed; trying again later", "error", err.Error())
		return nil
	}
	if maps.EqualFunc(now, w.Started, slices.Equal[[]string]) {
		return nil
	}
	err = fmt.Errorf("the Gateway API resources changed since start (now %v, at start %v); exiting so that the control plane starts again with them", now, w.Started)
	w.Log.Error(err, "restarting")
	return err
}

// AccessPolicySchemaProblem says why the control plane must not run with the
// AccessPolicy CRD the cluster serves: one from before IP groups. Through it
// a client that does not validate fields strictly would have allowGroups and
// denyGroups dropped without a word, and a policy that allows by groups alone
// would restrict nobody (review L-4). Read from the API server's OpenAPI
// document, which any authenticated client may read.
func AccessPolicySchemaProblem(dc discovery.DiscoveryInterface) (string, error) {
	paths, err := dc.OpenAPIV3().Paths()
	if err != nil {
		return "", err
	}
	gv, ok := paths["apis/"+v1alpha1.GroupVersion.String()]
	if !ok {
		return "the API server serves no " + v1alpha1.GroupVersion.String() + " resources: install the chart's CRDs", nil
	}
	doc, err := gv.Schema("application/json")
	if err != nil {
		return "", err
	}
	return accessPolicySchemaProblem(doc)
}

// SchemaTries and SchemaWait bound how long the start waits for the API
// server's OpenAPI document to show a CRD just applied: it is rebuilt
// asynchronously, a few seconds after the CRD (review L-2).
var (
	SchemaTries = 6
	SchemaWait  = 5 * time.Second
)

// WaitAccessPolicySchema checks the schema, trying again for a while when
// it predates IP groups or cannot be read, and gives the last answer.
// report is told of each try that does not pass, the next coming after
// wait.
func WaitAccessPolicySchema(ctx context.Context, dc discovery.DiscoveryInterface, report func(try int, problem string, err error)) (string, error) {
	var problem string
	var err error
	for try := 1; ; try++ {
		problem, err = AccessPolicySchemaProblem(dc)
		if err == nil && problem == "" || try == SchemaTries {
			return problem, err
		}
		report(try, problem, err)
		select {
		case <-ctx.Done():
			return problem, err
		case <-time.After(SchemaWait):
		}
	}
}

// accessPolicySchemaProblem reads an OpenAPI v3 document of the group.
func accessPolicySchemaProblem(doc []byte) (string, error) {
	var d struct {
		Components struct {
			Schemas map[string]struct {
				GVK []struct {
					Group, Version, Kind string
				} `json:"x-kubernetes-group-version-kind"`
				Properties struct {
					Spec struct {
						Properties map[string]json.RawMessage `json:"properties"`
					} `json:"spec"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return "", err
	}
	for _, s := range d.Components.Schemas {
		if !slices.ContainsFunc(s.GVK, func(g struct{ Group, Version, Kind string }) bool {
			return g.Group == v1alpha1.GroupName && g.Version == v1alpha1.GroupVersion.Version && g.Kind == "AccessPolicy"
		}) {
			continue
		}
		for _, f := range []string{"allowGroups", "denyGroups"} {
			if _, ok := s.Properties.Spec.Properties[f]; !ok {
				return "the AccessPolicy CRD predates IP groups (its spec has no " + f + "): a policy written through it could lose its groups and restrict nobody. Apply the chart's CRDs first (kubectl apply --server-side --force-conflicts -f crds/)", nil
			}
		}
		return "", nil
	}
	return "the API server serves no AccessPolicy: install the chart's CRDs", nil
}
