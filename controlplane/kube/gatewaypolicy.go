package kube

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/sitelocation"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// maxPolicyConnections bounds a GatewayPolicy's maxConnections, as the CRD
// does; the proxies take the lower of it and the installation's.
const maxPolicyConnections = 10_000_000

// Reasons of a GatewayPolicy's Accepted condition.
const (
	GatewayPolicyAccepted       = "Accepted"
	GatewayPolicyInvalid        = "Invalid"
	GatewayPolicyConflicted     = "Conflicted"
	GatewayPolicyTargetNotFound = "TargetNotFound"
)

// GatewayPolicyStatus is what became of one GatewayPolicy.
type GatewayPolicyStatus struct {
	Reason  string
	Message string
}

// GatewayPolicies is the outcome of resolving every GatewayPolicy.
type GatewayPolicies struct {
	byGateway map[policy.ObjectRef]gatewayListener
	// Status has an entry per policy.
	Status map[policy.ObjectRef]GatewayPolicyStatus
}

type gatewayListener struct {
	policy         policy.ObjectRef
	settings       policy.GatewaySettings
	maxConnections int64
	location       *sitelocation.Location
}

// Location is where the policy in effect on a Gateway says its sites are,
// or nil.
func (g GatewayPolicies) Location(gateway policy.ObjectRef) *sitelocation.Location {
	return g.byGateway[gateway].location
}

// For gives the listener parameters the policy in effect on a Gateway sets,
// and whether one is in effect. They have been validated.
func (g GatewayPolicies) For(gateway policy.ObjectRef) (policy.GatewaySettings, bool) {
	l, ok := g.byGateway[gateway]
	return l.settings, ok
}

// MaxConnections is the connection cap the policy in effect on a Gateway
// asks of its proxies, or 0. The proxies take the lower of it and the
// installation's, so it can only lower theirs.
func (g GatewayPolicies) MaxConnections(gateway policy.ObjectRef) int64 {
	return g.byGateway[gateway].maxConnections
}

// ResolveGatewayPolicies works out which policy is in effect on each Gateway.
// A policy reaches only a Gateway of its own namespace. Of several valid
// policies on one Gateway the oldest wins (then the first by name), so that a
// newer one cannot take it over; invalid ones take no part, and the Gateway
// keeps what it would inherit without them. Nothing invalid is carried
// forward: a value out of range would fail the whole Gateway's configuration,
// not just this policy.
//
// gateways are the Gateways this controller serves; a policy on any other
// is TargetNotFound. connectionCap is the installation's connection cap for
// a Gateway's proxies, for saying when a policy's is above it (0 when not
// known).
func ResolveGatewayPolicies(items []v1alpha1.GatewayPolicy, gateways map[policy.ObjectRef]bool, connectionCap int64) GatewayPolicies {
	out := GatewayPolicies{byGateway: map[policy.ObjectRef]gatewayListener{}, Status: map[policy.ObjectRef]GatewayPolicyStatus{}}
	order := make([]*v1alpha1.GatewayPolicy, 0, len(items))
	for i := range items {
		order = append(order, &items[i])
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			return a.CreationTimestamp.Before(&b.CreationTimestamp)
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	for _, p := range order {
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		settings, problems := ListenerSettings(p.Spec.ListenerSpec)
		problems = append(problems, gatewayTargetProblems(p.Spec.TargetRef)...)
		var maxConns int64
		if m := p.Spec.MaxConnections; m != nil {
			if *m < 1 || *m > maxPolicyConnections {
				problems = append(problems, fmt.Sprintf("maxConnections must be from 1 to %d", maxPolicyConnections))
			} else {
				maxConns = *m
			}
		}
		// The location is only shown: a bad one is said in the status, and
		// leaves the policy's limits, which are not, in force.
		loc, locProblems := siteLocation(p.Spec.Location)
		if len(problems) > 0 {
			out.Status[ref] = GatewayPolicyStatus{Reason: GatewayPolicyInvalid, Message: strings.Join(problems, "; ")}
			continue
		}
		target := policy.ObjectRef{Namespace: p.Namespace, Name: p.Spec.TargetRef.Name}
		if !gateways[target] {
			out.Status[ref] = GatewayPolicyStatus{Reason: GatewayPolicyTargetNotFound, Message: "no Gateway " + target.Name + " served by this controller in this namespace"}
			continue
		}
		if prev, taken := out.byGateway[target]; taken {
			out.Status[ref] = GatewayPolicyStatus{Reason: GatewayPolicyConflicted, Message: "policy " + safe(prev.policy.Name) + " is older and already applies to Gateway " + target.Name + "; this policy has no effect"}
			continue
		}
		out.byGateway[target] = gatewayListener{policy: ref, settings: settings, maxConnections: maxConns, location: loc}
		st := GatewayPolicyStatus{Reason: GatewayPolicyAccepted}
		var notes []string
		if connectionCap > 0 && maxConns > connectionCap {
			notes = append(notes, fmt.Sprintf("maxConnections %d is above the %d the installation gives this Gateway's proxies; theirs applies: this setting can only lower it", maxConns, connectionCap))
		}
		if len(locProblems) > 0 {
			notes = append(notes, "the location is not shown: "+strings.Join(locProblems, "; "))
		}
		st.Message = strings.Join(notes, "; ")
		out.Status[ref] = st
	}
	return out
}

// siteLocation converts and checks a policy's location, whose degrees are
// text in the object.
func siteLocation(l *v1alpha1.SiteLocation) (*sitelocation.Location, []string) {
	if l == nil {
		return nil, nil
	}
	out := &sitelocation.Location{Name: l.Name, Country: l.Country}
	var why []string
	var err error
	if out.Lat, err = strconv.ParseFloat(l.Lat, 64); err != nil {
		why = append(why, "location.lat is not a number")
	}
	if out.Lon, err = strconv.ParseFloat(l.Lon, 64); err != nil {
		why = append(why, "location.lon is not a number")
	}
	if len(why) == 0 {
		why = out.Problems()
	}
	if len(why) > 0 {
		return nil, why
	}
	return out, nil
}

// gatewayTargetProblems checks a reference again: it must name a Gateway by
// a name that cannot reach elsewhere. The namespace is the policy's own,
// which the reference has no field to change.
func gatewayTargetProblems(t v1alpha1.GatewayPolicyTargetRef) []string {
	var why []string
	if t.Group != v1alpha1.GatewayGroup {
		why = append(why, "targetRef.group must be "+v1alpha1.GatewayGroup)
	}
	if t.Kind != v1alpha1.GatewayKind {
		why = append(why, "targetRef.kind must be Gateway")
	}
	if !dnsName(t.Name) {
		why = append(why, "targetRef.name "+quote(t.Name)+" is not a valid Gateway name")
	}
	return why
}

// ListenerSettings checks listener parameters and converts them, with the
// same bounds the CRD declares (policy.GatewaySettings.Validate). It reads
// every layer: a GatewayPolicy, a class's parameters, the install's values.
// Any problem makes the whole of it unusable: half of a layer would be one
// nobody wrote.
func ListenerSettings(s v1alpha1.ListenerSpec) (policy.GatewaySettings, []string) {
	var out policy.GatewaySettings
	var why []string
	dur := func(name string, d *v1alpha1.Duration) *time.Duration {
		if d == nil {
			return nil
		}
		v, ok := envoycfg.ParseDuration(string(*d))
		if !ok {
			why = append(why, fmt.Sprintf("%s %s is not a duration such as 10s", name, quote(string(*d))))
			return nil
		}
		return &v
	}
	count := func(name string, v *int32) *uint32 {
		if v == nil {
			return nil
		}
		if *v < 0 {
			why = append(why, name+" must not be negative")
			return nil
		}
		u := uint32(*v)
		return &u
	}
	out.ConnectTimeout = dur("connectTimeout", s.ConnectTimeout)
	out.IdleConnectionTimeout = dur("idleConnectionTimeout", s.IdleConnectionTimeout)
	out.RequestHeadersTimeout = dur("requestHeadersTimeout", s.RequestHeadersTimeout)
	out.StreamIdleTimeout = dur("streamIdleTimeout", s.StreamIdleTimeout)
	out.MaxRequestHeaders = count("maxRequestHeaders", s.MaxRequestHeaders)
	if h := s.HTTP2; h != nil {
		out.ConnectionWindowBytes = count("http2.connectionWindowBytes", h.ConnectionWindowBytes)
		out.MaxConcurrentStreams = count("http2.maxConcurrentStreams", h.MaxConcurrentStreams)
	}
	why = append(why, out.Validate()...)
	return out, why
}
