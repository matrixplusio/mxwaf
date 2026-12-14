package kube

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// BackendSettings is what the effective BackendPolicy asks of the clusters
// of one Service port. Every value has been checked; a nil section keeps
// Envoy's defaults.
type BackendSettings struct {
	// Policy is where the settings come from.
	Policy policy.ObjectRef
	envoycfg.BackendPolicy
}

// The model's types, under the names this package used first.
type (
	LoadBalancerType = envoycfg.LoadBalancerType
	LoadBalancing    = envoycfg.LoadBalancing
	HashKey          = envoycfg.HashKey
	HashCookie       = envoycfg.HashCookie
	CircuitBreaker   = envoycfg.CircuitBreaker
	OutlierDetection = envoycfg.OutlierDetection
	HealthCheck      = envoycfg.HealthCheck
	StatusRange      = envoycfg.StatusRange
)

const (
	LBRoundRobin     = envoycfg.LBRoundRobin
	LBLeastRequest   = envoycfg.LBLeastRequest
	LBRandom         = envoycfg.LBRandom
	LBConsistentHash = envoycfg.LBConsistentHash
)

// Reasons of a BackendPolicy target's Accepted condition.
const (
	BackendPolicyAccepted       = "Accepted"
	BackendPolicyInvalid        = "Invalid"
	BackendPolicyConflicted     = "Conflicted"
	BackendPolicyTargetNotFound = "TargetNotFound"
)

// BackendTargetStatus is what became of one targetRef.
type BackendTargetStatus struct {
	Ref     v1alpha1.BackendPolicyTargetRef
	Reason  string
	Message string
}

// BackendPolicies is the outcome of resolving every BackendPolicy.
type BackendPolicies struct {
	byPort map[ServicePort]BackendSettings
	// Status has an entry per policy, one per targetRef, at most
	// maxBackendTargets.
	Status map[policy.ObjectRef][]BackendTargetStatus
}

// For gives the settings in effect on a Service port.
func (b BackendPolicies) For(sp ServicePort) (BackendSettings, bool) {
	s, ok := b.byPort[sp]
	return s, ok
}

// MaxBackendTargets is how many targetRefs a policy's status reports.
const MaxBackendTargets = maxBackendTargets

const (
	maxBackendTargets   = 16
	maxCircuit          = 100000
	maxConsecutive      = 1000
	maxHealthThreshold  = 10
	maxStatusRanges     = 16
	maxBackendPathBytes = 1024
	maxHashHeaderBytes  = 256
	maxHashCookieBytes  = 64
)

// ResolveBackendPolicies works out which policy is in effect on each Service
// port. A policy reaches only Services of its own namespace, so whoever owns
// a Service decides how every route that borrows it reaches it. Of several
// valid policies on one port the oldest wins (then the first by name), so
// that a newer one cannot take a port over; invalid ones take no part.
//
// services are the Services as the conversion sees them (TCP ports only).
func ResolveBackendPolicies(items []v1alpha1.BackendPolicy, services map[policy.ObjectRef]Service) BackendPolicies {
	out := BackendPolicies{byPort: map[ServicePort]BackendSettings{}, Status: map[policy.ObjectRef][]BackendTargetStatus{}}
	order := make([]*v1alpha1.BackendPolicy, 0, len(items))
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
		settings, problems := backendSettings(p.Spec)
		settings.Policy = ref
		refs := p.Spec.TargetRefs
		if len(refs) == 0 {
			problems = append(problems, "targetRefs: at least one is needed")
		}
		if len(refs) > maxBackendTargets {
			problems = append(problems, fmt.Sprintf("targetRefs: at most %d, found %d", maxBackendTargets, len(refs)))
			refs = refs[:maxBackendTargets]
		}
		for i, t := range refs {
			if slices.ContainsFunc(refs[:i], func(o v1alpha1.BackendPolicyTargetRef) bool { return sameTarget(o, t) }) {
				problems = append(problems, "targetRefs: "+safe(t.Name)+" is listed twice")
				break
			}
		}
		statuses := make([]BackendTargetStatus, 0, len(refs))
		for _, t := range refs {
			st := BackendTargetStatus{Ref: t, Reason: BackendPolicyAccepted}
			why := targetProblems(t)
			if len(problems)+len(why) > 0 {
				st.Reason, st.Message = BackendPolicyInvalid, strings.Join(append(append([]string(nil), problems...), why...), "; ")
				statuses = append(statuses, st)
				continue
			}
			ports, missing := targetPorts(services, p.Namespace, t)
			if missing != "" {
				st.Reason, st.Message = BackendPolicyTargetNotFound, missing
				statuses = append(statuses, st)
				continue
			}
			var lost []string
			holder := ""
			for _, port := range ports {
				sp := ServicePort{Namespace: p.Namespace, Name: t.Name, Port: port}
				if prev, taken := out.byPort[sp]; taken && prev.Policy != ref {
					lost = append(lost, strconv.Itoa(int(port)))
					holder = prev.Policy.Name
					continue
				}
				out.byPort[sp] = settings
			}
			switch {
			case len(lost) == len(ports):
				st.Reason = BackendPolicyConflicted
				st.Message = "policy " + safe(holder) + " is older and already applies to port " + strings.Join(lost, ", ") + "; this target has no effect"
			case len(lost) > 0:
				st.Message = "port " + strings.Join(lost, ", ") + " keeps the settings of the older policy " + safe(holder)
			}
			statuses = append(statuses, st)
		}
		out.Status[ref] = statuses
	}
	return out
}

func sameTarget(a, b v1alpha1.BackendPolicyTargetRef) bool {
	if a.Name != b.Name || (a.SectionName == nil) != (b.SectionName == nil) {
		return false
	}
	return a.SectionName == nil || *a.SectionName == *b.SectionName
}

// targetProblems checks a reference again: it must name a Service of the
// core group, by a name that cannot reach elsewhere.
func targetProblems(t v1alpha1.BackendPolicyTargetRef) []string {
	var why []string
	if t.Group != "" {
		why = append(why, "group must be empty")
	}
	if t.Kind != v1alpha1.KindService {
		why = append(why, "kind must be Service")
	}
	if !dnsLabel(t.Name) {
		why = append(why, "name "+quote(t.Name)+" is not a valid Service name")
	}
	if t.SectionName != nil && !dnsLabel(*t.SectionName) {
		why = append(why, "sectionName "+quote(*t.SectionName)+" is not a valid port name")
	}
	return why
}

// targetPorts lists the Service ports a target covers, sorted, or says why
// there are none.
func targetPorts(services map[policy.ObjectRef]Service, namespace string, t v1alpha1.BackendPolicyTargetRef) ([]int32, string) {
	svc, ok := services[policy.ObjectRef{Namespace: namespace, Name: t.Name}]
	if !ok {
		return nil, "Service " + t.Name + " does not exist"
	}
	var ports []int32
	for _, p := range svc.Ports {
		if (t.SectionName == nil || svc.PortNames[p] == *t.SectionName) && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	switch {
	case len(ports) > 0:
		return ports, ""
	case t.SectionName != nil:
		return nil, "Service " + t.Name + " has no TCP port named " + *t.SectionName
	}
	return nil, "Service " + t.Name + " has no TCP port"
}

// backendSettings checks a spec and converts it. Whatever is wrong makes the
// whole policy invalid: half a policy would be one nobody wrote.
func backendSettings(s v1alpha1.BackendPolicySpec) (BackendSettings, []string) {
	var out BackendSettings
	var why []string
	bad := func(format string, args ...any) { why = append(why, fmt.Sprintf(format, args...)) }
	between := func(name string, v *int32, lo, hi int32) uint32 {
		if v == nil {
			return 0
		}
		if *v < lo || *v > hi {
			bad("%s must be from %d to %d", name, lo, hi)
			return 0
		}
		return uint32(*v)
	}
	span := func(name string, d v1alpha1.Duration, lo, hi time.Duration) time.Duration {
		v, ok := envoycfg.ParseDuration(string(d))
		if !ok {
			bad("%s %s is not a duration such as 10s", name, quote(string(d)))
			return 0
		}
		if v < lo || v > hi {
			bad("%s must be from %s to %s", name, lo, hi)
			return 0
		}
		return v
	}

	if lb := s.LoadBalancer; lb != nil {
		l := &LoadBalancing{}
		switch lb.Type {
		case v1alpha1.LoadBalancerRoundRobin:
			l.Type = LBRoundRobin
		case v1alpha1.LoadBalancerLeastRequest:
			l.Type = LBLeastRequest
		case v1alpha1.LoadBalancerRandom:
			l.Type = LBRandom
		case v1alpha1.LoadBalancerConsistentHash:
			l.Type = LBConsistentHash
		default:
			bad("loadBalancer.type %s is not supported", quote(string(lb.Type)))
		}
		switch {
		case l.Type == LBConsistentHash && lb.ConsistentHash == nil:
			bad("loadBalancer: ConsistentHash needs consistentHash")
		case l.Type != LBConsistentHash && lb.ConsistentHash != nil:
			bad("loadBalancer: consistentHash goes with type ConsistentHash only")
		case lb.ConsistentHash != nil:
			l.Hash = hashKey(lb.ConsistentHash, bad, span)
		}
		if lb.SlowStart != nil {
			if l.Type != LBRoundRobin && l.Type != LBLeastRequest {
				bad("loadBalancer: slowStart goes with RoundRobin or LeastRequest only")
			} else {
				l.SlowStart = span("loadBalancer.slowStart.window", lb.SlowStart.Window, time.Second, 10*time.Minute)
			}
		}
		out.LoadBalancer = l
	}
	if c := s.CircuitBreaker; c != nil {
		out.CircuitBreaker = &CircuitBreaker{
			MaxConnections:     between("circuitBreaker.maxConnections", c.MaxConnections, 1, maxCircuit),
			MaxPendingRequests: between("circuitBreaker.maxPendingRequests", c.MaxPendingRequests, 1, maxCircuit),
			MaxRequests:        between("circuitBreaker.maxRequests", c.MaxRequests, 1, maxCircuit),
			MaxRetries:         between("circuitBreaker.maxRetries", c.MaxRetries, 1, maxCircuit),
		}
	}
	if o := s.OutlierDetection; o != nil {
		od := &OutlierDetection{
			Consecutive5xx:           between("outlierDetection.consecutive5xx", o.Consecutive5xx, 1, maxConsecutive),
			ConsecutiveGatewayErrors: between("outlierDetection.consecutiveGatewayErrors", o.ConsecutiveGatewayErrors, 1, maxConsecutive),
			MaxEjectionPercent:       between("outlierDetection.maxEjectionPercent", o.MaxEjectionPercent, 1, 100),
		}
		if o.Interval != nil {
			od.Interval = span("outlierDetection.interval", *o.Interval, time.Second, 5*time.Minute)
		}
		if o.BaseEjectionTime != nil {
			od.BaseEjectionTime = span("outlierDetection.baseEjectionTime", *o.BaseEjectionTime, time.Second, time.Hour)
		}
		out.OutlierDetection = od
	}
	if s.SendTimeout != nil {
		out.SendTimeout = span("sendTimeout", *s.SendTimeout, envoycfg.MinSendTimeout, envoycfg.MaxSendTimeout)
	}
	if h := s.HealthCheck; h != nil {
		hc := &HealthCheck{HealthyThreshold: 2, UnhealthyThreshold: 3}
		if p := healthPathProblem(h.HTTP.Path); p != "" {
			bad("healthCheck.http.path %s", p)
		} else {
			hc.Path = h.HTTP.Path
		}
		switch {
		case h.HTTP.ExpectedStatuses == nil:
			hc.ExpectedStatuses = []StatusRange{{Start: 200, End: 200}}
		case len(h.HTTP.ExpectedStatuses) == 0 || len(h.HTTP.ExpectedStatuses) > maxStatusRanges:
			bad("healthCheck.http.expectedStatuses must have 1 to %d ranges", maxStatusRanges)
		}
		for _, r := range h.HTTP.ExpectedStatuses {
			if r.Start < 100 || r.End > 599 || r.Start > r.End {
				bad("healthCheck.http.expectedStatuses: %d-%d is not a range within 100-599", r.Start, r.End)
				continue
			}
			hc.ExpectedStatuses = append(hc.ExpectedStatuses, StatusRange{Start: uint32(r.Start), End: uint32(r.End)})
		}
		hc.Interval = span("healthCheck.interval", h.Interval, time.Second, 5*time.Minute)
		if t, ok := envoycfg.ParseDuration(string(h.Timeout)); !ok || t <= 0 || hc.Interval > 0 && t > hc.Interval {
			bad("healthCheck.timeout must be a duration above 0 that does not exceed interval")
		} else {
			hc.Timeout = t
		}
		if v := between("healthCheck.healthyThreshold", h.HealthyThreshold, 1, maxHealthThreshold); v > 0 {
			hc.HealthyThreshold = v
		}
		if v := between("healthCheck.unhealthyThreshold", h.UnhealthyThreshold, 1, maxHealthThreshold); v > 0 {
			hc.UnhealthyThreshold = v
		}
		out.HealthCheck = hc
	}
	return out, why
}

func hashKey(h *v1alpha1.ConsistentHash, bad func(string, ...any), span func(string, v1alpha1.Duration, time.Duration, time.Duration) time.Duration) *HashKey {
	n := 0
	k := &HashKey{}
	if h.Header != nil {
		n++
		if !headerToken(h.Header.Name, maxHashHeaderBytes) {
			bad("loadBalancer.consistentHash.header.name %s is not a header name", quote(h.Header.Name))
		}
		k.Header = strings.ToLower(h.Header.Name)
	}
	if c := h.Cookie; c != nil {
		n++
		if c.Name == "" || len(c.Name) > maxHashCookieBytes || strings.Trim(c.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
			bad("loadBalancer.consistentHash.cookie.name %s must be 1 to %d letters, digits, _, . or -", quote(c.Name), maxHashCookieBytes)
		}
		if c.Path != "" && !cookiePath(c.Path) {
			bad("loadBalancer.consistentHash.cookie.path must start with / and have no ;, space or control characters")
		}
		k.Cookie = &HashCookie{Name: c.Name, Path: c.Path, TTL: span("loadBalancer.consistentHash.cookie.ttl", c.TTL, time.Second, 24*time.Hour)}
	}
	if h.SourceIP != nil {
		n++
		k.SourceIP = true
	}
	if n != 1 {
		bad("loadBalancer.consistentHash needs exactly one of header, cookie and sourceIP")
	}
	return k
}

// headerToken reports whether s is an HTTP field name (RFC 9110 token),
// which rules out pseudo-headers.
func headerToken(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// cookiePath keeps the Path attribute from carrying another attribute.
func cookiePath(s string) bool {
	if len(s) > maxBackendPathBytes || !strings.HasPrefix(s, "/") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' || s[i] == ';' {
			return false
		}
	}
	return true
}

// healthPathProblem says why a health-check path is refused. The check is
// sent to the endpoint's own address whatever the path says; refusing "//"
// and backslashes keeps it from reading as another host to the backend.
func healthPathProblem(s string) string {
	switch {
	case s == "" || s[0] != '/':
		return "must start with /"
	case len(s) > maxBackendPathBytes:
		return fmt.Sprintf("is longer than %d bytes", maxBackendPathBytes)
	case strings.HasPrefix(s, "//"):
		return "must not start with //"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' || s[i] == '\\' {
			return "must be printable ASCII without spaces or backslashes"
		}
	}
	return ""
}

// backendPolicy is the policy in effect on a Service port, as it applies to
// one of its backends, with what is left out and why: forwarded connections
// have no requests to check or headers and cookies to hash, and a backend
// reached by cluster IP has no Pods of its own to check.
func backendPolicy(bp BackendPolicies, sp ServicePort, b envoycfg.Backend, name string) (*envoycfg.BackendPolicy, []string) {
	s, ok := bp.For(sp)
	if !ok {
		return nil, nil
	}
	p := s.BackendPolicy
	where := "BackendPolicy " + safe(s.Policy.Name) + " on Service " + name + " port " + strconv.Itoa(int(sp.Port)) + ": "
	var notes []string
	l4 := strings.HasSuffix(b.Name, l4BackendSuffix)
	if l4 && p.HealthCheck != nil {
		p.HealthCheck = nil
		notes = append(notes, where+"the HTTP health check does not apply to forwarded connections")
	}
	if l4 && p.LoadBalancer != nil && p.LoadBalancer.Hash != nil && !p.LoadBalancer.Hash.SourceIP {
		p.LoadBalancer = nil
		notes = append(notes, where+"forwarded connections have no headers or cookies to hash on; they are balanced as by default")
	}
	if l4 && p.SendTimeout != 0 {
		p.SendTimeout = 0
		notes = append(notes, where+"the send timeout does not apply to forwarded connections")
	}
	if !b.Discovered && p.HealthCheck != nil {
		p.HealthCheck = nil
		notes = append(notes, where+"the health check is not applied: backends are reached by cluster IP, not by their Pods")
	}
	if p.HealthCheck != nil {
		// A copy: the policy's is shared by all its ports and backends.
		hc := *p.HealthCheck
		hc.Host = sp.Name + "." + sp.Namespace + ".svc"
		// A TLS backend is checked under the name its certificate is
		// verified for, as its requests reach it.
		if b.TLS != nil && b.TLS.ServerName != "" {
			hc.Host = b.TLS.ServerName
		}
		p.HealthCheck = &hc
	}
	return &p, notes
}

// l4BackendSuffix ends the name of a forwarded connection's backend.
const l4BackendSuffix = ".l4"

// hashConflictNote says when a rule's backends hash on different keys:
// Envoy takes one hash policy per route, so the route gets none.
func hashConflictNote(backends []envoycfg.WeightedBackend) []string {
	if _, conflict := envoycfg.RouteHash(backends); conflict {
		return []string{"its backends' BackendPolicies hash on different keys, so requests are not kept to one endpoint"}
	}
	return nil
}
