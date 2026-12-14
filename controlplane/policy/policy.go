// Package policy is the control plane's environment-neutral policy model:
// what a policy is, which one applies to a route, and what the route gets when
// nothing is configured. Kubernetes resources and file configuration are both
// converted into these types, so the precedence and default rules exist once.
package policy

import (
	"fmt"
	"strings"
	"time"
)

// Scope is the layer a policy is attached to. Larger values are more specific
// and take precedence.
type Scope int

const (
	ScopeGateway Scope = iota + 1
	ScopeNamespace
	ScopeRoute
)

func (s Scope) String() string {
	switch s {
	case ScopeGateway:
		return "gateway"
	case ScopeNamespace:
		return "namespace"
	case ScopeRoute:
		return "route"
	}
	return "invalid"
}

// ObjectRef names a gateway, a route or a policy.
type ObjectRef struct {
	Namespace string
	Name      string
}

func (r ObjectRef) String() string { return r.Namespace + "/" + r.Name }

// Target says what a policy is attached to.
//
// It deliberately has no namespace: a policy only ever targets objects in its
// own namespace. Otherwise whoever can write policies in one namespace could
// weaken the protection of another tenant's routes.
type Target struct {
	Scope Scope
	// Name of the gateway or route. Must be empty for ScopeNamespace, which
	// always means the policy's own namespace.
	Name string
}

// Meta identifies a policy and its attachment point.
type Meta struct {
	Namespace string
	Name      string
	// Created breaks ties between policies on the same target (oldest wins).
	// It may be zero, e.g. for file configuration; the name then decides.
	Created time.Time
	Target  Target
}

// Ref returns the policy's identity.
func (m Meta) Ref() ObjectRef { return ObjectRef{Namespace: m.Namespace, Name: m.Name} }

// Attachment is one route as served by one gateway. A route bound to several
// gateways yields several attachments, each resolved on its own, because
// gateway-level policies differ per gateway.
type Attachment struct {
	Route   ObjectRef
	Gateway ObjectRef
}

// matches reports whether a policy with this metadata covers the attachment.
func (m Meta) matches(a Attachment) bool {
	switch m.Target.Scope {
	case ScopeGateway:
		return a.Gateway == ObjectRef{Namespace: m.Namespace, Name: m.Target.Name}
	case ScopeNamespace:
		return a.Route.Namespace == m.Namespace
	case ScopeRoute:
		return a.Route == ObjectRef{Namespace: m.Namespace, Name: m.Target.Name}
	}
	return false
}

const (
	maxNamespaceLen = 63
	maxNameLen      = 253
)

// validName accepts DNS names only: labels of lower-case letters, digits and
// inner hyphens. Names end up in Envoy resource names, metrics labels and log
// lines, so the character set is an allow-list. Dots are for object names; a
// namespace is a single label.
func validName(s string, maxLen int, dots bool) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	labels := []string{s}
	if dots {
		labels = strings.Split(s, ".")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(label)-1
			if !ok {
				return false
			}
		}
	}
	return true
}

func (m Meta) validate() []string {
	var problems []string
	if !validName(m.Namespace, maxNamespaceLen, false) {
		problems = append(problems, "namespace is not a valid name: "+quote(m.Namespace))
	}
	if !validName(m.Name, maxNameLen, true) {
		problems = append(problems, "name is not a valid name: "+quote(m.Name))
	}
	switch m.Target.Scope {
	case ScopeGateway, ScopeRoute:
		if !validName(m.Target.Name, maxNameLen, true) {
			problems = append(problems, "target name is not a valid name: "+quote(m.Target.Name))
		}
	case ScopeNamespace:
		if m.Target.Name != "" {
			problems = append(problems, "a namespace-scoped policy must not name a target")
		}
	default:
		problems = append(problems, fmt.Sprintf("unknown target scope %d", int(m.Target.Scope)))
	}
	return problems
}

// quote renders untrusted text for a message: escaped and bounded, so a
// hostile name cannot inject lines into a log or blow up its size. The input
// is cut by bytes before escaping so the result has a fixed upper bound.
func quote(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return fmt.Sprintf("%q", s)
}

// safeRef returns a reference that is fit for logs even when the object
// failed name validation: an invalid part is replaced by its quoted form.
func safeRef(r ObjectRef) ObjectRef {
	if !validName(r.Namespace, maxNamespaceLen, false) {
		r.Namespace = quote(r.Namespace)
	}
	if !validName(r.Name, maxNameLen, true) {
		r.Name = quote(r.Name)
	}
	return r
}

// grpcRoutePrefix marks a GRPCRoute among routes, which are otherwise named
// by namespace and name alone; see GRPCRouteRef.
const grpcRoutePrefix = "GRPCRoute/"

// GRPCRouteRef names a GRPCRoute. The prefix keeps it apart from an
// HTTPRoute of the same name, so that a policy aimed at one cannot reach
// the other: a route-scope target is a plain name, which never has a "/",
// so no route-scope policy reaches a GRPCRoute at all. Gateway and
// namespace policies do.
func GRPCRouteRef(namespace, name string) ObjectRef {
	return ObjectRef{Namespace: namespace, Name: grpcRoutePrefix + name}
}

func (a Attachment) validate() []string {
	var problems []string
	route := a.Route
	route.Name = strings.TrimPrefix(route.Name, grpcRoutePrefix)
	for _, o := range []struct {
		what string
		ref  ObjectRef
	}{{"route", route}, {"gateway", a.Gateway}} {
		if !validName(o.ref.Namespace, maxNamespaceLen, false) {
			problems = append(problems, o.what+" namespace is not a valid name: "+quote(o.ref.Namespace))
		}
		if !validName(o.ref.Name, maxNameLen, true) {
			problems = append(problems, o.what+" name is not a valid name: "+quote(o.ref.Name))
		}
	}
	return problems
}

// Severity of a diagnostic.
type Severity int

const (
	// Error means the policy was not applied, or the route was left out.
	Error Severity = iota + 1
	// Warning means the policy is applied but protects nothing.
	Warning
)

// Diagnostic codes.
const (
	CodeInvalid           = "invalid"
	CodeDuplicate         = "duplicate"
	CodeConflict          = "conflict"
	CodeUnmatched         = "unmatched"
	CodeInvalidAttachment = "invalid-attachment"
)

// Diagnostic reports a policy that was rejected, lost a conflict or applies to
// nothing, or a route that was left out. Nothing is dropped without one.
type Diagnostic struct {
	Severity Severity
	// Object is the policy, or the route for CodeInvalidAttachment.
	Object  ObjectRef
	Code    string
	Message string
}

// Relaxation records one way in which an effective policy is weaker than what
// the route would have had without it. It is the audit trail for exemptions.
type Relaxation struct {
	Field string
	From  string
	To    string
	// Against is what the policy was compared with: a shadowed policy's
	// "namespace/name", or AgainstDefaults.
	Against string
}

// AgainstDefaults marks a relaxation relative to the built-in defaults.
const AgainstDefaults = "defaults"

// OriginPlatform is the origin of a field the installation's defaults
// supply (ResolveFrom): no policy of a namespace set it.
const OriginPlatform = "platform"
