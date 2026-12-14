package kube

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// QuotaKind names a per-namespace processing quota: how many objects of a
// kind one namespace may have in effect. Past it the newest (by creation,
// then name) are left out of every build, as IP groups past their bound are
// (MaxGroupsPerNamespace): a tenant making more objects takes more of its
// own namespace's share, never anyone else's.
type QuotaKind string

const (
	// QuotaRoutes counts routes of every kind together: HTTPRoutes,
	// GRPCRoutes, TLSRoutes and TCPRoutes.
	QuotaRoutes             QuotaKind = "routes"
	QuotaWAFPolicies        QuotaKind = "wafpolicies"
	QuotaAccessPolicies     QuotaKind = "accesspolicies"
	QuotaBackendPolicies    QuotaKind = "backendpolicies"
	QuotaGatewayPolicies    QuotaKind = "gatewaypolicies"
	QuotaAuthPolicies       QuotaKind = "authpolicies"
	QuotaBackendTLSPolicies QuotaKind = "backendtlspolicies"
)

// QuotaKinds are the kinds with a configurable quota, in the order they are
// reported.
var QuotaKinds = []QuotaKind{QuotaRoutes, QuotaWAFPolicies, QuotaAccessPolicies, QuotaBackendPolicies, QuotaGatewayPolicies, QuotaAuthPolicies, QuotaBackendTLSPolicies}

// ReasonOverQuota is the status reason of an object a quota leaves out.
const ReasonOverQuota = "OverQuota"

// Quotas are the per-namespace limits by kind; 0, or a kind missing, is
// no limit.
type Quotas map[QuotaKind]int

// DefaultQuotas are the defaults: what a namespace's builds make of its
// objects stays bounded with them, the objects themselves are not
// (docs/design/controlplane.md, section 17: a few namespaces at the largest
// objects fill the default 384 MiB, which a ResourceQuota prevents).
func DefaultQuotas() Quotas {
	return Quotas{QuotaRoutes: 512, QuotaWAFPolicies: 256, QuotaAccessPolicies: 256,
		QuotaBackendPolicies: 128, QuotaGatewayPolicies: 128, QuotaAuthPolicies: 128, QuotaBackendTLSPolicies: 128}
}

// QuotaObject is one object as a quota counts it. Ref is how the build
// names it (for routes, policy.GRPCRouteRef tells the kinds apart).
type QuotaObject struct {
	Ref     policy.ObjectRef
	Created time.Time
	// Name is the object's own name, which orders objects made in the same
	// second.
	Name string
}

// QuotaObjectOf is an object as a quota counts it, named by ref.
func QuotaObjectOf(ref policy.ObjectRef, o metav1.Object) QuotaObject {
	return QuotaObject{Ref: ref, Created: o.GetCreationTimestamp().Time, Name: o.GetName()}
}

// QuotaObjects are a list's items as a quota counts them, each named by its
// namespace and name.
func QuotaObjects[T any, P interface {
	*T
	metav1.Object
}](items []T) []QuotaObject {
	out := make([]QuotaObject, len(items))
	for i := range items {
		o := P(&items[i])
		out[i] = QuotaObjectOf(policy.ObjectRef{Namespace: o.GetNamespace(), Name: o.GetName()}, o)
	}
	return out
}

// PastQuota gives each object past its namespace's limit, with the reason
// its status says. The order is the one IP groups are bounded by: creation,
// then name, then ref; an older object is never pushed out by a newer one,
// and every replica and pass agrees. limit <= 0 leaves none out.
func PastQuota(kind QuotaKind, objs []QuotaObject, limit int) map[policy.ObjectRef]string {
	if limit <= 0 || len(objs) <= limit {
		return nil
	}
	order := slices.Clone(objs)
	slices.SortFunc(order, func(a, b QuotaObject) int {
		return cmp.Or(cmp.Compare(a.Ref.Namespace, b.Ref.Namespace), a.Created.Compare(b.Created), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Ref.Name, b.Ref.Name))
	})
	var out map[policy.ObjectRef]string
	count := map[string]int{}
	for _, o := range order {
		count[o.Ref.Namespace]++
		if count[o.Ref.Namespace] > limit {
			if out == nil {
				out = map[policy.ObjectRef]string{}
			}
			out[o.Ref] = QuotaMessage(kind, limit)
		}
	}
	return out
}

// QuotaValues names each quota's setting in the chart (quota.<name>).
var QuotaValues = map[QuotaKind]string{
	QuotaRoutes: "routes", QuotaWAFPolicies: "wafPolicies", QuotaAccessPolicies: "accessPolicies", QuotaBackendPolicies: "backendPolicies",
	QuotaGatewayPolicies: "gatewayPolicies", QuotaAuthPolicies: "authPolicies", QuotaBackendTLSPolicies: "backendTLSPolicies",
}

// QuotaMessage says why an object is left out.
func QuotaMessage(kind QuotaKind, limit int) string {
	what := string(kind)
	if kind == QuotaRoutes {
		what = "routes (HTTP, gRPC, TLS and TCP together)"
	}
	return fmt.Sprintf("past the %d %s a namespace may have in effect (the newest are left out); delete some, or have the installation raise quota.%s", limit, what, QuotaValues[kind])
}

// pastMeta is a policy's identity and target alone: a policy past its
// quota is not read further, and its target is what lets its routes close
// (503) rather than go on without it.
func pastMeta(namespace, name string, created time.Time, t v1alpha1.TargetRef, why string) (policy.Meta, []string) {
	tgt, problems := target(t)
	return policy.Meta{Namespace: namespace, Name: name, Created: created, Target: tgt}, append(problems, why)
}

// WAFPolicyPast is a WAF policy its namespace's quota leaves out: invalid
// for why, its spec unread.
func WAFPolicyPast(p *v1alpha1.WAFPolicy, why string) policy.Policy[policy.WAFSpec] {
	m, problems := pastMeta(p.Namespace, p.Name, p.CreationTimestamp.Time, p.Spec.TargetRef, why)
	return policy.Policy[policy.WAFSpec]{Meta: m, Problems: problems}
}

// AccessPolicyPast is the same of an access policy; its routes answer 503,
// as with any access policy that cannot be applied.
func AccessPolicyPast(p *v1alpha1.AccessPolicy, why string) policy.Policy[policy.AccessSpec] {
	m, problems := pastMeta(p.Namespace, p.Name, p.CreationTimestamp.Time, p.Spec.TargetRef, why)
	return policy.Policy[policy.AccessSpec]{Meta: m, Problems: problems}
}

// QuotaUsage is what one namespace holds of one quota.
type QuotaUsage struct {
	Kind      QuotaKind
	Namespace string
	// Used counts every object, in effect or not; Over those left out.
	Used, Limit, Over int
}

// QuotaUsages counts objs by namespace against limit, past naming those
// left out; namespaces without objects are not listed.
func QuotaUsages(kind QuotaKind, objs []QuotaObject, limit int, past map[policy.ObjectRef]string) []QuotaUsage {
	by := map[string]*QuotaUsage{}
	for _, o := range objs {
		u := by[o.Ref.Namespace]
		if u == nil {
			u = &QuotaUsage{Kind: kind, Namespace: o.Ref.Namespace, Limit: max(limit, 0)}
			by[o.Ref.Namespace] = u
		}
		u.Used++
		if _, over := past[o.Ref]; over {
			u.Over++
		}
	}
	out := make([]QuotaUsage, 0, len(by))
	for _, u := range by {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(a, b QuotaUsage) int { return cmp.Compare(a.Namespace, b.Namespace) })
	return out
}

// MaxInlineEntriesPerNamespace bounds the entries a namespace's access
// policies write themselves, allow and deny together, as IP groups' are
// (MaxGroupEntriesPerNamespace): past it the newest policies are not
// applied and their routes answer 503 (quota review H-2: 256 policies of
// 2048 entries each made half a million per namespace).
const MaxInlineEntriesPerNamespace = 65536

// AccessPoliciesPast are the access policies left out: past the
// namespace's quota (limit), then, of those within it, the newest past the
// namespace's inline entries.
func AccessPoliciesPast(items []v1alpha1.AccessPolicy, limit int) map[policy.ObjectRef]string {
	past := PastQuota(QuotaAccessPolicies, QuotaObjects(items), limit)
	order := make([]*v1alpha1.AccessPolicy, 0, len(items))
	for i := range items {
		order = append(order, &items[i])
	}
	slices.SortFunc(order, func(a, b *v1alpha1.AccessPolicy) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), a.CreationTimestamp.Time.Compare(b.CreationTimestamp.Time), cmp.Compare(a.Name, b.Name))
	})
	used := map[string]int{}
	for _, p := range order {
		ref := policy.ObjectRef{Namespace: p.Namespace, Name: p.Name}
		if _, over := past[ref]; over {
			continue
		}
		used[p.Namespace] += len(p.Spec.Allow) + len(p.Spec.Deny)
		if used[p.Namespace] > MaxInlineEntriesPerNamespace {
			if past == nil {
				past = map[policy.ObjectRef]string{}
			}
			past[ref] = fmt.Sprintf("past the %d access entries a namespace's policies may write themselves (allow and deny together; the newest are left out)", MaxInlineEntriesPerNamespace)
		}
	}
	return past
}
