package mgmtapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// IP groups: named address lists that access policies refer to. A tenant's
// groups serve its own namespace's policies; the global ones live in the
// control plane's namespace, serve every namespace, and only an
// administrator account of all namespaces writes them through the API.

const (
	maxGroupEntries     = 1024
	maxGroupDescription = 256
	// maxGroupRefs bounds the references of one access policy, both lists
	// together, as the schema does each.
	maxGroupRefs = 64
)

// groupUse is an access policy that refers to a group, and from which list.
type groupUse struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// List is allow or deny.
	List string `json:"list"`
}

// ipGroupView is an IP group as the API returns it, its entries in full.
type ipGroupView struct {
	Metadata objectMeta           `json:"metadata"`
	Spec     v1alpha1.IPGroupSpec `json:"spec"`
	groupUsage
}

// ipGroupSummary is a group in a list: its entries counted, a few shown;
// GET the group for the rest (review M-2).
type ipGroupSummary struct {
	Metadata    objectMeta `json:"metadata"`
	Description string     `json:"description,omitempty"`
	Entries     int        `json:"entries"`
	Sample      []string   `json:"sample"`
	// EntriesUnknown: past its namespace's share of whole groups the
	// control plane caches, the entries are not at hand here; reading the
	// group shows them. Sample is in canonical form; reading the group
	// shows the entries as written.
	EntriesUnknown bool `json:"entriesUnknown,omitempty"`
	groupUsage
}

// groupUsage is who uses a group and whether it counts at all.
type groupUsage struct {
	// UsedBy are the access policies that refer to the group (its own
	// namespace's, or any for a global one) in namespaces where the caller
	// may list access policies (review L-1); UsedByCount counts those
	// alone (review L-3).
	UsedBy      []groupUse `json:"usedBy"`
	UsedByCount int        `json:"usedByCount"`
	// Global: the group is in the control plane's namespace.
	Global bool `json:"global"`
	// LeftOut: past the namespace's bound on groups, so not read; the
	// policies naming it are invalid.
	LeftOut bool `json:"leftOut,omitempty"`
}

const (
	maxGroupSample = 3
	// maxUseChecks bounds the authorisation checks one answer makes to show
	// who uses a group; namespaces past it are counted, not named.
	maxUseChecks = 20
)

// groupUses lists, of the access policies that may reach groups of ns, the
// references to each of its groups. Policies elsewhere naming a group they
// cannot reach are not its users: theirs is a fault of their own.
func groupUses(r *http.Request, rd client.Reader, ns, global string) (map[string][]groupUse, error) {
	var l v1alpha1.AccessPolicyList
	opts := []client.ListOption{client.UnsafeDisableDeepCopy}
	if ns != global || global == "" {
		opts = append(opts, client.InNamespace(ns))
	}
	if err := rd.List(r.Context(), &l, opts...); err != nil {
		return nil, err
	}
	out := map[string][]groupUse{}
	g := kube.IPGroups{Global: global}
	for _, p := range l.Items {
		for _, list := range []struct {
			name string
			refs []v1alpha1.IPGroupRef
		}{{"allow", p.Spec.AllowGroups}, {"deny", p.Spec.DenyGroups}} {
			for _, ref := range list.refs {
				to, ok := g.GroupRef(p.Namespace, ref)
				if !ok || to.Namespace != ns {
					continue
				}
				u := groupUse{Namespace: p.Namespace, Name: p.Name, List: list.name}
				if !slices.Contains(out[to.Name], u) {
					out[to.Name] = append(out[to.Name], u)
				}
			}
		}
	}
	return out, nil
}

// useFilter keeps the uses in namespaces where the caller may list access
// policies; it asks at most maxUseChecks namespaces per answer, and an
// answer it cannot get hides that namespace. One who may list them in every
// namespace is asked once.
type useFilter struct {
	s       *server
	r       *http.Request
	allowed map[string]bool
	// everywhere: may list access policies in every namespace; nil until
	// asked.
	everywhere *bool
}

func (s *server) useFilter(r *http.Request) *useFilter {
	return &useFilter{s: s, r: r, allowed: map[string]bool{}}
}

func (f *useFilter) may(ns string) bool {
	if f.everywhere == nil {
		ok, _ := f.s.cfg.Authz.Allowed(f.r.Context(), userOf(f.r), Attributes{Group: v1alpha1.GroupVersion.Group, Resource: accessPolicies.resource, Verb: "list"})
		f.everywhere = &ok
	}
	if *f.everywhere {
		return true
	}
	ok, seen := f.allowed[ns]
	if !seen && len(f.allowed) < maxUseChecks {
		ok, _ = f.s.cfg.Authz.Allowed(f.r.Context(), userOf(f.r), Attributes{Group: v1alpha1.GroupVersion.Group, Resource: accessPolicies.resource, Verb: "list", Namespace: ns})
		f.allowed[ns] = ok
	}
	return ok
}

// usage gives the uses the caller may see, and counts only those: how many
// references there are where the caller may not list access policies is
// not theirs to know (review L-3).
func (f *useFilter) usage(uses []groupUse, global, leftOut bool) groupUsage {
	out := groupUsage{UsedBy: []groupUse{}, Global: global, LeftOut: leftOut}
	for _, u := range uses {
		if f.may(u.Namespace) {
			out.UsedBy = append(out.UsedBy, u)
		}
	}
	out.UsedByCount = len(out.UsedBy)
	slices.SortFunc(out.UsedBy, func(a, b groupUse) int {
		return strings.Compare(a.Namespace+"/"+a.Name+"/"+a.List, b.Namespace+"/"+b.Name+"/"+b.List)
	})
	return out
}

func (s *server) isGlobal(ns string) bool {
	return s.cfg.OwnNamespace != "" && ns == s.cfg.OwnNamespace
}

// groupsOf lists a namespace's groups, read only, and which are past its
// bound.
func groupsOf(r *http.Request, rd client.Reader, ns string) ([]v1alpha1.IPGroup, map[policy.ObjectRef]bool, error) {
	var l v1alpha1.IPGroupList
	if err := rd.List(r.Context(), &l, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return nil, nil, err
	}
	return l.Items, kube.GroupsPastBound(l.Items), nil
}

// listIPGroups answers a namespace's groups a page at a time, each summed
// up (review M-2): limit (1 to 500, 100 by default) and continue, as for
// policies.
func (s *server) listIPGroups(w http.ResponseWriter, r *http.Request) {
	ns, _, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	if s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: ipGroups.resource, Verb: "list", Namespace: ns}) != 0 {
		return
	}
	q := r.URL.Query()
	for k := range q {
		if k != "limit" && k != "continue" {
			problem(w, r, http.StatusBadRequest, "unknown query parameter")
			return
		}
	}
	limit := defaultLimit
	if v := q["limit"]; len(v) > 0 {
		n, err := strconv.Atoi(v[0])
		if len(v) > 1 || err != nil || n < 1 || n > maxLimit {
			problem(w, r, http.StatusBadRequest, "limit is a number from 1 to 500")
			return
		}
		limit = n
	}
	query := ipGroups.resource + "\x00" + ns + "\x00" + strconv.Itoa(limit)
	after := ""
	if v := q["continue"]; len(v) > 0 {
		a, ok := s.pages.after(v[0], userOf(r), query)
		if len(v) > 1 || !ok {
			problem(w, r, http.StatusBadRequest, "the continue token is not valid here")
			return
		}
		after = a
	}
	items, past, err := groupsOf(r, s.cfg.Reader, ns)
	if err != nil {
		s.cfg.Log.Error(err, "listing IP groups", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	slices.SortFunc(items, func(a, b v1alpha1.IPGroup) int { return strings.Compare(a.Name, b.Name) })
	start := sort.Search(len(items), func(i int) bool { return after == "" || items[i].Name > after })
	items = items[start:]
	n := min(limit, len(items))
	uses, err := groupUses(r, s.cfg.Reader, ns, s.cfg.OwnNamespace)
	if err != nil {
		s.cfg.Log.Error(err, "listing access policies", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	f := s.useFilter(r)
	out := make([]ipGroupSummary, 0, n)
	for _, g := range items[:n] {
		v := view(g.ObjectMeta, nil, nil)
		sample := g.Spec.Entries[:min(maxGroupSample, len(g.Spec.Entries))]
		out = append(out, ipGroupSummary{Metadata: v.Metadata, Description: g.Spec.Description, Entries: len(g.Spec.Entries), Sample: append([]string{}, sample...),
			EntriesUnknown: s.cfg.GroupSlim.Slim(g.UID),
			groupUsage:     f.usage(uses[g.Name], s.isGlobal(ns), past[policy.ObjectRef{Namespace: g.Namespace, Name: g.Name}])})
	}
	body := map[string]any{"items": out}
	if n < len(items) {
		body["continue"] = s.pages.token(userOf(r), query, items[n-1].Name)
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) getIPGroup(w http.ResponseWriter, r *http.Request) {
	ns, name, ok := pathNames(r)
	if !ok {
		problem(w, r, http.StatusForbidden, "")
		return
	}
	if s.authorize(w, r, Attributes{Group: v1alpha1.GroupVersion.Group, Resource: ipGroups.resource, Verb: "get", Namespace: ns, Name: name}) != 0 {
		return
	}
	items, past, err := groupsOf(r, s.cfg.Reader, ns)
	if err != nil {
		s.cfg.Log.Error(err, "reading an IP group", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	i := slices.IndexFunc(items, func(g v1alpha1.IPGroup) bool { return g.Name == name })
	if i < 0 {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	uses, err := groupUses(r, s.cfg.Reader, ns, s.cfg.OwnNamespace)
	if err != nil {
		s.cfg.Log.Error(err, "listing access policies", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	g := items[i]
	if s.cfg.APIReader != nil {
		// As stored: the cache holds the entries in canonical form, or none
		// (kube.GroupSlimmer), and what is shown is edited and written back
		// (review 6 L-2).
		var whole v1alpha1.IPGroup
		if err := s.cfg.APIReader.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &whole); err != nil {
			if apierrors.IsNotFound(err) {
				problem(w, r, http.StatusNotFound, "")
				return
			}
			s.cfg.Log.Error(err, "reading an IP group", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		g = whole
	}
	v := view(g.ObjectMeta, nil, nil)
	spec := *g.Spec.DeepCopy()
	writeJSON(w, http.StatusOK, ipGroupView{Metadata: v.Metadata, Spec: spec, groupUsage: s.useFilter(r).usage(uses[name], s.isGlobal(ns), past[policy.ObjectRef{Namespace: ns, Name: name}])})
}

// globalGroupSummary is what any caller is told of a global group: enough to
// pick it. Its addresses are not listed here, but they are not secret either:
// a policy that names the group sees them in its routes' views and status
// (review M-1, decided: named means visible).
type globalGroupSummary struct {
	Name        string `json:"name"`
	Namespace   string `json:"namespace"`
	Description string `json:"description,omitempty"`
	Entries     int    `json:"entries"`
}

// globalIPGroups lists the global groups for any signed-in caller: every
// namespace may refer to them, so each has to know they exist.
func (s *server) globalIPGroups(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query()) != 0 {
		problem(w, r, http.StatusBadRequest, "no query parameters are accepted")
		return
	}
	out := []globalGroupSummary{}
	if s.cfg.OwnNamespace != "" {
		var l v1alpha1.IPGroupList
		if err := s.cfg.Reader.List(r.Context(), &l, client.InNamespace(s.cfg.OwnNamespace)); err != nil {
			s.cfg.Log.Error(err, "listing IP groups", "request", requestID(r))
			problem(w, r, http.StatusServiceUnavailable, "")
			return
		}
		for _, g := range l.Items {
			out = append(out, globalGroupSummary{Name: g.Name, Namespace: g.Namespace, Description: g.Spec.Description, Entries: len(g.Spec.Entries)})
		}
		slices.SortFunc(out, func(a, b globalGroupSummary) int { return strings.Compare(a.Name, b.Name) })
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "namespace": s.cfg.OwnNamespace})
}

var ipGroups = policyKind{resource: "ipgroups"}

// groupProblems are the control plane's problems with a group's spec.
func groupProblems(s v1alpha1.IPGroupSpec) []string {
	var problems []string
	if len(s.Entries) > maxGroupEntries {
		problems = append(problems, fmt.Sprintf("more than %d entries", maxGroupEntries))
	} else {
		for _, e := range s.Entries {
			if err := policy.CheckAccessEntry(e); err != nil {
				problems = append(problems, fmt.Sprintf("entry %s: %v", strconv.Quote(e), err))
			}
		}
	}
	if len(s.Description) > maxGroupDescription {
		problems = append(problems, fmt.Sprintf("description: more than %d bytes", maxGroupDescription))
	}
	// Shown wherever the group is picked: no line breaks, no characters
	// that change how the text around them reads.
	if strings.IndexFunc(s.Description, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
		problems = append(problems, "description: only printable characters on one line")
	}
	return problems
}

var ipGroupWrites = writeKind{
	kind:     "IPGroup",
	specType: reflect.TypeFor[v1alpha1.IPGroupSpec](),
	check: func(spec []byte) ([]string, error) {
		var s v1alpha1.IPGroupSpec
		if err := decodeStrict(spec, &s); err != nil {
			return nil, err
		}
		return groupProblems(s), nil
	},
	relax:   func(before, after []byte) (bool, bool) { return true, false },
	relaxIn: groupRelaxes,
	fromJSON: func(obj []byte) (policyView, error) {
		var g v1alpha1.IPGroup
		if err := json.Unmarshal(obj, &g); err != nil {
			return policyView{}, err
		}
		return view(g.ObjectMeta, g.Spec, nil), nil
	},
	current: func(r *http.Request, rd client.Reader, ns, name string) (string, string, []byte, error) {
		var g v1alpha1.IPGroup
		if err := rd.Get(r.Context(), client.ObjectKey{Namespace: ns, Name: name}, &g); err != nil {
			return "", "", nil, err
		}
		spec, err := json.Marshal(g.Spec)
		return g.ResourceVersion, string(g.UID), spec, err
	},
	gate:        globalGroupGate,
	deleteGuard: groupInUse,
	guard:       groupRoom,
}

// groupRoom refuses a new group in a namespace already at its bound: the
// control plane would leave it out (review H-1). A replace is let through.
func groupRoom(r *http.Request, g guardContext, ns, name string, spec []byte) (int, string) {
	if g.op != opCreate {
		return 0, ""
	}
	var l v1alpha1.IPGroupList
	if err := g.rd.List(r.Context(), &l, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
		return http.StatusServiceUnavailable, "the IP groups could not be read; try again"
	}
	if len(l.Items) >= kube.MaxGroupsPerNamespace {
		return http.StatusUnprocessableEntity, fmt.Sprintf("the namespace holds %d IP groups, the most it may", len(l.Items))
	}
	return 0, ""
}

// globalGroupGate keeps the global groups to administrator accounts of all
// namespaces. A token's holder is held by Kubernetes RBAC on the control
// plane's namespace, as with kubectl.
func globalGroupGate(r *http.Request, g guardContext, ns string) (int, string) {
	if g.ownNamespace == "" || ns != g.ownNamespace {
		return 0, ""
	}
	if a, ok := accountOf(r); ok && !a.GlobalAdmin() {
		return http.StatusForbidden, "only an administrator account of all namespaces writes the global IP groups"
	}
	return 0, ""
}

// groupInUse refuses to delete a group an access policy refers to: the
// policy would close its routes (503). A reference made between this check
// and the delete still does that, visibly.
func groupInUse(r *http.Request, g guardContext, ns, name string) (int, string) {
	uses, err := groupUses(r, g.rd, ns, g.ownNamespace)
	if err != nil {
		return http.StatusServiceUnavailable, "the access policies could not be read; try again"
	}
	if n := len(uses[name]); n > 0 {
		// The number only to one who may see them all (review L-3).
		if seen := g.srv.useFilter(r).usage(uses[name], false, false).UsedByCount; seen == n {
			return http.StatusConflict, fmt.Sprintf("the group is used by %d access policy references; remove them first", n)
		}
		return http.StatusConflict, "the group is used by access policies; remove the references first"
	}
	return 0, ""
}

// groupRelaxes marks a group write by how the policies use it: entries added
// to a group some policy allows, or removed from one some policy denies,
// let addresses in. Unknown uses count as both.
func groupRelaxes(r *http.Request, g guardContext, ns, name string, before, after []byte) (bool, bool) {
	var b, a v1alpha1.IPGroupSpec
	if before != nil && json.Unmarshal(before, &b) != nil || after != nil && json.Unmarshal(after, &a) != nil {
		return true, true
	}
	uses, err := groupUses(r, g.rd, ns, g.ownNamespace)
	if err != nil {
		return true, true
	}
	// Deleting a group within its namespace's bound brings the oldest past
	// it in: if a policy names that one, its routes, closed (503) till
	// now, open (review L-1).
	if after == nil {
		var groups v1alpha1.IPGroupList
		if err := g.rd.List(r.Context(), &groups, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
			return true, true
		}
		if in, ok := kube.GroupEnteringOnDelete(groups.Items, name); ok && len(uses[in]) > 0 {
			return true, false
		}
	}
	allowed, denied := false, false
	for _, u := range uses[name] {
		allowed = allowed || u.List == "allow"
		denied = denied || u.List == "deny"
	}
	// A group in use that was missing or unreadable kept the routes naming
	// it closed (503); writing it sound opens them (review L-2).
	if (allowed || denied) && after != nil && (before == nil || slices.ContainsFunc(b.Entries, func(e string) bool { return policy.CheckAccessEntry(e) != nil })) {
		return true, false
	}
	// Compared as address sets: 192.0.2.0/25 in place of 192.0.2.0/24 adds
	// nobody. Non-nil, so that an empty group is "nobody", not "unset".
	bs := policy.AccessSpec{Allow: append([]string{}, b.Entries...)}.WithDefaults()
	as := policy.AccessSpec{Allow: append([]string{}, a.Entries...)}.WithDefaults()
	if bs.Allow == nil {
		bs.Allow = []string{}
	}
	if as.Allow == nil {
		as.Allow = []string{}
	}
	added := len(as.RelaxedFrom(bs)) > 0
	removed := len(bs.RelaxedFrom(as)) > 0
	// An allow group that shrinks may bring a merge back within what a less
	// specific allow list permits: the routes closed (503) for an allow entry
	// outside it open again, though no single policy was refused (review 6
	// L-1). Which merge, of which gateway's layers, is not worked out here:
	// marked whenever an allow group loses addresses.
	if allowed && removed && before != nil && after != nil {
		return true, false
	}
	// A group that shrinks, or changes, may bring in a policy refused till
	// now (past the budget, over 4096 entries; closed, 503): marked (reviews
	// 4 L-4, 5 L-3). A global group, in every namespace naming it, at most
	// maxUseChecks of them; past that, marked.
	if !(allowed && added || denied && removed) && before != nil && after != nil {
		if ns != g.ownNamespace {
			if budgetLeavesOut(r, g, ns) {
				return true, false
			}
		} else {
			seen := map[string]bool{}
			for _, u := range uses[name] {
				if seen[u.Namespace] {
					continue
				}
				seen[u.Namespace] = true
				if len(seen) > maxUseChecks || budgetLeavesOut(r, g, u.Namespace) {
					return true, false
				}
			}
		}
	}
	return allowed && added || denied && removed, false
}

// accessGuard judges an access policy's group references against the
// groups the cache holds: each within reach, existing and sound, and the
// lists they make within bounds. Reach is judged before anything is read,
// so a reference out of reach learns nothing of what is there.
func accessGuard(r *http.Request, g guardContext, ns, name string, spec []byte) (int, string) {
	var s v1alpha1.AccessPolicySpec
	if err := json.Unmarshal(spec, &s); err != nil {
		return http.StatusBadRequest, "the spec does not match the resource's schema"
	}
	refs := slices.Concat(s.AllowGroups, s.DenyGroups)
	if len(refs) == 0 {
		return 0, ""
	}
	if len(refs) > maxGroupRefs {
		return http.StatusUnprocessableEntity, fmt.Sprintf("more than %d IP group references", maxGroupRefs)
	}
	groups := kube.IPGroups{Global: g.ownNamespace}
	if g.groups {
		// Its own namespace's groups and the global ones, read as the
		// control plane reads them (bounds included); groups elsewhere are
		// out of reach whatever they hold, and are not read.
		var found []v1alpha1.IPGroup
		for _, from := range slices.Compact([]string{ns, g.ownNamespace}) {
			if from == "" {
				continue
			}
			var l v1alpha1.IPGroupList
			if err := g.rd.List(r.Context(), &l, client.InNamespace(from), client.UnsafeDisableDeepCopy); err != nil {
				return http.StatusServiceUnavailable, "the IP groups could not be read; try again"
			}
			found = append(found, l.Items...)
		}
		found, err := g.filled(r, found)
		if err != nil {
			return http.StatusServiceUnavailable, "the IP groups could not be read; try again"
		}
		groups = kube.NewIPGroups(g.ownNamespace, found)
		var l v1alpha1.AccessPolicyList
		if err := g.rd.List(r.Context(), &l, client.InNamespace(ns), client.UnsafeDisableDeepCopy); err != nil {
			return http.StatusServiceUnavailable, "the access policies could not be read; try again"
		}
		naming := 0
		for _, p := range l.Items {
			if p.Name != name && len(p.Spec.AllowGroups)+len(p.Spec.DenyGroups) > 0 {
				naming++
			}
		}
		if naming >= kube.MaxGroupPoliciesPerNamespace {
			return http.StatusUnprocessableEntity, fmt.Sprintf("%d access policies of this namespace name IP groups, the most it may", naming)
		}
	}
	p := kube.AccessPolicy(&v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: s}, groups)
	problems := append(p.Problems, p.Spec.Validate()...)
	if len(problems) == 0 {
		return 0, ""
	}
	if len(problems) > 5 {
		problems = append(problems[:5], fmt.Sprintf("and %d more", len(problems)-5))
	}
	return http.StatusUnprocessableEntity, strings.Join(problems, "; ")
}
