package mgmtapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

const groupGlobal = "mxwaf"

func groupReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

func group(ns, name string, entries ...string) *v1alpha1.IPGroup {
	return &v1alpha1.IPGroup{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, ResourceVersion: "5", UID: types.UID("u-" + name)}, Spec: v1alpha1.IPGroupSpec{Entries: entries}}
}

func groupAccess(ns, name string, allow, deny []v1alpha1.IPGroupRef) *v1alpha1.AccessPolicy {
	return &v1alpha1.AccessPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: v1alpha1.AccessPolicySpec{TargetRef: v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace}, AllowGroups: allow, DenyGroups: deny}}
}

// groupServer serves alice the groups of shop and the global namespace; the
// returned authorisations can be changed under it.
func groupServer(t *testing.T, fw *fakeForwarder, audit *[]string, objs ...client.Object) (http.Handler, fakeAuthz) {
	t.Helper()
	allowed := fakeAuthz{}
	for _, ns := range []string{"shop", groupGlobal} {
		for _, v := range []string{"create", "patch", "delete", "list", "get"} {
			allowed[strings.Join([]string{"alice", v, "ipgroups", ns, ""}, " ")] = true
			for _, n := range []string{"office", "spare", "scanners"} {
				allowed[strings.Join([]string{"alice", v, "ipgroups", ns, n}, " ")] = true
			}
		}
		allowed[strings.Join([]string{"alice", "create", "accesspolicies", ns, ""}, " ")] = true
		allowed[strings.Join([]string{"alice", "list", "accesspolicies", ns, ""}, " ")] = true
	}
	return mustHandler(t, Config{
		Authn:        fakeAuthn{"alice-token": alice, "bob-token": bob},
		Authz:        allowed,
		Reader:       groupReader(t, objs...),
		Forwarder:    fw,
		Audit:        recorder{audit},
		Log:          logr.Discard(),
		OwnNamespace: groupGlobal,
		Kinds:        map[string]bool{"IPGroup": true},
	}), allowed
}

func TestIPGroupWrites(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	objs := []client.Object{
		group("shop", "office", "192.0.2.0/24"),
		group("shop", "spare"),
		group(groupGlobal, "scanners", "203.0.113.0/24"),
		groupAccess("shop", "p", []v1alpha1.IPGroupRef{{Name: "office"}}, []v1alpha1.IPGroupRef{{Name: "scanners", Namespace: groupGlobal}}),
		// Another tenant naming a group out of its reach is not a user.
		groupAccess("bank", "q", []v1alpha1.IPGroupRef{{Name: "spare", Namespace: "shop"}}, nil),
	}
	h, allowed := groupServer(t, fw, &audit, objs...)

	// Bad entries and descriptions are refused before anything is sent.
	for name, body := range map[string]string{
		"host bits":   `{"metadata":{"namespace":"shop","name":"n"},"spec":{"entries":["192.0.2.1/24"]}}`,
		"not an ip":   `{"metadata":{"namespace":"shop","name":"n"},"spec":{"entries":["example.com"]}}`,
		"line break":  `{"metadata":{"namespace":"shop","name":"n"},"spec":{"description":"a\nb"}}`,
		"bidi":        `{"metadata":{"namespace":"shop","name":"n"},"spec":{"description":"a` + string(rune(0x202e)) + `b"}}`,
		"long":        `{"metadata":{"namespace":"shop","name":"n"},"spec":{"description":"` + strings.Repeat("a", 257) + `"}}`,
		"many":        `{"metadata":{"namespace":"shop","name":"n"},"spec":{"entries":[` + strings.Repeat(`"192.0.2.1",`, 1024) + `"192.0.2.2"]}}`,
		"mapped ipv4": `{"metadata":{"namespace":"shop","name":"n"},"spec":{"entries":["::ffff:192.0.2.1"]}}`,
	} {
		if w := send(h, "POST", "/api/v1/namespaces/shop/ipgroups", "alice-token", "application/json", body); w.Code != 422 {
			t.Errorf("%s: %d: %s", name, w.Code, w.Body)
		}
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused writes reached the API server: %v", fw.calls)
	}

	// The list says who uses each group, from within reach only.
	w := send(h, "GET", "/api/v1/namespaces/shop/ipgroups", "alice-token", "", "")
	var list struct{ Items []ipGroupSummary }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Items) != 2 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	if u := list.Items[0].UsedBy; list.Items[0].Metadata.Name != "office" || len(u) != 1 || u[0] != (groupUse{"shop", "p", "allow"}) {
		t.Errorf("office used by %+v", list.Items[0])
	}
	if list.Items[1].Metadata.Name != "spare" || len(list.Items[1].UsedBy) != 0 || list.Items[1].UsedByCount != 0 {
		t.Errorf("spare used by %+v", list.Items[1])
	}
	if o := list.Items[0]; o.Entries != 1 || len(o.Sample) != 1 || o.UsedByCount != 1 {
		t.Errorf("office summed up as %+v", o)
	}
	// Review L-3: who may list groups but not policies is told neither
	// which policies use a group nor how many; the refusal to delete it
	// gives no number either.
	delete(allowed, strings.Join([]string{"alice", "list", "accesspolicies", "shop", ""}, " "))
	w = send(h, "GET", "/api/v1/namespaces/shop/ipgroups/office", "alice-token", "", "")
	var one ipGroupView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &one) != nil || len(one.UsedBy) != 0 || one.UsedByCount != 0 || len(one.Spec.Entries) != 1 {
		t.Errorf("office without policy rights: %d %s", w.Code, w.Body)
	}
	if w := send(h, "DELETE", "/api/v1/namespaces/shop/ipgroups/office?resourceVersion=5&uid=u-office", "alice-token", "", ""); w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "used by 1") {
		t.Errorf("deleting without policy rights: %d %s", w.Code, w.Body)
	}
	allowed[strings.Join([]string{"alice", "list", "accesspolicies", "shop", ""}, " ")] = true
	// Pages: one group at a time, then the next.
	w = send(h, "GET", "/api/v1/namespaces/shop/ipgroups?limit=1", "alice-token", "", "")
	var page struct {
		Items    []ipGroupSummary
		Continue string
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Continue == "" {
		t.Fatalf("first page: %d %s", w.Code, w.Body)
	}
	w = send(h, "GET", "/api/v1/namespaces/shop/ipgroups?limit=1&continue="+page.Continue, "alice-token", "", "")
	page.Continue = ""
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].Metadata.Name != "spare" || page.Continue != "" {
		t.Errorf("second page: %d %s", w.Code, w.Body)
	}

	// Any signed-in caller learns the global groups' names, not their
	// addresses; an anonymous one nothing.
	w = send(h, "GET", "/api/v1/ipgroups/global", "bob-token", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"scanners"`) || !strings.Contains(w.Body.String(), `"entries":1`) || strings.Contains(w.Body.String(), "203.0.113") {
		t.Errorf("global list: %d %s", w.Code, w.Body)
	}
	if w := send(h, "GET", "/api/v1/ipgroups/global", "", "", ""); w.Code != 401 {
		t.Errorf("anonymous global list: %d", w.Code)
	}
	// Bob may not read shop's groups.
	if w := send(h, "GET", "/api/v1/namespaces/shop/ipgroups", "bob-token", "", ""); w.Code != 403 {
		t.Errorf("bob reads shop's groups: %d", w.Code)
	}

	// A group in use is not deleted; an unused one is.
	if w := send(h, "DELETE", "/api/v1/namespaces/shop/ipgroups/office?resourceVersion=5&uid=u-office", "alice-token", "", ""); w.Code != http.StatusConflict {
		t.Errorf("deleting a group in use: %d %s", w.Code, w.Body)
	}
	if w := send(h, "DELETE", "/api/v1/namespaces/"+groupGlobal+"/ipgroups/scanners?resourceVersion=5&uid=u-scanners", "alice-token", "", ""); w.Code != http.StatusConflict {
		t.Errorf("deleting a global group in use elsewhere: %d %s", w.Code, w.Body)
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused deletes reached the API server: %v", fw.calls)
	}
	if w := send(h, "DELETE", "/api/v1/namespaces/shop/ipgroups/spare?resourceVersion=5&uid=u-spare", "alice-token", "", ""); w.Code != http.StatusNoContent {
		t.Errorf("deleting an unused group: %d %s", w.Code, w.Body)
	}

	// Relaxing marks follow the policies' use of the group.
	audit = nil
	put := func(name, entries string) map[string]any {
		t.Helper()
		body := `{"metadata":{"namespace":"shop","name":"` + name + `","resourceVersion":"5"},"spec":{"entries":[` + entries + `]}}`
		if w := send(h, "PUT", "/api/v1/namespaces/shop/ipgroups/"+name, "alice-token", "application/json", body); w.Code != 200 {
			t.Fatalf("put %s: %d %s", name, w.Code, w.Body)
		}
		for i := len(audit) - 1; i >= 0; i-- {
			var rec map[string]any
			if json.Unmarshal([]byte(audit[i]), &rec) == nil && rec["outcome"] != nil && rec["outcome"] != "intent" {
				return rec
			}
		}
		t.Fatalf("no audit record for %s: %v", name, audit)
		return nil
	}
	if rec := put("office", `"192.0.2.0/24","198.51.100.0/24"`); rec["relaxes"] != true {
		t.Errorf("an address added to an allowed group is not marked: %v", rec)
	}
	// Narrowing an allowed group may bring a merge closed for an allow entry
	// outside a less specific list back within it, opening its routes
	// (review 6 L-1): marked.
	if rec := put("office", `"192.0.2.0/25"`); rec["relaxes"] != true {
		t.Errorf("narrowing an allowed group is not marked: %v", rec)
	}
}

func TestGlobalGroupsAreTheGlobalAdministrators(t *testing.T) {
	g := guardContext{ownNamespace: groupGlobal}
	req := func(a accounts.Account) *http.Request {
		r := httptest.NewRequest("POST", "/", nil)
		return r.WithContext(context.WithValue(r.Context(), userKey, User{Name: a.Name, account: &a}))
	}
	tenant := accounts.Account{Name: "ops", Role: accounts.Admin, Namespaces: []string{"shop", groupGlobal}}
	global := accounts.Account{Name: "root", Role: accounts.Admin, AllNamespaces: true}
	viewer := accounts.Account{Name: "eve", Role: accounts.Viewer, AllNamespaces: true}
	if s, _ := globalGroupGate(req(tenant), g, groupGlobal); s != http.StatusForbidden {
		t.Errorf("an account of some namespaces writes global groups: %d", s)
	}
	if s, _ := globalGroupGate(req(viewer), g, groupGlobal); s != http.StatusForbidden {
		t.Errorf("a viewer writes global groups: %d", s)
	}
	if s, _ := globalGroupGate(req(global), g, groupGlobal); s != 0 {
		t.Errorf("a global administrator is refused: %d", s)
	}
	if s, _ := globalGroupGate(req(tenant), g, "shop"); s != 0 {
		t.Errorf("a tenant is refused its own groups: %d", s)
	}
	// A token is left to Kubernetes RBAC.
	if s, _ := globalGroupGate(httptest.NewRequest("POST", "/", nil), g, groupGlobal); s != 0 {
		t.Errorf("a token caller: %d", s)
	}
}

func TestAccessPolicyGroupReferences(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h, _ := groupServer(t, fw, &audit,
		group("shop", "office", "192.0.2.0/24"),
		group("shop", "bad", "192.0.2.1/24"),
		group("bank", "theirs", "198.51.100.0/24"),
		group(groupGlobal, "scanners", "203.0.113.0/24"),
	)
	body := func(spec string) string {
		return `{"metadata":{"namespace":"shop","name":"p"},"spec":{"targetRef":{"kind":"Namespace"},` + spec + `}}`
	}
	for name, c := range map[string]struct {
		spec string
		want int
		says string
	}{
		"own":          {`"allowGroups":[{"name":"office"}]`, 201, ""},
		"global":       {`"denyGroups":[{"name":"scanners","namespace":"` + groupGlobal + `"}]`, 201, ""},
		"missing":      {`"allowGroups":[{"name":"nope"}]`, 422, "does not exist"},
		"bad entry":    {`"denyGroups":[{"name":"bad"}]`, 422, "host bits"},
		"other tenant": {`"denyGroups":[{"name":"theirs","namespace":"bank"}]`, 422, "out of reach"},
	} {
		w := send(h, "POST", "/api/v1/namespaces/shop/accesspolicies", "alice-token", "application/json", body(c.spec))
		if w.Code != c.want || !strings.Contains(w.Body.String(), c.says) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		// Out of reach says nothing of what the group holds.
		if strings.Contains(w.Body.String(), "198.51.100") {
			t.Errorf("%s: shows another tenant's entries: %s", name, w.Body)
		}
	}
}

func TestGroupReferencesRelax(t *testing.T) {
	ref := func(n string) v1alpha1.IPGroupRef { return v1alpha1.IPGroupRef{Name: n} }
	set := func(allow, deny []v1alpha1.IPGroupRef, entries []string) v1alpha1.AccessPolicySpec {
		return v1alpha1.AccessPolicySpec{Allow: entries, AllowGroups: allow, DenyGroups: deny}
	}
	a, b := ref("a"), ref("b")
	for name, c := range map[string]struct {
		before, after v1alpha1.AccessPolicySpec
		want          bool
	}{
		"allow group added":         {set([]v1alpha1.IPGroupRef{a}, nil, nil), set([]v1alpha1.IPGroupRef{a, b}, nil, nil), true},
		"allow group added to list": {set(nil, nil, []string{"192.0.2.1"}), set([]v1alpha1.IPGroupRef{a}, nil, []string{"192.0.2.1"}), true},
		"allow set by group alone":  {set(nil, nil, nil), set([]v1alpha1.IPGroupRef{a}, nil, nil), false},
		"allow group removed":       {set([]v1alpha1.IPGroupRef{a, b}, nil, nil), set([]v1alpha1.IPGroupRef{a}, nil, nil), false},
		"deny group removed":        {set(nil, []v1alpha1.IPGroupRef{a}, nil), set(nil, nil, nil), true},
		"deny group added":          {set(nil, nil, nil), set(nil, []v1alpha1.IPGroupRef{a}, nil), false},
		"unchanged":                 {set([]v1alpha1.IPGroupRef{a}, []v1alpha1.IPGroupRef{b}, nil), set([]v1alpha1.IPGroupRef{a}, []v1alpha1.IPGroupRef{b}, nil), false},
		// Review 3 L-1: a repeat made the policy invalid (503); fixed, it opens.
		"deny repeat fixed":  {set(nil, []v1alpha1.IPGroupRef{a, a}, nil), set(nil, []v1alpha1.IPGroupRef{a}, nil), true},
		"allow repeat fixed": {set([]v1alpha1.IPGroupRef{a, {Name: "a", Namespace: "shop"}}, nil, nil), set([]v1alpha1.IPGroupRef{a}, nil, nil), true},
		"repeat made":        {set(nil, []v1alpha1.IPGroupRef{a}, nil), set(nil, []v1alpha1.IPGroupRef{a, a}, nil), false},
	} {
		bj, _ := json.Marshal(c.before)
		aj, _ := json.Marshal(c.after)
		if got, _ := accessWrites.relax(bj, aj); got != c.want {
			t.Errorf("%s: relaxes %v, want %v", name, got, c.want)
		}
	}
	// Dropping the only allow group unsets Allow: everyone gets in.
	bj, _ := json.Marshal(set([]v1alpha1.IPGroupRef{a}, nil, nil))
	aj, _ := json.Marshal(set(nil, nil, nil))
	if got, _ := accessWrites.relax(bj, aj); !got {
		t.Error("dropping the allow groups is not marked")
	}
}

// Review H-1 bounds as the API meets them, duplicate references, and review
// L-2: writing a missing or broken group that policies name reopens their
// routes, so it is marked as relaxing.
func TestIPGroupBoundsAndReopening(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	objs := []client.Object{
		groupAccess("shop", "waits", nil, []v1alpha1.IPGroupRef{{Name: "office"}}),
		group("shop", "spare"),
	}
	for i := range kube.MaxGroupsPerNamespace {
		objs = append(objs, group("full", fmt.Sprintf("g%02d", i)))
	}
	for i := range kube.MaxGroupPoliciesPerNamespace {
		objs = append(objs, groupAccess("busy", fmt.Sprintf("p%02d", i), nil, []v1alpha1.IPGroupRef{{Name: "g"}}))
	}
	objs = append(objs, group("busy", "g"))
	h, allowed := groupServer(t, fw, &audit, objs...)
	for _, ns := range []string{"full", "busy"} {
		allowed[strings.Join([]string{"alice", "create", "ipgroups", ns, ""}, " ")] = true
		allowed[strings.Join([]string{"alice", "create", "accesspolicies", ns, ""}, " ")] = true
	}

	// The group a policy is waiting for: created, and marked.
	audit = nil
	body := `{"metadata":{"namespace":"shop","name":"office"},"spec":{"entries":["192.0.2.0/24"]}}`
	if w := send(h, "POST", "/api/v1/namespaces/shop/ipgroups", "alice-token", "application/json", body); w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(strings.Join(audit, "\n"), `"relaxes":true`) {
		t.Errorf("creating a group a deny list waits for is not marked: %v", audit)
	}
	// An unused one is not.
	audit = nil
	body = `{"metadata":{"namespace":"shop","name":"loose"},"spec":{"entries":["192.0.2.0/24"]}}`
	if w := send(h, "POST", "/api/v1/namespaces/shop/ipgroups", "alice-token", "application/json", body); w.Code != 201 {
		t.Fatalf("create unused: %d %s", w.Code, w.Body)
	}
	if strings.Contains(strings.Join(audit, "\n"), `"relaxes":true`) {
		t.Errorf("creating an unused group is marked: %v", audit)
	}

	fw.calls = nil
	for name, c := range map[string]struct{ path, body, says string }{
		"group bound":  {"/api/v1/namespaces/full/ipgroups", `{"metadata":{"namespace":"full","name":"one-more"},"spec":{}}`, "the most it may"},
		"policy bound": {"/api/v1/namespaces/busy/accesspolicies", `{"metadata":{"namespace":"busy","name":"one-more"},"spec":{"targetRef":{"kind":"Namespace"},"denyGroups":[{"name":"g"}]}}`, "the most it may"},
		"repeated":     {"/api/v1/namespaces/shop/accesspolicies", `{"metadata":{"namespace":"shop","name":"twice"},"spec":{"targetRef":{"kind":"Namespace"},"denyGroups":[{"name":"spare"},{"name":"spare","namespace":"shop"}]}}`, "more than once"},
	} {
		if w := send(h, "POST", c.path, "alice-token", "application/json", c.body); w.Code != 422 || !strings.Contains(w.Body.String(), c.says) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if len(fw.calls) != 0 {
		t.Errorf("refused writes were sent: %v", fw.calls)
	}
}

// Review 4 L-4: where the namespace's budget leaves a policy out, a write
// that takes fewer entries may bring it in, and is marked.
func TestBudgetShiftsAreMarked(t *testing.T) {
	var objs []client.Object
	for g := range 8 {
		entries := make([]string, 1024)
		for i := range entries {
			entries[i] = fmt.Sprintf("10.%d.%d.%d", g, i/256, i%256)
		}
		objs = append(objs, group("shop", fmt.Sprintf("g%d", g), entries...))
	}
	var refs []v1alpha1.IPGroupRef
	for g := range 8 {
		refs = append(refs, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%d", g)})
	}
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for p := range 9 {
		pol := groupAccess("shop", fmt.Sprintf("p%d", p), refs[4:], refs[:4])
		pol.CreationTimestamp = metav1.NewTime(at.Add(time.Duration(p) * time.Second))
		objs = append(objs, pol)
	}
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(objs...).Build()
	g := guardContext{rd: c, groups: true, ownNamespace: groupGlobal}
	r := httptest.NewRequest("GET", "/", nil)
	if !budgetLeavesOut(r, g, "shop") {
		t.Fatal("nine policies of 8192 entries fit a budget of 65536")
	}
	// Narrowing a deny list is no relaxing in itself; here it is marked.
	before, _ := json.Marshal(v1alpha1.AccessPolicySpec{TargetRef: v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace}, AllowGroups: refs[4:], DenyGroups: refs[:4]})
	after, _ := json.Marshal(v1alpha1.AccessPolicySpec{TargetRef: v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace}, AllowGroups: refs[4:], DenyGroups: refs[:4], Deny: []string{"192.0.2.1"}})
	if got, _ := accessWrites.relaxIn(r, g, "shop", "p0", before, after); !got {
		t.Error("a write in a namespace the budget leaves a policy of out is not marked")
	}
	if budgetLeavesOut(r, g, groupGlobal) {
		t.Error("a namespace with no policy naming groups leaves one out")
	}
}

// Review 5 L-3: a policy over 4096 entries with its groups is refused; a
// write in its namespace may bring it in, and is marked.
func TestRefusedGroupPoliciesAreMarked(t *testing.T) {
	var objs []client.Object
	var refs []v1alpha1.IPGroupRef
	for g := range 5 {
		entries := make([]string, 1024)
		for i := range entries {
			entries[i] = fmt.Sprintf("10.%d.%d.%d", g, i/256, i%256)
		}
		objs = append(objs, group("shop", fmt.Sprintf("g%d", g), entries...))
		refs = append(refs, v1alpha1.IPGroupRef{Name: fmt.Sprintf("g%d", g)})
	}
	objs = append(objs, groupAccess("shop", "wide", refs, nil))
	c := fake.NewClientBuilder().WithScheme(settingsScheme(t)).WithObjects(objs...).Build()
	g := guardContext{rd: c, groups: true, ownNamespace: groupGlobal}
	if !budgetLeavesOut(httptest.NewRequest("GET", "/", nil), g, "shop") {
		t.Error("a policy of 5120 entries with its groups is not seen as refused")
	}
}
