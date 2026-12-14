package mgmtapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// fakeForwarder records what would have gone to the API server.
type fakeForwarder struct {
	calls   []string
	err     error
	version string
}

func (f *fakeForwarder) Create(_ context.Context, token, resource, ns string, obj []byte) ([]byte, error) {
	f.calls = append(f.calls, fmt.Sprintf("create %s %s %s %s", token, resource, ns, obj))
	if f.err != nil {
		return nil, f.err
	}
	var o map[string]any
	_ = json.Unmarshal(obj, &o)
	o["metadata"].(map[string]any)["resourceVersion"] = "7"
	return json.Marshal(o)
}

func (f *fakeForwarder) Patch(_ context.Context, token, resource, ns, name string, patch []byte) ([]byte, error) {
	f.calls = append(f.calls, fmt.Sprintf("patch %s %s %s/%s %s", token, resource, ns, name, patch))
	if f.err != nil {
		return nil, f.err
	}
	return []byte(`{"apiVersion":"mxwaf.matrixplus.io/v1alpha1","kind":"WAFPolicy","metadata":{"namespace":"shop","name":"a","resourceVersion":"8"},"spec":{"targetRef":{"kind":"Namespace"}}}`), nil
}

func (f *fakeForwarder) Version(_ context.Context, token, resource, ns, name string) (string, error) {
	f.calls = append(f.calls, fmt.Sprintf("version %s %s %s/%s", token, resource, ns, name))
	return f.version, nil
}

func (f *fakeForwarder) Delete(_ context.Context, token, resource, ns, name, rv, uid string) error {
	f.calls = append(f.calls, fmt.Sprintf("delete %s %s %s/%s %s %s", token, resource, ns, name, rv, uid))
	return f.err
}

func writeServer(t *testing.T, fw *fakeForwarder, audit *[]string) http.Handler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	mode := v1alpha1.ModeBlock
	existing := &v1alpha1.WAFPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "a", ResourceVersion: "5", UID: "u-1"},
		Spec: v1alpha1.WAFPolicySpec{TargetRef: v1alpha1.TargetRef{Kind: v1alpha1.KindNamespace}, Mode: &mode}}
	allowed := fakeAuthz{}
	for _, verb := range []string{"create shop ", "patch shop a", "delete shop a"} {
		v, rest, _ := strings.Cut(verb, " ")
		ns, name, _ := strings.Cut(rest, " ")
		allowed[strings.Join([]string{"alice", v, "wafpolicies", ns, name}, " ")] = true
	}
	return mustHandler(t, Config{
		Authn:     fakeAuthn{"alice-token": alice, "bob-token": bob},
		Authz:     allowed,
		Reader:    fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build(),
		Forwarder: fw,
		Audit:     recorder{audit},
		Log:       logr.Discard(),
	})
}

func send(h http.Handler, method, target, token, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	n := sources.Add(1)
	r.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1234", n>>16&255, n>>8&255, n&255)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const goodCreate = `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"mode":"Off","excludedRules":[]}}`

func TestCreate(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := writeServer(t, fw, &audit)
	const target = "/api/v1/namespaces/shop/wafpolicies"
	for name, c := range map[string]struct {
		token, ctype, body string
		want               int
	}{
		"no permission":    {"bob-token", "application/json", goodCreate, 403},
		"content type":     {"alice-token", "text/plain", goodCreate, 415},
		"too large":        {"alice-token", "application/json", `{"metadata":{},"spec":{"x":"` + strings.Repeat("a", maxBody) + `"}}`, 413},
		"repeated key":     {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"mode":"Block","mode":"Off"}}`, 400},
		"null":             {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"mode":null}}`, 400},
		"case variant":     {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"Mode":"Off"}}`, 400},
		"unknown field":    {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"paranoia":4}}`, 400},
		"nested unknown":   {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace","Name":"x"}}}`, 400},
		"labels":           {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b","labels":{"a":"b"}},"spec":{"targetRef":{"kind":"Namespace"}}}`, 400},
		"other namespace":  {"alice-token", "application/json", `{"metadata":{"namespace":"other","name":"b"},"spec":{"targetRef":{"kind":"Namespace"}}}`, 400},
		"bad name":         {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"B_1"},"spec":{"targetRef":{"kind":"Namespace"}}}`, 400},
		"status":           {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"}},"status":{}}`, 400},
		"apiVersion":       {"alice-token", "application/json", `{"apiVersion":"x","metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"}}}`, 400},
		"wrong value type": {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"maxBodyBytes":"big"}}`, 400},
		"query":            {"alice-token", "application/json", goodCreate, 400},
		"invalid policy":   {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"excludedRules":[949110]}}`, 422},
		// A namespace's ban would hold on every tenant's routes.
		"namespace bans": {"alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"},"behavior":{"mode":"On","score":{"threshold":50,"action":"Ban","banSeconds":600}}}}`, 422},
	} {
		tgt := target
		if name == "query" {
			tgt += "?dryRun=All"
		}
		if w := send(h, "POST", tgt, c.token, c.ctype, c.body); w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.want, w.Body)
		}
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused requests reached the API server: %v", fw.calls)
	}
	w := send(h, "POST", target, "alice-token", "application/json; charset=utf-8", goodCreate)
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// The caller's token, apiVersion and kind added, the spec as sent:
	// the empty list stays an empty list.
	want := `create alice-token wafpolicies shop {"apiVersion":"mxwaf.matrixplus.io/v1alpha1","kind":"WAFPolicy","metadata":{"name":"b","namespace":"shop"},"spec":{"targetRef":{"kind":"Namespace"},"mode":"Off","excludedRules":[]}}`
	if len(fw.calls) != 1 || fw.calls[0] != want {
		t.Errorf("%v", fw.calls)
	}
	// A new policy relaxes nothing of its own; "Off" may weaken what a layer
	// above asks for.
	if last := audit[len(audit)-1]; !strings.Contains(last, `"mayRelaxInherited":true`) || !strings.Contains(last, `"relaxes":false`) || !strings.Contains(last, `"caller":"alice"`) ||
		!strings.Contains(audit[len(audit)-2], `"event":"write intent"`) {
		t.Errorf("audit %v", audit)
	}
	if !strings.Contains(audit[len(audit)-1], `"affectsOtherRoutes":false`) {
		t.Errorf("audit %v", audit[len(audit)-1])
	}
	// Allowed by the installation, the write goes through, marked.
	policy.AllowRouteBehaviorActions(true)
	defer policy.AllowRouteBehaviorActions(false)
	if w := send(h, "POST", target, "alice-token", "application/json", `{"metadata":{"namespace":"shop","name":"c"},"spec":{"targetRef":{"kind":"Namespace"},"behavior":{"mode":"On","score":{"threshold":50,"action":"Ban","banSeconds":600}}}}`); w.Code != 201 {
		t.Fatalf("allowed ban: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(audit[len(audit)-1], `"affectsOtherRoutes":true`) {
		t.Errorf("audit %v", audit[len(audit)-1])
	}
	for _, a := range audit {
		if strings.Contains(a, "alice-token") {
			t.Errorf("a token in the audit record: %s", a)
		}
	}
}

func TestReplaceAndDelete(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := writeServer(t, fw, &audit)
	const item = "/api/v1/namespaces/shop/wafpolicies/a"
	replace := `{"metadata":{"namespace":"shop","name":"a","resourceVersion":"5"},"spec":{"targetRef":{"kind":"Namespace"},"mode":"Observe"}}`
	if w := send(h, "PUT", item, "alice-token", "application/json", strings.Replace(replace, `,"resourceVersion":"5"`, "", 1)); w.Code != 400 {
		t.Errorf("without resourceVersion: %d", w.Code)
	}
	if w := send(h, "PUT", "/api/v1/namespaces/shop/wafpolicies/z", "alice-token", "application/json", replace); w.Code != 403 {
		t.Errorf("another name without permission: %d", w.Code)
	}
	w := send(h, "PUT", item, "alice-token", "application/json", replace)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	want := `patch alice-token wafpolicies shop/a [{"op":"test","path":"/metadata/resourceVersion","value":"5"},{"op":"replace","path":"/spec","value":{"targetRef":{"kind":"Namespace"},"mode":"Observe"}}]`
	if len(fw.calls) != 1 || fw.calls[0] != want {
		t.Errorf("%v", fw.calls)
	}
	// Block to observe relaxes, with the cached version as "before".
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":true`) || !strings.Contains(last, `"before":"{\"targetRef\"`) {
		t.Errorf("audit %s", last)
	}

	for _, q := range []string{"", "?resourceVersion=5", "?resourceVersion=5&uid=u-1&x=1", "?resourceVersion=5&uid=u-1&uid=u-2"} {
		if w := send(h, "DELETE", item+q, "alice-token", "", ""); w.Code != 400 {
			t.Errorf("delete %q: %d", q, w.Code)
		}
	}
	if w := send(h, "DELETE", item+"?resourceVersion=5&uid=u-1", "alice-token", "", ""); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
	if last := fw.calls[len(fw.calls)-1]; last != "delete alice-token wafpolicies shop/a 5 u-1" {
		t.Errorf("%s", last)
	}
}

// What the API server says is never passed on: admission policies may
// write anything into it.
func TestForwardErrors(t *testing.T) {
	gr := schema.GroupResource{Group: "mxwaf.matrixplus.io", Resource: "wafpolicies"}
	for name, c := range map[string]struct {
		err  error
		want int
	}{
		"conflict":     {apierrors.NewConflict(gr, "b", fmt.Errorf("secret detail")), 409},
		"exists":       {apierrors.NewAlreadyExists(gr, "b"), 409},
		"invalid":      {apierrors.NewInvalid(schema.GroupKind{Group: gr.Group, Kind: "WAFPolicy"}, "b", nil), 422},
		"forbidden":    {apierrors.NewForbidden(gr, "b", fmt.Errorf("secret detail")), 403},
		"unauthorized": {apierrors.NewUnauthorized("secret detail"), 401},
		"other":        {fmt.Errorf("dial tcp 10.0.0.1:443: secret detail"), 503},
	} {
		var audit []string
		h := writeServer(t, &fakeForwarder{err: c.err}, &audit)
		w := send(h, "POST", "/api/v1/namespaces/shop/wafpolicies", "alice-token", "application/json", goodCreate)
		if w.Code != c.want || strings.Contains(w.Body.String(), "secret detail") || strings.Contains(w.Body.String(), "10.0.0.1") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if len(audit) != 2 || !strings.Contains(audit[0], `"event":"write intent"`) || !strings.Contains(audit[1], fmt.Sprintf(`"status":%d`, c.want)) {
			t.Errorf("%s: audit %v", name, audit)
		}
	}
}

func TestReadOnlyWithoutForwarder(t *testing.T) {
	h := testServer(t, nil)
	if w := call(h, "POST", "/api/v1/namespaces/shop/wafpolicies", "alice-token"); w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Errorf("%d %q", w.Code, w.Header().Get("Allow"))
	}
}

// The write limit holds back what would reach the API server.
func TestWriteRateLimit(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := writeServer(t, fw, &audit)
	codes := map[int]int{}
	for range 10 {
		codes[send(h, "DELETE", "/api/v1/namespaces/shop/wafpolicies/a?resourceVersion=5&uid=u-1", "alice-token", "", "").Code]++
	}
	if codes[429] == 0 || len(fw.calls) != codes[204] || len(fw.calls) > 6 {
		t.Errorf("%v, %d forwarded", codes, len(fw.calls))
	}
}

// A replace the API server refuses as invalid is a conflict when the object
// has moved on since the caller read it, and stays 422 otherwise.
func TestReplaceInvalidOrConflict(t *testing.T) {
	invalidErr := apierrors.NewInvalid(schema.GroupKind{Group: "mxwaf.matrixplus.io", Kind: "WAFPolicy"}, "a", nil)
	replace := `{"metadata":{"namespace":"shop","name":"a","resourceVersion":"5"},"spec":{"targetRef":{"kind":"Namespace"}}}`
	for version, want := range map[string]int{"9": 409, "5": 422} {
		var audit []string
		h := writeServer(t, &fakeForwarder{err: invalidErr, version: version}, &audit)
		if w := send(h, "PUT", "/api/v1/namespaces/shop/wafpolicies/a", "alice-token", "application/json", replace); w.Code != want {
			t.Errorf("current version %s: %d, want %d", version, w.Code, want)
		}
	}
}

func TestWritesNeedAudit(t *testing.T) {
	if _, err := Handler(Config{Forwarder: &fakeForwarder{}}); err == nil {
		t.Error("writes without an audit sink were accepted")
	}
}

func TestWriteAuditNote(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := writeServer(t, fw, &audit)
	const target = "/api/v1/namespaces/shop/wafpolicies"
	withNote := func(note string) string {
		return `{"metadata":{"namespace":"shop","name":"b"},"spec":{"targetRef":{"kind":"Namespace"}},"audit":` + note + `}`
	}
	for name, note := range map[string]string{
		"not an object":   `"x"`,
		"unknown key":     `{"who":"me"}`,
		"empty reason":    `{"reason":""}`,
		"line break":      `{"reason":"a\n{\"event\":\"write\"}"}`,
		"format char":     `{"reason":"a‮b"}`,
		"long reason":     `{"reason":"` + strings.Repeat("字", maxAuditReason+1) + `"}`,
		"number":          `{"reason":1}`,
		"event with path": `{"event":"../x"}`,
		"event too long":  `{"event":"` + strings.Repeat("a", 129) + `"}`,
	} {
		if w := send(h, "POST", target, "alice-token", "application/json", withNote(note)); w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if len(fw.calls) != 0 {
		t.Fatalf("refused requests reached the API server: %v", fw.calls)
	}
	reason := strings.Repeat("字", maxAuditReason)
	if w := send(h, "POST", target, "alice-token", "application/json", withNote(`{"reason":"`+reason+`","event":"req-1:a.b"}`)); w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	last := audit[len(audit)-1]
	if !strings.Contains(last, `"callerReason":"`+reason+`"`) || !strings.Contains(last, `"callerEvent":"req-1:a.b"`) {
		t.Errorf("audit %s", last)
	}
	// The note is the audit's, not the object's.
	if strings.Contains(fw.calls[0], "callerReason") || strings.Contains(fw.calls[0], "req-1") {
		t.Errorf("the note reached the API server: %s", fw.calls[0])
	}
	// Without a note, no note fields.
	if w := send(h, "POST", target, "alice-token", "application/json", goodCreate); w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; strings.Contains(last, "callerReason") || strings.Contains(last, "callerEvent") {
		t.Errorf("audit %s", last)
	}
}

// Moving a namespace-wide policy onto one route takes it off every other
// route of the namespace.
func TestRetargetRelaxes(t *testing.T) {
	fw := &fakeForwarder{}
	var audit []string
	h := writeServer(t, fw, &audit)
	body := `{"metadata":{"namespace":"shop","name":"a","resourceVersion":"5"},"spec":{"targetRef":{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","name":"unused"},"mode":"Block"}}`
	if w := send(h, "PUT", "/api/v1/namespaces/shop/wafpolicies/a", "alice-token", "application/json", body); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if last := audit[len(audit)-1]; !strings.Contains(last, `"relaxes":true`) {
		t.Errorf("audit %s", last)
	}
	if relaxes, _ := accessWrites.relax([]byte(`{"targetRef":{"kind":"Namespace"}}`), []byte(`{"targetRef":{"group":"gateway.networking.k8s.io","kind":"Gateway","name":"g"}}`)); !relaxes {
		t.Error("retargeting an access policy is not marked")
	}
}

func TestAuditNoteYieldsToSpecs(t *testing.T) {
	var out strings.Builder
	j := NewJSONLines(&out)
	spec := strings.Repeat("x", 6250)
	j.Record(map[string]any{"before": spec, "after": spec, "callerReason": strings.Repeat("<", maxAuditReason), "callerEvent": "r-1"})
	line := out.String()
	if !strings.Contains(line, `"before":"x`) || !strings.Contains(line, `"after":"x`) {
		t.Errorf("the specs gave way to the note: %.200s", line)
	}
	if strings.Contains(line, "callerReason\":") || !strings.Contains(line, `"callerReasonDropped":true`) {
		t.Errorf("note: %.200s", line)
	}
}

func TestAuditReasonCharacters(t *testing.T) {
	for _, r := range []string{"a b", "a b", "a　b", "̀x", "   ", "a b",
		"ㅤ", "ﾠᅠ", "⠀", "a ̶", "a̶̶̶̶", "a͏b", "a️b", "a\U000E0100b", "ab", "a\U0010FFFDb", "\U00013441", "\U0001D159", "\ufffc", ".", "a\u0489", "a\u17b4"} {
		if _, err := parseAuditNote(map[string]any{"reason": r}); err == nil {
			t.Errorf("%q accepted", r)
		}
	}
	for _, r := range []string{"search box takes SQL", "搜索框允许输入 SQL 关键字", "été", "tiể́u", "x <= 1 & y", "སྒྲུབ"} {
		if _, err := parseAuditNote(map[string]any{"reason": r}); err != nil {
			t.Errorf("%q refused: %v", r, err)
		}
	}
}

func TestAuditNoteKeptWhenSpecsHashed(t *testing.T) {
	var out strings.Builder
	spec := strings.Repeat("x", 9000)
	NewJSONLines(&out).Record(map[string]any{"before": spec, "after": spec, "callerReason": "search box", "callerEvent": "r-1"})
	line := out.String()
	if !strings.Contains(line, `"beforeSHA256"`) || !strings.Contains(line, `"callerReason":"search box"`) || strings.Contains(line, "Dropped") {
		t.Errorf("%.300s", line)
	}
}

// Deleting even an empty policy may let a weaker one on the same target win.
func TestDeleteRelaxes(t *testing.T) {
	for _, wk := range []writeKind{wafWrites, accessWrites} {
		if relaxes, _ := wk.relax([]byte(`{"targetRef":{"kind":"Namespace"}}`), nil); !relaxes {
			t.Errorf("%s: deleting an empty policy is not marked", wk.kind)
		}
	}
}
