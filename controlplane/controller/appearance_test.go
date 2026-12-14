package controller

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func appearanceMap(raw string) *corev1.ConfigMap {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "mxwaf-system", Name: "look"}}
	if raw != "" {
		cm.Data = map[string]string{appearance.Key: raw}
	}
	return cm
}

func TestAppearanceRead(t *testing.T) {
	read := func(objs ...client.Object) appearance.Settings {
		t.Helper()
		a := &Appearance{Namespace: "mxwaf-system", Name: "look", Reader: fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).Build()}
		return a.settings(context.Background())
	}
	if s := (*Appearance)(nil).settings(context.Background()); !s.IsZero() {
		t.Error("off")
	}
	if s := read(); !s.IsZero() {
		t.Error("missing gives the defaults")
	}
	if s := read(appearanceMap("")); !s.IsZero() {
		t.Error("empty")
	}
	if s := read(appearanceMap(`{"siteName":"Shop","brandColor":"#00a870"}`)); s.SiteName != "Shop" || s.BrandColor != "#00a870" {
		t.Errorf("%+v", s)
	}
	// Written by hand past the API: the defaults, never a gateway refusing its
	// configuration.
	for _, bad := range []string{`{"siteName":"a\nblock_page_color #000000"}`, `{"brandColor":"red"}`, `{"title":1}`, `not json`} {
		if s := read(appearanceMap(bad)); !s.IsZero() {
			t.Errorf("%s: %+v", bad, s)
		}
	}
}

func listenerText(t *testing.T, r *Reconciler) []byte {
	t.Helper()
	snap := r.Store.Get("infra.edge")
	if snap == nil {
		t.Fatal("no snapshot: the gateway was not built")
	}
	// The module's text is inline in the listeners' filter: raw bytes
	// within their encoding.
	var all []byte
	for _, l := range snap.Resources.Listeners {
		b, err := proto.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	return all
}

// The block page's settings, in any script, reach the gateway's WAF text
// (review H-1: text other than ASCII had every gateway's build fail).
func TestAppearanceInTheGatewayText(t *testing.T) {
	objs := append(objects(), appearanceMap(`{"title":"访问被拒绝","siteName":"示例商城","description":"第一行\n第二行 é","poweredBy":false}`))
	r, c, _ := setup(t, objs...)
	r.Appearance = &Appearance{Namespace: "mxwaf-system", Name: "look", Reader: c}
	reconcileGateway(t, r, "infra", "edge")
	all := listenerText(t, r)
	for _, want := range []string{"block_page_title 访问被拒绝\n", "block_page_brand 示例商城\n", "block_page_message 第一行\\n第二行 é\n", "block_page_brand_line off\n"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Errorf("no %q in the listeners", want)
		}
	}
}

// A look that would keep a gateway from building is left out, counted: the
// gateway keeps taking updates with the module's defaults.
func TestAppearanceNeverStopsAGateway(t *testing.T) {
	objs := append(objects(), appearanceMap(`{"description":"`+strings.Repeat("拦", appearance.MaxDescription)+`"}`))
	r, c, _ := setup(t, objs...)
	r.Appearance = &Appearance{Namespace: "mxwaf-system", Name: "look", Reader: c}
	// Rule files whose lines leave less room than the look takes.
	var rules []dataplane.RuleFile
	for i := 0; ; i++ {
		next := append(rules, dataplane.RuleFile{Path: "/" + strings.Repeat("r", 3990) + fmt.Sprintf("%04d", i)})
		text, err := dataplane.GlobalText(next)
		if err != nil {
			t.Fatal(err)
		}
		if len(text) > envoycfg.MaxWAFText-2000 {
			break
		}
		rules = next
	}
	// Then to within 600 bytes of the limit: the look takes about 1.2 KiB.
	for {
		pad, _ := dataplane.GlobalText(rules)
		room := envoycfg.MaxWAFText - len(pad) - 600 - len("rules /\n")
		if room <= 0 {
			break
		}
		rules = append(rules, dataplane.RuleFile{Path: "/" + strings.Repeat("p", min(room, 4000))})
	}
	r.Rules = rules
	before := testutil.ToFloat64(appearanceErrors.WithLabelValues("build"))
	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}}); err != nil {
		t.Logf("reconcile: %v", err)
	}
	if snap := r.Store.Get("infra.edge"); snap == nil {
		var gw gatewayv1.Gateway
		_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
		t.Fatalf("not built: %+v", gw.Status.Conditions)
	}
	all := listenerText(t, r)
	if bytes.Contains(all, []byte("block_page_message")) {
		t.Error("the look was sent though it does not fit")
	}
	if testutil.ToFloat64(appearanceErrors.WithLabelValues("build")) != before+1 {
		t.Error("not counted")
	}
	// Said in the Gateway's status by a condition of its own, read by type
	// and reason.
	var gw gatewayv1.Gateway
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	cond := meta.FindStatusCondition(gw.Status.Conditions, ConditionPageLook)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != ReasonPageLookLeftOut || cond.ObservedGeneration != gw.Generation {
		t.Fatalf("%+v", gw.Status.Conditions)
	}
	// Once the look fits again, the condition goes.
	r.Rules = []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf"}}
	reconcileGateway(t, r, "infra", "edge")
	_ = c.Get(context.Background(), types.NamespacedName{Namespace: "infra", Name: "edge"}, &gw)
	if meta.FindStatusCondition(gw.Status.Conditions, ConditionPageLook) != nil {
		t.Errorf("still there: %+v", gw.Status.Conditions)
	}
}

// A build that fails for anything else is not taken for the look's doing:
// not built twice, not counted (review 2, L-2).
func TestAppearanceNotBlamedForOtherFailures(t *testing.T) {
	objs := append(objects(), appearanceMap(`{"title":"拦截"}`))
	r, c, _ := setup(t, objs...)
	r.Appearance = &Appearance{Namespace: "mxwaf-system", Name: "look", Reader: c}
	r.Rules = []dataplane.RuleFile{{Path: "not/absolute"}}
	before := testutil.ToFloat64(appearanceErrors.WithLabelValues("build"))
	_, _ = r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "infra", Name: "edge"}})
	if r.Store.Get("infra.edge") != nil {
		t.Fatal("built with a bad rule file")
	}
	if testutil.ToFloat64(appearanceErrors.WithLabelValues("build")) != before {
		t.Error("counted as the look's doing")
	}
}

// A change of the settings rebuilds this controller's Gateways alone, and
// nothing else on the ConfigMap rebuilds any.
func TestAppearanceEventsOnlyOurGateways(t *testing.T) {
	r, _, _ := setup(t, objects()...)
	var mu sync.Mutex
	var got []string
	r.Appearance = &Appearance{throttle: newGatewayThrottle(time.Hour, func(key string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, key)
	})}
	h := r.appearanceEvents()
	q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	defer q.ShutDown()
	ctx := context.Background()
	before, after := appearanceMap(`{"siteName":"a"}`), appearanceMap(`{"siteName":"b"}`)
	relabelled := before.DeepCopy()
	relabelled.Labels = map[string]string{"x": "y"}
	h.Update(ctx, event.TypedUpdateEvent[*corev1.ConfigMap]{ObjectOld: before, ObjectNew: relabelled}, q)
	h.Create(ctx, event.TypedCreateEvent[*corev1.ConfigMap]{Object: before, IsInInitialList: true}, q)
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if len(got) != 0 {
		t.Errorf("unchanged settings rebuilt %v", got)
	}
	mu.Unlock()
	h.Update(ctx, event.TypedUpdateEvent[*corev1.ConfigMap]{ObjectOld: before, ObjectNew: after}, q)
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	slices.Sort(got)
	// infra/foreign is of another controller's class.
	if len(got) == 0 || slices.Contains(got, "infra/foreign") || !slices.Contains(got, "infra/edge") {
		t.Errorf("rebuilt %v", got)
	}
	if q.Len() != 0 {
		t.Errorf("enqueued directly, past the throttle: %d", q.Len())
	}
}
