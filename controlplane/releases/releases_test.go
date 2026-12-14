package releases

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
)

var t0 = time.Unix(1_800_000_000, 0)

func rel(network string, at int64) dataplane.Release {
	return dataplane.Release{Network: netip.MustParsePrefix(network), Before: at}
}

func TestAddPrunesAt24Hours(t *testing.T) {
	now := t0.Unix()
	keep := int64(Keep / time.Second)
	old := []dataplane.Release{rel("192.0.2.0/24", now-keep), rel("198.51.100.0/24", now-keep+1)}
	out, err := Add(old, rel("203.0.113.0/24", now))
	if err != nil {
		t.Fatal(err)
	}
	if got := Encode(out); got != fmt.Sprintf("198.51.100.0/24 %d\n203.0.113.0/24 %d\n", now-keep+1, now) {
		t.Errorf("%q", got)
	}
	// Expired ones are still sent until the next write prunes them, and no
	// rebuild is waited for: it would update the listener for nothing.
	send, ahead := Current(old, t0)
	if len(send) != 2 || len(ahead) != 0 {
		t.Errorf("current: %v %v", send, ahead)
	}
	if d := Next(old, t0); d != 0 {
		t.Errorf("next %v", d)
	}
	if live := Live(old, t0); len(live) != 1 || live[0].Network.String() != "198.51.100.0/24" {
		t.Errorf("live: %v", live)
	}
}

// The same network again is a new release: its time moves, no second entry.
func TestAddSameNetworkUpdatesItsTime(t *testing.T) {
	out, err := Add([]dataplane.Release{rel("203.0.113.0/24", 100), rel("192.0.2.0/24", 200)}, rel("203.0.113.0/24", 300))
	if err != nil {
		t.Fatal(err)
	}
	if got := Encode(out); got != "192.0.2.0/24 200\n203.0.113.0/24 300\n" {
		t.Errorf("%q", got)
	}
}

func TestAddRefusesWhenFull(t *testing.T) {
	now := t0.Unix()
	var full []dataplane.Release
	for i := range MaxEntries {
		full = append(full, rel(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), now))
	}
	if _, err := Add(full, rel("203.0.113.0/24", now)); !errors.Is(err, ErrFull) {
		t.Errorf("1025th: %v", err)
	}
	// One already there is only moved, and still fits.
	if _, err := Add(full, rel("10.0.0.0/24", now+1)); err != nil {
		t.Errorf("again: %v", err)
	}
	// Every IPv4 entry fits the byte budget, whatever its length.
	var longest []dataplane.Release
	for i := range MaxEntries - 1 {
		longest = append(longest, rel(fmt.Sprintf("255.255.%d.%d/32", i/256, i%256), 9_999_999_999))
	}
	if _, err := Add(longest, rel("255.255.255.255/32", 9_999_999_999)); err != nil {
		t.Errorf("1024 longest IPv4: %v", err)
	}
	// Long IPv6 lines reach the bytes first.
	var v6 []dataplane.Release
	n := 0
	for {
		r := rel(fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:%x/128", n), now)
		next, err := Add(v6, r)
		if err != nil {
			if !errors.Is(err, ErrFull) {
				t.Fatal(err)
			}
			break
		}
		v6, n = next, n+1
	}
	if n >= MaxEntries || bytesOf(v6) > MaxBytes {
		t.Errorf("%d IPv6 releases, %d bytes", n, bytesOf(v6))
	}
}

// What cannot be read is said, line by line; nothing is left out quietly.
func TestDecode(t *testing.T) {
	rs, problems := Decode("203.0.113.0/24 5\n\n2001:db8::/48 7\n")
	if len(problems) != 0 || len(rs) != 2 || rs[1] != rel("2001:db8::/48", 7) {
		t.Fatalf("%v %v", rs, problems)
	}
	for _, bad := range []string{
		"203.0.113.0/24", "203.0.113.1/24 5", "10.0.0.0/8 5", "203.0.113.0/24 -1", "203.0.113.0/24 05",
		"203.0.113.0/24 x", "::ffff:203.0.113.0/120 5", "203.0.113.0/24  5", "2001:DB8::/48 5", "203.0.113.7 5",
	} {
		rs, problems := Decode(bad + "\n192.0.2.0/24 1\n")
		if len(problems) != 1 || !strings.HasPrefix(problems[0], "line 1:") || len(rs) != 1 {
			t.Errorf("%q: %v %v", bad, rs, problems)
		}
	}
}

func TestCurrentHoldsBackWhatIsAhead(t *testing.T) {
	now := t0.Unix()
	send, ahead := Current([]dataplane.Release{rel("192.0.2.0/24", now+30), rel("198.51.100.0/24", now)}, t0)
	if len(send) != 1 || send[0].Before != now || len(ahead) != 1 || ahead[0].Before != now+30 {
		t.Errorf("%v %v", send, ahead)
	}
	if d := Next([]dataplane.Release{rel("192.0.2.0/24", now+30)}, t0); d != 30*time.Second {
		t.Errorf("next %v", d)
	}
}

func TestKey(t *testing.T) {
	a := Key(types.NamespacedName{Namespace: "a-b", Name: "c"})
	b := Key(types.NamespacedName{Namespace: "a", Name: "b-c"})
	if a == b || len(a) > 253 || !strings.HasPrefix(a, "gw-") || a != Key(types.NamespacedName{Namespace: "a-b", Name: "c"}) {
		t.Errorf("%s %s", a, b)
	}
}

func testClient(t *testing.T, funcs *interceptor.Funcs, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...)
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	return b.Build()
}

var (
	edge  = types.NamespacedName{Namespace: "infra", Name: "edge"}
	other = types.NamespacedName{Namespace: "infra", Name: "other"}
)

func emptyMap(data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "rel"}, Data: data}
}

func TestStoreReleases(t *testing.T) {
	now := t0
	c := testClient(t, nil, emptyMap(nil))
	s := &Store{Client: c, Namespace: "ns", Name: "rel", Now: func() time.Time { return now }}
	ctx := context.Background()
	got, err := s.Release(ctx, edge, "203.0.113.7")
	if err != nil || got != rel("203.0.113.7/32", t0.Unix()) {
		t.Fatalf("%v %v", got, err)
	}
	now = t0.Add(time.Minute)
	for _, x := range []struct {
		gw  types.NamespacedName
		net string
	}{{edge, "2001:db8::/48"}, {edge, "203.0.113.7"}, {other, "192.0.2.0/24"}} {
		if _, err := s.Release(ctx, x.gw, x.net); err != nil {
			t.Fatal(err)
		}
	}
	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: "ns", Name: "rel"}, &cm); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("gateway infra/edge\n203.0.113.7/32 %d\n2001:db8::/48 %d\n", now.Unix(), now.Unix())
	if cm.Data[Key(edge)] != want || len(cm.Data) != 2 {
		t.Errorf("%+v", cm.Data)
	}
	if gws := Gateways(&cm); len(gws) != 2 {
		t.Errorf("%v", gws)
	}
	list, err := s.List(ctx, edge)
	if err != nil || len(list) != 2 {
		t.Errorf("%v %v", list, err)
	}
	if _, err := s.Release(ctx, edge, "10.0.0.0/8"); err == nil {
		t.Error("too wide a network stored")
	}
	if list, err := s.List(ctx, types.NamespacedName{Namespace: "infra", Name: "none"}); err != nil || list != nil {
		t.Errorf("a gateway without any: %v %v", list, err)
	}
	// A day later nothing is listed, though it stays stored until written.
	now = t0.Add(Keep + time.Minute)
	if list, err := s.List(ctx, edge); err != nil || len(list) != 0 {
		t.Errorf("after a day: %v %v", list, err)
	}
}

// The chart makes the ConfigMap; the control plane may not.
func TestStoreWithoutItsConfigMap(t *testing.T) {
	s := &Store{Client: testClient(t, nil), Namespace: "ns", Name: "rel"}
	if _, err := s.Release(context.Background(), edge, "203.0.113.0/24"); !errors.Is(err, ErrMissing) {
		t.Errorf("release: %v", err)
	}
	if _, err := s.List(context.Background(), edge); !errors.Is(err, ErrMissing) {
		t.Errorf("list: %v", err)
	}
}

// All Gateways share one object: past its bound a release is refused, after
// the other Gateways' expired entries, and only those, are pruned.
func TestStoreBoundsTheWholeObject(t *testing.T) {
	ctx := context.Background()
	data := map[string]string{}
	filler := func(i int, at int64) (types.NamespacedName, string) {
		gw := types.NamespacedName{Namespace: "fill", Name: fmt.Sprintf("g%d", i)}
		var b strings.Builder
		b.WriteString("gateway fill/" + gw.Name + "\n")
		for j := range 1000 {
			fmt.Fprintf(&b, "10.%d.%d.0/24 %d\n", j/256, j%256, at)
		}
		return gw, b.String()
	}
	n := 0
	for dataBytes(data) < MaxObjectBytes-30<<10 {
		gw, v := filler(n, t0.Unix())
		data[Key(gw)] = v
		n++
	}
	c := testClient(t, nil, emptyMap(data))
	s := &Store{Client: c, Namespace: "ns", Name: "rel", Now: func() time.Time { return t0 }}
	for i := 0; ; i++ {
		_, err := s.Release(ctx, edge, fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:%x", i))
		if errors.Is(err, ErrStoreFull) {
			break
		}
		if err != nil || i > MaxEntries {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if _, err := s.Release(ctx, other, "203.0.113.0/24"); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("another gateway: %v", err)
	}
	// Once the others have expired, they give way.
	s.Now = func() time.Time { return t0.Add(Keep) }
	if _, err := s.Release(ctx, other, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	var cm corev1.ConfigMap
	_ = c.Get(ctx, client.ObjectKey{Namespace: "ns", Name: "rel"}, &cm)
	if len(cm.Data) != 1 || dataBytes(cm.Data) > MaxObjectBytes {
		t.Errorf("%d keys, %d bytes", len(cm.Data), dataBytes(cm.Data))
	}
}

// A change made by another writer in between is read again, not overwritten;
// a conflict that does not end is returned as one.
func TestStoreRetriesOnConflict(t *testing.T) {
	ctx := context.Background()
	conflicts, always := 0, false
	funcs := &interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if always || conflicts == 0 {
			conflicts++
			if !always {
				// Another replica got there first.
				var theirs corev1.ConfigMap
				if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), &theirs); err != nil {
					return err
				}
				theirs.Data = map[string]string{Key(edge): fmt.Sprintf("gateway infra/edge\n192.0.2.0/24 %d\n", t0.Unix())}
				if err := cl.Update(ctx, &theirs); err != nil {
					return err
				}
			}
			return apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, obj.GetName(), errors.New("changed"))
		}
		return cl.Update(ctx, obj, opts...)
	}}
	c := testClient(t, funcs, emptyMap(nil))
	s := &Store{Client: c, Namespace: "ns", Name: "rel", Now: func() time.Time { return t0 }}
	if _, err := s.Release(ctx, edge, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	list, err := s.List(ctx, edge)
	if err != nil || len(list) != 2 || conflicts != 1 {
		t.Errorf("%v %v %d", list, err, conflicts)
	}
	always = true
	if _, err := s.Release(ctx, edge, "198.51.100.0/24"); !apierrors.IsConflict(err) {
		t.Errorf("spent retries: %v", err)
	}
}

func TestStoreRefusesWhatIsNotItsOwn(t *testing.T) {
	ctx := context.Background()
	for name, data := range map[string]map[string]string{
		"another gateway's": {Key(edge): "gateway infra/other\n"},
		"no owner":          {Key(edge): "203.0.113.0/24 1\n"},
		"a bad line":        {Key(edge): "gateway infra/edge\n0.0.0.0/0 1\n"},
	} {
		s := &Store{Client: testClient(t, nil, emptyMap(data)), Namespace: "ns", Name: "rel", Now: func() time.Time { return t0 }}
		if _, err := s.Release(ctx, edge, "203.0.113.0/24"); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: release %v", name, err)
		}
		if _, err := s.List(ctx, edge); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: list %v", name, err)
		}
	}
	// One whose key is not its own names no Gateway to rebuild.
	if gws := Gateways(emptyMap(map[string]string{"gw-x": "gateway infra/edge\n"})); len(gws) != 0 {
		t.Errorf("%v", gws)
	}
}
