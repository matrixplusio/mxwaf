package mgmtapi

import (
	"encoding/json"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

func TestHostQuota(t *testing.T) {
	h, _, _ := hostServer(t)
	if w := hostAsk(h, "GET", "/api/v1/quota", "", ""); w.Code != 401 {
		t.Fatalf("signed out: %d %s", w.Code, w.Body)
	}
	if w := hostAsk(h, "GET", "/api/v1/quota?x=1", testSession, ""); w.Code != 400 {
		t.Fatalf("query: %d", w.Code)
	}
	w := hostAsk(h, "GET", "/api/v1/quota", viewerSession, "")
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var v quotaView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Total) != 1 || v.Total[0] != (quotaUse{Kind: "gateways_total", Used: 1, Limit: fileconfig.MaxGateways}) {
		t.Errorf("total: %+v", v.Total)
	}
	if len(v.Namespaces) != 1 || v.Namespaces[0].Namespace != fileconfig.Namespace {
		t.Fatalf("namespaces: %+v", v.Namespaces)
	}
	want := map[string]quotaUse{
		"listeners":      {Kind: "listeners", Used: 1, Limit: envoycfg.MaxListeners},
		"routes":         {Kind: "routes", Used: 1, Limit: envoycfg.MaxRoutes},
		"hostnames":      {Kind: "hostnames", Used: 1, Limit: envoycfg.MaxTotalHostnames},
		"backends":       {Kind: "backends", Used: 1, Limit: envoycfg.MaxTotalClusters},
		"endpoints":      {Kind: "endpoints", Used: 1, Limit: envoycfg.MaxTotalEndpoints},
		"access_entries": {Kind: "access_entries", Used: 0, Limit: envoycfg.MaxGatewayAccessEntries},
	}
	got := v.Namespaces[0].Quotas
	if len(got) != len(want) {
		t.Fatalf("quotas: %+v", got)
	}
	for _, q := range got {
		if want[q.Kind] != q {
			t.Errorf("%s: got %+v, want %+v", q.Kind, q, want[q.Kind])
		}
	}
}

// Access entries are counted where the access rules are resolved, in the
// snapshot: the parsed model holds none.
func TestHostQuotaAccessEntries(t *testing.T) {
	doc := `{"gateways":[{"name":"edge","access":{"deny":["203.0.113.0/24","198.51.100.0/24"]},"listeners":[{"name":"http","port":8080,"routes":[
	{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":8080}]},"access":{"allow":["192.0.2.0/24"]}}]}]}]}`
	gws, err := fileconfig.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.Build(snapshot.FromFile(gws[0], []dataplane.RuleFile{{Path: "/etc/mxwaf/rules.conf"}}))
	if err != nil {
		t.Fatal(err)
	}
	if snap.AccessEntries == 0 {
		t.Fatal("the snapshot counts no access entries")
	}
	for _, u := range fileQuotaUses([]FileGateway{{Gateway: gws[0], Snapshot: snap}}) {
		if u.Kind == "access_entries" && u.Used != snap.AccessEntries {
			t.Errorf("quota shows %d access entries, the gateway holds %d", u.Used, snap.AccessEntries)
		}
	}
}

// A gateway not built yet has its access entries said unknown, not 0.
func TestHostQuotaAccessEntriesUnknown(t *testing.T) {
	gws, err := fileconfig.Parse([]byte(`{"gateways":[{"name":"edge","listeners":[{"name":"http","port":8080,"routes":[
	{"name":"web","pathPrefix":"/","backend":{"name":"web","endpoints":[{"host":"10.0.0.1","port":8080}]}}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range fileQuotaUses([]FileGateway{{Gateway: gws[0]}}) {
		if u.Kind == "access_entries" && !u.Unknown {
			t.Errorf("no snapshot, yet known: %+v", u)
		}
		if u.Kind != "access_entries" && u.Unknown {
			t.Errorf("%s unknown though taken from the file", u.Kind)
		}
	}
}
