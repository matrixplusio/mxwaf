package mgmtapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"k8s.io/client-go/rest"
)

// What reaches the API server: the caller's token and nothing of the
// control plane's, never an impersonation, and no redirect followed.
func TestForwarderSendsOnlyTheCallersToken(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	redirected := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		redirected = true
		mu.Unlock()
	}))
	defer other.Close()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization")+"|"+r.Header.Get("Impersonate-User"))
		mu.Unlock()
		if r.Method == http.MethodPatch {
			http.Redirect(w, r, other.URL+"/stolen", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"apiVersion":"mxwaf.matrixplus.io/v1alpha1","kind":"WAFPolicy","metadata":{"name":"a","namespace":"shop","resourceVersion":"1"}}`))
	}))
	defer api.Close()

	// The control plane's own configuration, credentials and all.
	cfg := &rest.Config{
		Host: api.URL, BearerToken: "control-plane-token", Username: "admin", Password: "secret",
		Impersonate:     rest.ImpersonationConfig{UserName: "system:admin"},
		TLSClientConfig: rest.TLSClientConfig{Insecure: true},
	}
	f, err := NewKubeForwarder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := f.Create(ctx, "caller-a", "wafpolicies", "shop", []byte(`{"apiVersion":"mxwaf.matrixplus.io/v1alpha1","kind":"WAFPolicy","metadata":{"name":"a","namespace":"shop"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Version(ctx, "caller-b", "wafpolicies", "shop", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Patch(ctx, "caller-c", "wafpolicies", "shop", "a", []byte(`[]`)); err == nil {
		t.Error("a redirect was taken as success")
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"Bearer caller-a|", "Bearer caller-b|", "Bearer caller-c|"}
	if len(seen) != len(want) {
		t.Fatalf("%v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("request %d carried %q, want %q", i, seen[i], want[i])
		}
	}
	if redirected {
		t.Error("the redirect was followed")
	}
}

// Every resource the API writes reaches the API server: a kind missing here
// answers 503 for every write, which a fake forwarder does not show.
func TestEveryWrittenResourceIsWritable(t *testing.T) {
	for _, k := range []policyKind{wafPolicies, accessPolicies, authPolicies, routes, ipGroups} {
		if _, ok := writable[k.resource]; !ok {
			t.Errorf("%s is written through the API but not forwarded", k.resource)
		}
	}
}
