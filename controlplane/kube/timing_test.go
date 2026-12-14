package kube

import (
	"strings"
	"testing"
	"time"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func TestRuleTiming(t *testing.T) {
	d := func(s string) *gatewayv1.Duration { v := gatewayv1.Duration(s); return &v }
	rr := rule("cart", 8080, "/a", "/b")
	rr.Timeouts = &gatewayv1.HTTPRouteTimeouts{Request: d("1m30s"), BackendRequest: d("10s")}
	rr.Retry = &gatewayv1.HTTPRouteRetry{Codes: []gatewayv1.HTTPRouteRetryStatusCode{503, 503, 502}, Attempts: ptr(3), Backoff: d("250ms")}
	res := Convert(Input{Services: services, Gateway: gateway(listener("http", 80, gatewayv1.NamespacesFromAll, "")), Routes: []*gatewayv1.HTTPRoute{route("shop", "r", 0, nil, rr)}})
	routes := res.Gateway.Listeners[0].Routes
	if len(routes) != 2 {
		t.Fatalf("%d routes\n%s", len(routes), messages(res))
	}
	// Every match of the rule carries it.
	for _, r := range routes {
		if r.RequestTimeout != 90*time.Second || r.BackendRequestTimeout != 10*time.Second || r.Retry == nil ||
			r.Retry.Attempts != 3 || len(r.Retry.Codes) != 2 || r.Retry.Backoff != 250*time.Millisecond {
			t.Errorf("%+v %+v", r, r.Retry)
		}
	}
	if _, err := envoycfg.Generate(res.Gateway); err != nil {
		t.Error(err)
	}
}

// A zero timeout asks for none; the longest allowed stands in. A retry
// stanza without attempts retries once.
func TestRuleTimingDefaults(t *testing.T) {
	zero := gatewayv1.Duration("0s")
	got, reason := ruleTiming(gatewayv1.HTTPRouteRule{
		Timeouts: &gatewayv1.HTTPRouteTimeouts{Request: &zero, BackendRequest: &zero},
		Retry:    &gatewayv1.HTTPRouteRetry{},
	})
	if reason != "" || got.request != envoycfg.MaxRequestTimeout || got.backend != 0 || got.retry.Attempts != 1 || got.retry.Backoff != 0 {
		t.Errorf("%+v %q", got, reason)
	}
	if got, _ := ruleTiming(gatewayv1.HTTPRouteRule{}); got.retry != nil || got.request != 0 {
		t.Errorf("unset: %+v", got)
	}
	// "0s" per try is no per-try timeout, not one longer than the whole.
	ten := gatewayv1.Duration("10s")
	if got, reason := ruleTiming(gatewayv1.HTTPRouteRule{Timeouts: &gatewayv1.HTTPRouteTimeouts{Request: &ten, BackendRequest: &zero}}); reason != "" || got.backend != 0 {
		t.Errorf("backend 0s: %+v %q", got, reason)
	}
}

func TestRuleTimingRefused(t *testing.T) {
	d := func(s string) *gatewayv1.Duration { v := gatewayv1.Duration(s); return &v }
	cases := map[string]gatewayv1.HTTPRouteRule{
		"go syntax":     {Timeouts: &gatewayv1.HTTPRouteTimeouts{Request: d("1.5s")}},
		"negative":      {Timeouts: &gatewayv1.HTTPRouteTimeouts{Request: d("-1s")}},
		"over an hour":  {Timeouts: &gatewayv1.HTTPRouteTimeouts{Request: d("61m")}},
		"backend > all": {Timeouts: &gatewayv1.HTTPRouteTimeouts{Request: d("1s"), BackendRequest: d("2s")}},
		"0 attempts":    {Retry: &gatewayv1.HTTPRouteRetry{Attempts: ptr(0)}},
		"6 attempts":    {Retry: &gatewayv1.HTTPRouteRetry{Attempts: ptr(6)}},
		"4xx":           {Retry: &gatewayv1.HTTPRouteRetry{Codes: []gatewayv1.HTTPRouteRetryStatusCode{404}}},
		"600":           {Retry: &gatewayv1.HTTPRouteRetry{Codes: []gatewayv1.HTTPRouteRetryStatusCode{600}}},
		"long backoff":  {Retry: &gatewayv1.HTTPRouteRetry{Backoff: d("11s")}},
		"bad backoff":   {Retry: &gatewayv1.HTTPRouteRetry{Backoff: d("soon")}},
	}
	for name, r := range cases {
		if _, reason := ruleTiming(r); reason == "" {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(reason, "%!") {
			t.Errorf("%s: %s", name, reason)
		}
	}
}
