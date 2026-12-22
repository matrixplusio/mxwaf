package envoycfg

import (
	"errors"
	"slices"
	"testing"
)

func withBench(t *testing.T, b benchSwitches) {
	t.Helper()
	kept := bench
	bench = b
	t.Cleanup(func() { bench = kept })
}

func TestBenchSwitchesParse(t *testing.T) {
	b, err := parseBench(" filters,request-id , waf")
	if err != nil || b != (benchSwitches{filters: true, requestID: true, waf: true}) {
		t.Errorf("%+v %v", b, err)
	}
	if b, err := parseBench(""); err != nil || b != (benchSwitches{}) {
		t.Errorf("unset: %+v %v", b, err)
	}
	for _, v := range []string{"filter", "filters,", "WAF"} {
		if _, err := parseBench(v); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", v, err)
		}
	}
}

// Off by default: the chain is what it always was.
func TestBenchSwitchesOffByDefault(t *testing.T) {
	withBench(t, benchSwitches{})
	hcm := hcmOf(t, wafSample())
	want := []string{rbacFilterName, wafFilterName, corsFilterName, grpcWebFilterName, routerFilterName}
	if got := filterNames(hcm); !slices.Equal(got, want) {
		t.Errorf("filters %v", got)
	}
	if hcm.GenerateRequestId != nil {
		t.Errorf("generate_request_id %v", hcm.GenerateRequestId)
	}
}

func TestBenchFilters(t *testing.T) {
	withBench(t, benchSwitches{filters: true})
	if got := filterNames(hcmOf(t, wafSample())); !slices.Equal(got, []string{wafFilterName, routerFilterName}) {
		t.Errorf("unused filters kept: %v", got)
	}
	// A filter a route has a configuration for stays: leaving it out would
	// skip what the route asks for.
	for name, c := range map[string]struct {
		route Route
		kept  string
	}{
		"access": {Route{Access: &Access{Deny: prefixes("192.0.2.0/24")}}, rbacFilterName},
		"cors":   {Route{CORS: &CORS{AllowOrigins: []CORSOrigin{{Any: true}}, MaxAgeSeconds: 5}}, corsFilterName},
		"grpc":   {Route{GRPC: true, Backend: Backend{Name: "g", Endpoints: []Endpoint{{"10.0.0.1", 80}}, HTTP2: true}}, grpcWebFilterName},
	} {
		got := filterNames(hcmOf(t, filterSample(80, c.route)))
		if !slices.Contains(got, c.kept) {
			t.Errorf("%s: %s left out: %v", name, c.kept, got)
		}
		if len(got) != 3 {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestBenchRequestID(t *testing.T) {
	withBench(t, benchSwitches{requestID: true})
	if v := hcmOf(t, sample()).GenerateRequestId; v == nil || v.Value {
		t.Errorf("no module, logs or tracing: %v", v)
	}
	// Each of these reads the id.
	logged := sample()
	logged.Operations = &Operations{AccessLog: true}
	traced := sample()
	traced.Operations = &Operations{Tracing: &Tracing{Host: "otel.monitoring.svc", Port: 4317, Plaintext: true, SamplingPercent: 1}}
	sent := sample()
	sent.Operations = &Operations{AccessLogService: true}
	for name, g := range map[string]Gateway{"waf": wafSample(), "access log": logged, "tracing": traced, "access log service": sent} {
		if v := hcmOf(t, g).GenerateRequestId; v != nil {
			t.Errorf("%s: generate_request_id %v", name, v)
		}
	}
}

func offSample(lines string) Gateway {
	g := wafSample()
	for i := range g.Listeners[0].Routes {
		g.Listeners[0].Routes[i].WAFConfig = "version 1\nconfig_version 0123456789abcdef\nroute_namespace shop\nroute_name web\nmode off\n"
	}
	g.Listeners[0].Routes[0].WAFConfig += lines
	return g
}

func TestBenchWAF(t *testing.T) {
	withBench(t, benchSwitches{waf: true, requestID: true})
	hcm := hcmOf(t, offSample(""))
	if slices.Contains(filterNames(hcm), wafFilterName) {
		t.Errorf("module kept: %v", filterNames(hcm))
	}
	for _, vh := range hcm.GetRouteConfig().GetVirtualHosts() {
		for _, r := range vh.Routes {
			if _, ok := r.TypedPerFilterConfig[wafFilterName]; ok {
				t.Errorf("route %s keeps the module's configuration", r.Name)
			}
		}
	}
	if v := hcm.GenerateRequestId; v == nil || v.Value {
		t.Errorf("generate_request_id %v", v)
	}
	// Whatever the module still does on a route that is off keeps it.
	challenged := offSample("")
	challenged.Challenge = &Challenge{Host: "10.0.0.50", Port: 8080, WAFConfig: "version 1\nmode observe\n"}
	keys := offSample("")
	keys.WAF.Config += "challenge_key_file /etc/mxwaf/challenge/keys\n"
	for name, g := range map[string]Gateway{
		"inspected":     wafSample(),
		"body limit":    offSample("max_body_bytes 1024\n"),
		"no policy":     offSample("off_reason no_policy\n"),
		"challenge":     challenged,
		"challenge key": keys,
	} {
		hcm := hcmOf(t, g)
		if !slices.Contains(filterNames(hcm), wafFilterName) {
			t.Errorf("%s: module left out", name)
		}
		if hcm.GenerateRequestId != nil {
			t.Errorf("%s: generate_request_id %v", name, hcm.GenerateRequestId)
		}
	}
}
