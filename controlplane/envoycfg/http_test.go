package envoycfg

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
)

// rawHCM is the first listener's connection manager, guards included.
func rawHCM(t *testing.T, g Gateway) *hcmv3.HttpConnectionManager {
	t.Helper()
	res, err := generateStatic(g)
	if err != nil {
		t.Fatal(err)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	if err := res.Listeners[0].FilterChains[0].Filters[0].GetTypedConfig().UnmarshalTo(hcm); err != nil {
		t.Fatal(err)
	}
	return hcm
}

// methodGuardRefuses says whether the guard's matchers, all of which must
// hold, answer m with 405, as Envoy reads them.
func methodGuardRefuses(t *testing.T, g Gateway, m string) bool {
	t.Helper()
	vh := rawHCM(t, g).GetRouteConfig().VirtualHosts[0]
	refused := true
	for _, h := range vh.Routes[1].Match.Headers {
		sm := h.GetStringMatch()
		var hit bool
		switch {
		case sm.GetSafeRegex() != nil:
			if !regexFits(sm.GetSafeRegex().Regex) {
				t.Fatalf("guard regex does not fit: %q", sm.GetSafeRegex().Regex)
			}
			hit = regexp.MustCompile(sm.GetSafeRegex().Regex).MatchString(m)
		default:
			hit = sm.GetExact() == m
		}
		if h.Name != ":method" || !h.InvertMatch {
			t.Fatalf("matcher %v", h)
		}
		refused = refused && !hit
	}
	return refused
}

func TestOpenedMethodsPassTheGuard(t *testing.T) {
	g := sample()
	g.HTTP.ExtraMethods = []string{"PROPFIND", "MKCOL"}
	for _, m := range []string{"PROPFIND", "MKCOL", "GET", "OPTIONS"} {
		if methodGuardRefuses(t, g, m) {
			t.Errorf("%s refused", m)
		}
	}
	for _, m := range []string{"TRACE", "CONNECT", "COPY", "propfind", "PROPFINDX", "PROPFIND "} {
		if !methodGuardRefuses(t, g, m) {
			t.Errorf("%q let through", m)
		}
	}
	for _, vh := range rawHCM(t, g).GetRouteConfig().VirtualHosts {
		if v := vh.Routes[1].ResponseHeadersToAdd[0].Header.Value; v != "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, PROPFIND, MKCOL" {
			t.Errorf("allow %q", v)
		}
	}
	// Nothing opened: the guard is the expression alone, as before.
	if hs := rawHCM(t, sample()).GetRouteConfig().VirtualHosts[0].Routes[1].Match.Headers; len(hs) != 1 || !methodGuardRefuses(t, sample(), "PROPFIND") {
		t.Errorf("default guard %v", hs)
	}
}

func TestEveryOpenableMethodCanBeOpened(t *testing.T) {
	g := sample()
	g.HTTP.ExtraMethods = slices.Clone(OpenableMethods)
	for _, m := range OpenableMethods {
		if methodGuardRefuses(t, g, m) {
			t.Errorf("%s refused", m)
		}
	}
	if !methodGuardRefuses(t, g, "TRACE") {
		t.Error("TRACE let through")
	}
}

func TestDangerousMethodsCannotBeOpened(t *testing.T) {
	for _, m := range []string{"TRACE", "TRACK", "CONNECT", "PRI", "PURGE", "DEBUG", "propfind", "PROP FIND", "GET", "OPTIONS", ""} {
		g := sample()
		g.HTTP.ExtraMethods = []string{m}
		if len(g.Validate()) == 0 {
			t.Errorf("%q was opened", m)
		}
	}
	g := sample()
	g.HTTP.ExtraMethods = []string{"COPY", "COPY"}
	if len(g.Validate()) == 0 {
		t.Error("a method opened twice was accepted")
	}
}

func TestHTTP10OnlyWhenOpened(t *testing.T) {
	if h1 := hcmOf(t, sample()).HttpProtocolOptions; h1.AcceptHttp_10 {
		t.Error("HTTP/1.0 accepted by default")
	}
	g := sample()
	g.HTTP.HTTP10 = true
	h1 := hcmOf(t, g).HttpProtocolOptions
	// No default host: a request without Host is refused, not given one.
	if !h1.AcceptHttp_10 || h1.DefaultHostForHttp_10 != "" || h1.AllowChunkedLength || h1.GetAllowAbsoluteUrl().GetValue() || h1.AllowCustomMethods {
		t.Errorf("%v", h1)
	}
	// The authority guard still leads every virtual host.
	for _, vh := range rawHCM(t, g).GetRouteConfig().VirtualHosts {
		if vh.Routes[0].Name != guardPrefix+"bad-authority" {
			t.Errorf("%s: %s first", vh.Name, vh.Routes[0].Name)
		}
	}
}

func TestErrorPagesOnGatewayErrorsOnly(t *testing.T) {
	if lr := hcmOf(t, sample()).LocalReplyConfig; lr == nil || len(lr.Mappers) != mapperCount {
		t.Errorf("without error pages: %v", lr)
	}
	g := sample()
	page := "<p>%REQ(cookie)% unavailable</p>"
	g.HTTP.ErrorPages = []Response{{Status: 503, ContentType: "text/html", Body: page}, {Status: 404, ContentType: "application/json", Body: `{"error":"not found"}`}}
	lr := hcmOf(t, g).LocalReplyConfig
	// The two pages set come first and win; the installation's page keeps
	// the other two statuses, and a 503 set has no line of its own.
	if lr == nil || len(lr.Mappers) != 2+mapperCount-1 || lr.BodyFormat != nil {
		t.Fatalf("%v", lr)
	}
	m := lr.Mappers[1]
	if m.StatusCode.GetValue() != 503 || m.Body.GetInlineString() != page {
		t.Errorf("mapper %v", m)
	}
	// The page is a body, never a format: "%REQ(cookie)%" stays text.
	if f := m.BodyFormatOverride.GetTextFormatSource().GetInlineString(); f != "%LOCAL_REPLY_BODY%" || m.BodyFormatOverride.ContentType != "text/html; charset=utf-8" {
		t.Errorf("format %q %q", f, m.BodyFormatOverride.ContentType)
	}
	and := m.Filter.GetAndFilter().GetFilters()
	if len(and) != 3 || and[0].GetStatusCodeFilter().GetComparison().GetValue().GetDefaultValue() != 503 {
		t.Fatalf("filter %v", m.Filter)
	}
	flags := and[1].GetResponseFlagFilter().GetFlags()
	// The WAF's and authentication's own replies carry none of these.
	for _, f := range []string{"UAEX", "RL", "RLSE", "DPE", "DI", "FI"} {
		if slices.Contains(flags, f) {
			t.Errorf("flag %s maps a reply that is not the gateway's error", f)
		}
	}
	if !slices.Contains(flags, "NR") || !slices.Contains(flags, "UH") {
		t.Errorf("flags %v", flags)
	}
	if h := and[2].GetHeaderFilter().GetHeader(); h.Name != "content-type" || !h.InvertMatch || !h.TreatMissingHeaderAsEmpty || h.GetStringMatch().GetPrefix() != "application/grpc" {
		t.Errorf("gRPC is not left out: %v", h)
	}
	var names []string
	for _, h := range m.HeadersToAdd {
		names = append(names, h.Header.Key+"="+h.Header.Value)
	}
	if strings.Join(names, ",") != "x-content-type-options=nosniff,cache-control=no-store" {
		t.Errorf("headers %v", names)
	}
}

func TestErrorPagesAreBounded(t *testing.T) {
	ok := Response{Status: 503, ContentType: "text/html", Body: "x"}
	for name, pages := range map[string][]Response{
		"401":       {{Status: 401, ContentType: "text/html", Body: "x"}},
		"403":       {{Status: 403, ContentType: "text/html", Body: "x"}},
		"500":       {{Status: 500, ContentType: "text/html", Body: "x"}},
		"twice":     {ok, ok},
		"oversized": {{Status: 503, ContentType: "text/html", Body: strings.Repeat("a", MaxErrorPageBody+1)}},
		"not utf-8": {{Status: 503, ContentType: "text/html", Body: "\xff"}},
		"empty":     {{Status: 503, ContentType: "text/html"}},
		"svg":       {{Status: 503, ContentType: "image/svg+xml", Body: "x"}},
	} {
		g := sample()
		g.HTTP.ErrorPages = pages
		if len(g.Validate()) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	g := sample()
	g.HTTP.ErrorPages = []Response{{Status: 503, ContentType: "text/plain", Body: strings.Repeat("a", MaxErrorPageBody)}}
	if p := g.Validate(); len(p) != 0 {
		t.Error(p)
	}
}

func directSample(d Response) Gateway {
	return Gateway{
		Name:      "edge",
		WAF:       &WAFFilter{Config: "version 1\nrules /etc/mxwaf/rules.conf\n"},
		Listeners: []Listener{{Name: "http", Port: 80, Routes: []Route{{Name: "r", PathPrefix: "/", DirectResponse: &d, WAFConfig: "version 1\nmode observe\n"}}}},
	}
}

func TestDirectResponse(t *testing.T) {
	body := `{"down":"%REQ(cookie)%"}`
	r := entry(t, directSample(Response{Status: 503, ContentType: "application/json", Body: body}))
	d := r.GetDirectResponse()
	// A plain body, never a format: nothing of the request goes into it.
	if d.GetStatus() != 503 || d.GetBody().GetInlineString() != body || d.BodyFormat != nil {
		t.Fatalf("%v", d)
	}
	var headers []string
	for _, h := range r.ResponseHeadersToAdd {
		headers = append(headers, h.Header.Key+"="+h.Header.Value)
	}
	if strings.Join(headers, ",") != "x-content-type-options=nosniff,content-type=application/json" {
		t.Errorf("headers %v", headers)
	}
	// Inspected like any routed request, unlike a route that answers 500.
	if _, ok := r.TypedPerFilterConfig[wafFilterName]; !ok {
		t.Error("no WAF configuration on the route")
	}
	if strings.Contains(r.TypedPerFilterConfig[wafFilterName].String(), "disabled") {
		t.Error("WAF off on a direct response")
	}
	empty := entry(t, directSample(Response{Status: 204, ContentType: "text/plain"}))
	if empty.GetDirectResponse().GetStatus() != 204 || empty.GetDirectResponse().Body != nil {
		t.Errorf("%v", empty.GetDirectResponse())
	}
}

func TestDirectResponseIsChecked(t *testing.T) {
	base := Response{Status: 200, ContentType: "text/plain", Body: "ok"}
	with := func(f func(*Route)) Gateway {
		g := directSample(base)
		f(&g.Listeners[0].Routes[0])
		return g
	}
	for name, g := range map[string]Gateway{
		"302":          directSample(Response{Status: 302, ContentType: "text/plain"}),
		"101":          directSample(Response{Status: 101, ContentType: "text/plain"}),
		"999":          directSample(Response{Status: 999, ContentType: "text/plain"}),
		"204 body":     directSample(Response{Status: 204, ContentType: "text/plain", Body: "x"}),
		"oversized":    directSample(Response{Status: 200, ContentType: "text/plain", Body: strings.Repeat("a", MaxDirectResponseBody+1)}),
		"no type":      directSample(Response{Status: 200, Body: "x"}),
		"script type":  directSample(Response{Status: 200, ContentType: "application/javascript", Body: "x"}),
		"not utf-8":    directSample(Response{Status: 200, ContentType: "text/plain", Body: "\xc3"}),
		"backend":      with(func(r *Route) { r.Backend = backend("web", "10.0.0.1") }),
		"redirect":     with(func(r *Route) { r.Redirect = &Redirect{Status: 302} }),
		"mirror":       with(func(r *Route) { r.Mirrors = []Mirror{{Backend: backend("m", "10.0.0.2"), PerMillion: 1}} }),
		"grpc":         with(func(r *Route) { r.GRPC = true }),
		"content-type": with(func(r *Route) { r.ResponseHeaders = HeaderMods{Set: []Header{{"content-type", "text/html"}}} }),
		"nosniff off":  with(func(r *Route) { r.ResponseHeaders = HeaderMods{Remove: []string{"x-content-type-options"}} }),
	} {
		if len(g.Validate()) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
}

// An API client gets a line for the gateway's own 5xx, not the proxy's words
// on why the backend could not be reached; a backend's own 5xx is no local
// reply, and a status with a page set keeps that page.
func TestGatewayErrorLines(t *testing.T) {
	lines := func(g Gateway) map[uint32]string {
		out := map[uint32]string{}
		for _, m := range hcmOf(t, g).LocalReplyConfig.Mappers {
			and := m.Filter.GetAndFilter().GetFilters()
			// Status and flags alone: no content type keeps the proxy's words.
			if m.BodyFormatOverride.GetContentType() != "text/plain; charset=utf-8" || len(and) != 2 {
				continue
			}
			code := and[0].GetStatusCodeFilter().GetComparison().GetValue().GetDefaultValue()
			if code == 0 || len(and[1].GetResponseFlagFilter().GetFlags()) == 0 {
				continue
			}
			out[code] = m.Body.GetInlineString()
		}
		return out
	}
	got := lines(sample())
	want := map[uint32]string{502: "Bad gateway.\n", 503: "Service unavailable.\n", 504: "Gateway timeout.\n"}
	if !maps.Equal(got, want) {
		t.Errorf("lines %v", got)
	}
	g := sample()
	g.HTTP.ErrorPages = []Response{{Status: 503, ContentType: "text/html", Body: "x"}}
	if got := lines(g); got[503] != "" || got[502] == "" {
		t.Errorf("with a 503 page: %v", got)
	}
}
