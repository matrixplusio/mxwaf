package fileconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Relaxation is one way a configuration file loosens protection against
// the one it replaces.
type Relaxation struct {
	// Where is "gateway", "gateway/route" or "gateway/listener".
	Where string
	What  string
}

// Relaxations lists what after loosens against before, both as Parse gives
// them: what a route's WAF and access lists end up as, the proxies and
// load balancers trusted to say who the client is, what reaches a backend
// unchecked, and what the protocol guards let through. It errs on the side
// of listing: a change it cannot rank counts. A route or gateway that is
// new is compared with the built-in defaults, so one added with the WAF off
// or an exclusion is listed too. Anything removed, renamed or matching
// other requests counts as well: the traffic it took goes to whatever else
// matches, which may check less, and names alone cannot tell (review H-1).
func Relaxations(before, after []Gateway) []Relaxation {
	var out []Relaxation
	old := make(map[string]Gateway, len(before))
	for _, g := range before {
		old[g.Model.Name] = g
	}
	// Endpoints any route of any gateway in effect sends to (review5 H-4,
	// H-6): worked out once.
	used := map[string]bool{}
	for _, g := range before {
		addEndpoints(used, g.Model)
	}
	now := make(map[string]bool, len(after))
	for _, g := range after {
		now[g.Model.Name] = true
		b, seen := old[g.Model.Name]
		out = append(out, gatewayRelaxations(b, seen, g, used, caDigests{})...)
	}
	for _, g := range before {
		if !now[g.Model.Name] {
			out = append(out, Relaxation{Where: g.Model.Name, What: "gateway removed or renamed: its routes, lists and settings no longer apply"})
		}
	}
	slices.SortStableFunc(out, func(a, b Relaxation) int { return strings.Compare(a.Where, b.Where) })
	return out
}

func gatewayRelaxations(before Gateway, seen bool, after Gateway, used map[string]bool, cas caDigests) []Relaxation {
	name := after.Model.Name
	var out []Relaxation
	add := func(where, format string, args ...any) {
		out = append(out, Relaxation{Where: where, What: fmt.Sprintf(format, args...)})
	}
	if wider := notCovered(after.Model.TrustedProxies, before.Model.TrustedProxies); len(wider) > 0 {
		add(name, "trusted proxies added (they may say who the client is): %s", joinPrefixes(wider))
	}
	// Either way: without a proxy trusted, the clients behind it all show
	// as its address, which the access lists then match (review6 H-1).
	if fewer := notCovered(before.Model.TrustedProxies, after.Model.TrustedProxies); len(fewer) > 0 {
		add(name, "trusted proxies removed (clients behind them show as the proxy's address): %s", joinPrefixes(fewer))
	}
	if wider := notCovered(proxyFrom(after.Model), proxyFrom(before.Model)); len(wider) > 0 {
		add(name, "PROXY protocol accepted from: %s", joinPrefixes(wider))
	}
	if seen {
		// Explicit, not left to how gatewayRest happens to write it (L-2).
		if fewer := notCovered(proxyFrom(before.Model), proxyFrom(after.Model)); len(fewer) > 0 {
			add(name, "PROXY protocol no longer taken from: %s (clients behind them show as the load balancer's address)", joinPrefixes(fewer))
		}
		for path, n := range after.Definitions {
			// A changed digest may no longer match the file, and one that
			// does not is a problem the context layer is skipped for
			// (review6 L-3, review8 H-1): either counts.
			d, had := before.Definitions[path]
			switch {
			case n.Problem != "" && (!had || n.Problem != d.Problem || n.Skip != d.Skip):
				add(name, "interface definition will not be used, the context layer is skipped: %s", n.Problem)
			case had && n.SHA256 != d.SHA256:
				add(name, "interface definition %s changed", path)
			}
		}
	}
	if after.Model.AllowLoopbackBackends && !before.Model.AllowLoopbackBackends {
		add(name, "backends on the gateway's own host allowed")
	}
	// Path and header handling decide what the WAF and route matching see;
	// any change counts, as which way is weaker depends on the backend.
	if seen && pathHandling(after.Model.Settings) != pathHandling(before.Model.Settings) {
		add(name, "path or header handling changed: %s → %s", pathHandling(before.Model.Settings), pathHandling(after.Model.Settings))
	}
	// Listener parameters, each against what was in force: longer or
	// larger lets a client hold more, or longer; shorter and smaller are
	// left to their owner (user 2026-12-21). Unset is the built-in value,
	// so clearing one set below the default counts too.
	for _, w := range widenedListener(before.Model.Settings, after.Model.Settings) {
		add(name, "listener parameter %s", w)
	}
	if m := missing(after.Model.HTTP.ExtraMethods, before.Model.HTTP.ExtraMethods); len(m) > 0 {
		add(name, "methods allowed beyond the protocol guards: %s", strings.Join(m, ","))
	}
	if after.Model.HTTP.HTTP10 && !before.Model.HTTP.HTTP10 {
		add(name, "HTTP/1.0 allowed")
	}

	// The gateway's own layers, compared on their own whether or not a
	// route takes anything from them: a new route may (review7 H-1, H-2).
	// A new gateway's are compared with the defaults.
	for _, r := range layerOf(after.Policies, name).RelaxedFrom(layerOf(before.Policies, name)) {
		add(name, "gateway WAF %s: %s → %s", r.Field, r.From, r.To)
	}
	for _, r := range layerOf(after.Access, name).RelaxedFrom(layerOf(before.Access, name)) {
		add(name, "gateway access %s: %s → %s", r.Field, r.From, r.To)
	}
	// Deny entries layer by layer, each list read once (review7 H-3): an
	// entry gone from the merge is gone from one of them.
	newDeny := map[string]policy.Policy[policy.AccessSpec]{}
	for _, p := range after.Access {
		newDeny[p.Meta.Name] = p
	}
	for _, p := range before.Access {
		if gone := missingPrefixes(p.Spec.Deny, newDeny[p.Meta.Name].Spec.Deny); len(gone) > 0 {
			where := name
			if p.Meta.Target.Scope != policy.ScopeGateway {
				where += "/" + p.Meta.Target.Name
			}
			add(where, "access deny entries removed: %s", strings.Join(gone, ","))
		}
	}

	oldWAF := effectiveWAF(before)
	oldAccess := effectiveAccess(before)
	newAccess := effectiveAccessEntries(after)
	newWAF := effectiveWAFEntries(after)
	redirects := redirectRoutes(after)
	for route, e := range newWAF {
		where := name + "/" + route
		// A redirect reaches no backend: its WAF mode and access lists
		// guard nothing, so a forwarding route turned into one is not
		// also a weaker WAF (the change itself is listed by topology).
		if redirects[route] {
			continue
		}
		if b, ok := oldWAF[route]; ok {
			for _, r := range e.Spec.RelaxedFrom(b) {
				add(where, "WAF %s: %s → %s", r.Field, r.From, r.To)
			}
		} else {
			// New: against the gateway's setting and the defaults, once per
			// field (a field relaxed against both is one change).
			listed := map[string]bool{}
			gwLayer := fromGateway(e.Source, e.Shadowed)
			for _, r := range e.Relaxations {
				// Against the gateway's layer, not the defaults it may be
				// set looser than: the layer is compared above (review6
				// L-4, review7 H-1).
				if gwLayer && r.Against == policy.AgainstDefaults {
					continue
				}
				if !listed[r.Field] {
					listed[r.Field] = true
					add(where, "new route, WAF %s: %s → %s", r.Field, r.From, r.To)
				}
			}
			if e.Spec.Mode == policy.ModeOff && !listed["mode"] {
				add(where, "new route with the WAF off")
			}
		}
		a := newAccess[route]
		if b, ok := oldAccess[route]; ok {
			for _, r := range a.Spec.RelaxedFrom(b) {
				add(where, "access %s: %s → %s", r.Field, r.From, r.To)
			}
		} else {
			// New: its own list against the gateway's, as for the WAF.
			gwLayer := fromGateway(a.Source, a.Shadowed)
			for _, r := range a.Relaxations {
				if !(gwLayer && r.Against == policy.AgainstDefaults) {
					add(where, "new route, access %s: %s → %s", r.Field, r.From, r.To)
				}
			}
		}
	}

	for route := range oldWAF {
		if _, ok := newWAF[route]; !ok {
			add(name+"/"+route, "route removed or renamed: the requests it took go to whatever else matches")
		}
	}
	if seen {
		out = append(out, topology(name, before.Model, after.Model, used, cas)...)
	} else {
		// Its listeners and routes may take any request and reach any
		// backend (review5 H-1).
		add(name, "gateway added: its listeners, routes and TCP forwarding are new")
	}
	if after.Model.AllowLoopbackBackends {
		// Allowed for the whole gateway: every route that newly sends to this
		// host counts, not only the first (review L-2).
		oldLoop := loopbackRoutes(before.Model)
		for route := range loopbackRoutes(after.Model) {
			if !oldLoop[route] {
				add(name+"/"+route, "route sends to a backend on the gateway's own host")
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Relaxation) int { return strings.Compare(a.Where, b.Where) })
	return out
}

// widenedListener names the listener parameters after sets longer or
// larger than before, unset ones read as the built-in values.
func widenedListener(before, after policy.GatewaySettings) []string {
	d := envoycfg.ListenerDefaults()
	b, a := d.WithListener(before), d.WithListener(after)
	var out []string
	dur := func(name string, x, y *time.Duration) {
		if *y > *x {
			out = append(out, fmt.Sprintf("%s longer: %s → %s", name, *x, *y))
		}
	}
	num := func(name string, x, y *uint32) {
		if *y > *x {
			out = append(out, fmt.Sprintf("%s larger: %d → %d", name, *x, *y))
		}
	}
	dur("connectTimeout", b.ConnectTimeout, a.ConnectTimeout)
	dur("idleConnectionTimeout", b.IdleConnectionTimeout, a.IdleConnectionTimeout)
	dur("requestHeadersTimeout", b.RequestHeadersTimeout, a.RequestHeadersTimeout)
	dur("streamIdleTimeout", b.StreamIdleTimeout, a.StreamIdleTimeout)
	num("http2.connectionWindowBytes", b.ConnectionWindowBytes, a.ConnectionWindowBytes)
	num("http2.maxConcurrentStreams", b.MaxConcurrentStreams, a.MaxConcurrentStreams)
	num("maxRequestHeaders", b.MaxRequestHeaders, a.MaxRequestHeaders)
	return out
}

func pathHandling(s policy.GatewaySettings) string {
	return fmt.Sprintf("normalizePath=%v mergeSlashes=%v escapedSlashes=%v underscoreHeaders=%v", s.NormalizePath, s.MergeSlashes, s.EscapedSlashes, s.UnderscoreHeaders)
}

func proxyFrom(g envoycfg.Gateway) []netip.Prefix {
	if g.Operations == nil || !g.Operations.ProxyProtocol {
		return nil
	}
	if len(g.Operations.ProxyProtocolFrom) == 0 {
		// From anyone: wider than any list.
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	}
	return g.Operations.ProxyProtocolFrom
}

// notCovered are the prefixes of after no prefix of before covers.
// notCovered are the prefixes of after no prefix of before holds. Each is
// looked up by its own prefixes, at most 129, not against every one of
// before (review6 H-2).
func notCovered(after, before []netip.Prefix) []netip.Prefix {
	held := make(map[netip.Prefix]bool, len(before))
	for _, b := range before {
		held[b.Masked()] = true
	}
	var out []netip.Prefix
	for _, p := range after {
		covered := false
		for bits := p.Bits(); bits >= 0 && !covered; bits-- {
			q, err := p.Addr().Prefix(bits)
			covered = err == nil && held[q]
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

// missingPrefixes are the entries of before after no longer covers.
func missingPrefixes(before, after []string) []string {
	parse := func(l []string) []netip.Prefix {
		out := make([]netip.Prefix, 0, len(l))
		for _, s := range l {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p)
			} else if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		return out
	}
	gone := notCovered(parse(before), parse(after))
	out := make([]string, len(gone))
	for i, p := range gone {
		out[i] = p.String()
	}
	return out
}

func missing(after, before []string) []string {
	var out []string
	for _, s := range after {
		if !slices.Contains(before, s) {
			out = append(out, s)
		}
	}
	return out
}

func effectiveWAFEntries(g Gateway) map[string]policy.Effective[policy.WAFSpec] {
	eff, _ := policy.Resolve(g.Policies, g.Attachments)
	out := make(map[string]policy.Effective[policy.WAFSpec], len(eff))
	for _, e := range eff {
		out[e.Attachment.Route.Name] = e
	}
	return out
}

func effectiveWAF(g Gateway) map[string]policy.WAFSpec {
	out := map[string]policy.WAFSpec{}
	for r, e := range effectiveWAFEntries(g) {
		out[r] = e.Spec
	}
	return out
}

func effectiveAccessEntries(g Gateway) map[string]policy.Effective[policy.AccessSpec] {
	eff, _ := policy.Resolve(g.Access, g.Attachments)
	out := make(map[string]policy.Effective[policy.AccessSpec], len(eff))
	for _, e := range eff {
		out[e.Attachment.Route.Name] = e
	}
	return out
}

// layerOf is the gateway's own policy over the defaults, or the defaults.
func layerOf[S policy.Spec[S]](ps []policy.Policy[S], gw string) S {
	for _, p := range ps {
		if p.Meta.Target.Scope == policy.ScopeGateway && p.Meta.Target.Name == gw {
			return p.Spec.WithDefaults()
		}
	}
	var zero S
	return zero.WithDefaults()
}

// fromGateway: a route's merge takes from the gateway's layer.
func fromGateway(source *policy.Meta, shadowed []policy.Meta) bool {
	if source != nil && source.Target.Scope == policy.ScopeGateway {
		return true
	}
	for _, m := range shadowed {
		if m.Target.Scope == policy.ScopeGateway {
			return true
		}
	}
	return false
}

func effectiveAccess(g Gateway) map[string]policy.AccessSpec {
	eff, _ := policy.Resolve(g.Access, g.Attachments)
	out := make(map[string]policy.AccessSpec, len(eff))
	for _, e := range eff {
		out[e.Attachment.Route.Name] = e.Spec
	}
	return out
}

// loopbackRoutes are the routes, HTTP and TCP, with a backend on this host.
func loopbackRoutes(g envoycfg.Gateway) map[string]bool {
	out := map[string]bool{}
	loop := func(b envoycfg.Backend) bool {
		for _, e := range b.Endpoints {
			// As the resolver reads names: case and a final dot aside,
			// anything under localhost is this host (review2 L-N1).
			if h := strings.TrimSuffix(strings.ToLower(e.Host), "."); h == "localhost" || strings.HasSuffix(h, ".localhost") {
				return true
			}
			if a, err := netip.ParseAddr(e.Host); err == nil && a.Unmap().IsLoopback() {
				return true
			}
		}
		return false
	}
	for _, l := range g.Listeners {
		for _, r := range l.Routes {
			if loop(r.Backend) {
				out[r.Name] = true
			}
			for _, w := range r.Split {
				if loop(w.Backend) {
					out[r.Name] = true
				}
			}
		}
		if l.L4 != nil {
			for _, r := range l.L4.Routes {
				for _, w := range r.Backends {
					if loop(w.Backend) {
						out[l.Name+" TCP route "+r.Name] = true
					}
				}
			}
		}
	}
	return out
}

// topology lists what changes how requests and connections are routed:
// any change to a listener, an existing route or their order, and any
// route added unless it is a site of its own. Which of these loosen
// protection is not judged: the gateway's routing has too many inputs to
// mirror (reviews 2 to 4), so what is not known to be safe is listed
// (user 2026-12-19). WAF and access lists, compared above, are not part
// of a route here, nor certificate content: a renewal changes neither.
func topology(gw string, before, after envoycfg.Gateway, used map[string]bool, cas caDigests) []Relaxation {
	var out []Relaxation
	add := func(where, format string, args ...any) {
		out = append(out, Relaxation{Where: gw + where, What: fmt.Sprintf(format, args...)})
	}
	if gatewayRest(before) != gatewayRest(after) {
		add("", "gateway settings changed (connections, errors pages, WebSocket or timeouts)")
	}
	oldL := map[string]envoycfg.Listener{}
	// Where each route was, to tell one moved from a new one (review5 H-2).
	wasOn := map[string]string{}
	for _, l := range before.Listeners {
		oldL[l.Name] = l
		for _, r := range l.Routes {
			wasOn[r.Name] = l.Name
		}
	}
	newL := map[string]bool{}
	for _, l := range after.Listeners {
		newL[l.Name] = true
		o, ok := oldL[l.Name]
		if !ok {
			add("/"+l.Name, "listener added")
			continue
		}
		if listenerChanged(o, l) {
			add("/"+l.Name, "listener changed: port, HTTPS or TCP routes")
		}
		out = append(out, routeChanges(gw, o, l, wasOn, used, cas)...)
	}
	for _, l := range before.Listeners {
		if !newL[l.Name] {
			add("/"+l.Name, "listener removed or renamed")
		}
	}
	return out
}

// routeChanges compares the HTTP routes of a listener kept by name.
func routeChanges(gw string, o, l envoycfg.Listener, wasOn map[string]string, used map[string]bool, cas caDigests) []Relaxation {
	var out []Relaxation
	add := func(where, format string, args ...any) {
		out = append(out, Relaxation{Where: gw + where, What: fmt.Sprintf(format, args...)})
	}
	old := map[string]envoycfg.Route{}
	for _, r := range o.Routes {
		old[r.Name] = r
	}
	hosts := newHostIndex(o.Routes)
	var kept []envoycfg.Route
	for _, r := range l.Routes {
		was, ok := old[r.Name]
		switch {
		case ok && routeKey(was, cas) != routeKey(r, cas):
			add("/"+r.Name, "route changed: %s", routeDiff(was, r, cas))
		case ok:
		case wasOn[r.Name] != "":
			// Gone from where it was: what it took there goes elsewhere.
			add("/"+r.Name, "route moved from listener %s", wasOn[r.Name])
		case refuses(r):
		case !ownSite(r, hosts, used):
			add("/"+r.Name, "route added where it may take requests of others, or to a backend others use")
		}
		if ok {
			kept = append(kept, r)
		}
	}
	// Equally specific routes rank in file order: the kept ones in another
	// order may trade requests.
	order := func(rs []envoycfg.Route) []string {
		rs = slices.Clone(rs)
		slices.SortStableFunc(rs, func(a, b envoycfg.Route) int { return a.Order - b.Order })
		names := make([]string, len(rs))
		for i, r := range rs {
			names[i] = r.Name
		}
		return names
	}
	isKept := make(map[string]bool, len(kept))
	for _, r := range kept {
		isKept[r.Name] = true
	}
	var was []envoycfg.Route
	for _, r := range o.Routes {
		if isKept[r.Name] {
			was = append(was, r)
		}
	}
	if !slices.Equal(order(was), order(kept)) {
		add("/"+l.Name, "routes in another order in the file")
	}
	return out
}

// routeKey is a route as routing sees it, without its place in the file,
// what is derived from the policies, or certificate content.
func routeKey(r envoycfg.Route, cas caDigests) string {
	r.Order, r.Owner, r.Index = 0, "", 0
	// A CA stands as its digest, worked out once per bundle: backends share
	// one, and writing it out per route took seconds (review6 H-3).
	r.Backend = cas.backend(r.Backend)
	if len(r.Split) > 0 {
		r.Split = slices.Clone(r.Split)
		for i := range r.Split {
			r.Split[i].Backend = cas.backend(r.Split[i].Backend)
		}
	}
	if len(r.Mirrors) > 0 {
		r.Mirrors = slices.Clone(r.Mirrors)
		for i := range r.Mirrors {
			r.Mirrors[i].Backend = cas.backend(r.Mirrors[i].Backend)
		}
	}
	// A set: the order names are written in does not matter (review5 L-2).
	r.Hostnames, r.ExcludeHostnames = sortedHosts(r.Hostnames), sortedHosts(r.ExcludeHostnames)
	r.WAFConfig, r.KeepWAF, r.Access, r.AuthPending = "", false, nil, false
	b, _ := json.Marshal(r)
	return string(b)
}

// routeDiff names what of a changed route differs, for the message only.
func routeDiff(a, b envoycfg.Route, cas caDigests) string {
	part := func(r envoycfg.Route, match bool) string {
		m := envoycfg.Route{Hostnames: r.Hostnames, ExcludeHostnames: r.ExcludeHostnames, PathPrefix: r.PathPrefix, PathExact: r.PathExact, Method: r.Method, Headers: r.Headers, Query: r.Query}
		if !match {
			m = envoycfg.Route{Backend: r.Backend, Split: r.Split, Mirrors: r.Mirrors, InvalidWeight: r.InvalidWeight, NoBackend: r.NoBackend}
		}
		return routeKey(m, cas)
	}
	var out []string
	if part(a, true) != part(b, true) {
		out = append(out, "what it matches")
	}
	if part(a, false) != part(b, false) {
		out = append(out, "its backends or their certificate checks")
	}
	if len(out) == 0 {
		return "how it answers or forwards"
	}
	return strings.Join(out, ", ")
}

// listenerChanged: the listener's port, TCP routes or client certificate
// check differ, or a server name it had a certificate for is gone. A
// certificate added for a new server name is what a new HTTPS site takes;
// which secret a chain names is not compared, nor the secret's content.
func listenerChanged(o, l envoycfg.Listener) bool {
	rest := func(l envoycfg.Listener) string {
		l.Routes = nil
		if l.TLS != nil {
			t := *l.TLS
			t.Chains = nil
			l.TLS = &t
		}
		b, _ := json.Marshal(l)
		return string(b)
	}
	if rest(o) != rest(l) {
		return true
	}
	if o.TLS == nil {
		return false
	}
	names := map[string]bool{}
	for _, c := range l.TLS.Chains {
		names[normHost(c.ServerName)] = true
	}
	for _, c := range o.TLS.Chains {
		if !names[normHost(c.ServerName)] {
			return true
		}
	}
	return false
}

// redirectRoutes names the gateway's routes that answer with a redirect.
func redirectRoutes(g Gateway) map[string]bool {
	out := map[string]bool{}
	for _, l := range g.Model.Listeners {
		for _, r := range l.Routes {
			if r.Redirect != nil {
				out[r.Name] = true
			}
		}
	}
	return out
}

// refuses: a route added that answers every request it takes with an
// error itself, or sends it from plain HTTP to HTTPS on the same host and
// path, so it gives nobody more than before: no backend is reached.
func refuses(r envoycfg.Route) bool {
	if len(r.Mirrors) > 0 {
		return false
	}
	return r.DirectResponse != nil && r.DirectResponse.Status >= 400 ||
		r.Redirect != nil && r.Redirect.Hostname == "" && r.Redirect.Path == nil
}

// gatewayRest is the gateway without what is compared on its own above,
// derived when built, or certificate content.
var emptyOperations = func() string {
	b, _ := json.Marshal(envoycfg.Operations{})
	return string(b)
}()

func gatewayRest(g envoycfg.Gateway) string {
	g.Name, g.TrustedProxies, g.AllowLoopbackBackends = "", nil, false
	g.Settings.NormalizePath, g.Settings.MergeSlashes, g.Settings.EscapedSlashes, g.Settings.UnderscoreHeaders = 0, 0, 0, 0
	// Compared on their own (widenedListener): tightening one is no change
	// to judge, and the default written out is no change at all.
	g.Settings.ConnectTimeout, g.Settings.IdleConnectionTimeout, g.Settings.RequestHeadersTimeout, g.Settings.StreamIdleTimeout = nil, nil, nil, nil
	g.Settings.ConnectionWindowBytes, g.Settings.MaxConcurrentStreams, g.Settings.MaxRequestHeaders = nil, nil, nil
	g.WAF, g.Listeners, g.Secrets, g.Challenge = nil, nil, nil, nil
	g.HTTP.ExtraMethods, g.HTTP.HTTP10 = nil, false
	if g.Operations != nil {
		o := *g.Operations
		o.ProxyProtocol, o.ProxyProtocolFrom = false, nil
		g.Operations = &o
		if b, _ := json.Marshal(o); string(b) == emptyOperations {
			g.Operations = nil
		}
	}
	b, _ := json.Marshal(g)
	return string(b)
}

// ownSite: a route added that takes no request another route of the
// listener may take, and sends to no backend another route uses: names
// only, none another route's names may share, no loopback.
func ownSite(r envoycfg.Route, hosts hostIndex, used map[string]bool) bool {
	if len(r.Hostnames) == 0 || hosts.any {
		return false
	}
	for _, h := range r.Hostnames {
		if h = normHost(h); h == "*" || hosts.meets(h) {
			return false
		}
	}
	// A name may resolve to a backend another route uses: only an address
	// is known to be unused (review5 M-1).
	ends := func(b envoycfg.Backend) bool {
		for _, e := range b.Endpoints {
			a, err := netip.ParseAddr(e.Host)
			if err != nil || used[endpointKey(e.Host, e.Port)] || a.Unmap().IsLoopback() {
				return true
			}
		}
		return false
	}
	if ends(r.Backend) {
		return false
	}
	for _, w := range r.Split {
		if ends(w.Backend) {
			return false
		}
	}
	for _, m := range r.Mirrors {
		if ends(m.Backend) {
			return false
		}
	}
	return true
}

func normHost(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }

// endpointKey writes an address as the generator sends it (review5 H-4).
func endpointKey(host string, port uint32) string {
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a.Unmap(), uint16(port)).String()
	}
	return fmt.Sprintf("%s:%d", normHost(host), port)
}

func sortedHosts(hs []string) []string {
	if len(hs) == 0 {
		return hs
	}
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = normHost(h)
	}
	slices.Sort(out)
	return out
}

// addEndpoints puts in out the endpoints any route of the gateway sends
// to, HTTP or TCP.
func addEndpoints(out map[string]bool, g envoycfg.Gateway) {
	put := func(b envoycfg.Backend) {
		for _, e := range b.Endpoints {
			out[endpointKey(e.Host, e.Port)] = true
		}
	}
	for _, l := range g.Listeners {
		for _, r := range l.Routes {
			put(r.Backend)
			for _, w := range r.Split {
				put(w.Backend)
			}
			for _, m := range r.Mirrors {
				put(m.Backend)
			}
		}
		if l.L4 != nil {
			for _, r := range l.L4.Routes {
				for _, w := range r.Backends {
					put(w.Backend)
				}
			}
		}
	}
}

// hostIndex answers in time linear in a name's labels whether it may
// share a name with a listener's routes.
type hostIndex struct {
	any      bool            // a route takes any host
	exact    map[string]bool // names
	wild     map[string]bool // ".suffix" of "*.suffix"
	suffixes map[string]bool // every ".suffix" of the names and wildcards
}

func newHostIndex(routes []envoycfg.Route) hostIndex {
	x := hostIndex{exact: map[string]bool{}, wild: map[string]bool{}, suffixes: map[string]bool{}}
	for _, r := range routes {
		if len(r.Hostnames) == 0 {
			x.any = true
		}
		for _, h := range r.Hostnames {
			h = normHost(h)
			if h == "*" {
				x.any = true // review5 H-5
				continue
			}
			if strings.HasPrefix(h, "*.") {
				h = h[1:]
				x.wild[h] = true
			} else {
				x.exact[h] = true
			}
			for _, sfx := range dotSuffixes(h) {
				x.suffixes[sfx] = true
			}
		}
	}
	return x
}

// dotSuffixes of "a.b.c" are ".b.c" and ".c"; of ".b.c", ".b.c" and ".c".
func dotSuffixes(h string) []string {
	var out []string
	for i := strings.IndexByte(h, '.'); i >= 0; {
		out = append(out, h[i:])
		n := strings.IndexByte(h[i+1:], '.')
		if n < 0 {
			break
		}
		i += 1 + n
	}
	return out
}

func (x hostIndex) meets(h string) bool {
	if x.any {
		return true
	}
	if strings.HasPrefix(h, "*.") {
		// Some name or wildcard under it is a route's, or it is under a
		// route's wildcard.
		return x.suffixes[h[1:]] || x.underWild(h[1:])
	}
	return x.exact[h] || x.underWild(h)
}

// underWild: some route's wildcard takes h, or the names under suffix h.
func (x hostIndex) underWild(h string) bool {
	for _, sfx := range dotSuffixes(h) {
		if x.wild[sfx] {
			return true
		}
	}
	return false
}

// caDigests maps a CA bundle, by where its bytes are, to its digest: the
// backends given one file share its bytes.
type caDigests map[caAt]string

type caAt struct {
	p *byte
	n int
}

func (c caDigests) backend(b envoycfg.Backend) envoycfg.Backend {
	if b.TLS == nil || len(b.TLS.CAPEM) == 0 {
		return b
	}
	k := caAt{&b.TLS.CAPEM[0], len(b.TLS.CAPEM)}
	d, ok := c[k]
	if !ok {
		sum := sha256.Sum256(b.TLS.CAPEM)
		d = "sha256:" + hex.EncodeToString(sum[:])
		c[k] = d
	}
	t := *b.TLS
	t.CAPEM = []byte(d)
	b.TLS = &t
	return b
}
