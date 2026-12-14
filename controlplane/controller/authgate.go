package controller

import (
	"sync"
	"time"

	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// A route's table and its listener reach a proxy apart, and the table is
// shared by the listener the proxy runs, which may be one without the
// authentication filters: refused, still warming, or draining after being
// replaced. A route asking for authentication would then be served without
// it. So such a route answers 503 until every proxy of the gateway is known
// to run listeners with its filters, and that for a drain period, after
// which no listener without them is left serving.

// authGateVersions bounds the listener versions remembered per gateway.
const authGateVersions = 32

// defaultAuthSettle is the wait when the proxies' drain time is not known:
// Envoy's default drain time.
const defaultAuthSettle = 10 * time.Minute

// authPoll is how soon a gateway with held routes is looked at again
// while its proxies have not confirmed the filters.
const authPoll = 5 * time.Second

type authGate struct {
	mu       sync.Mutex
	gateways map[string]*gateState
}

type gateState struct {
	// versions are the authentication filters of listener versions this
	// control plane sent.
	versions map[string]envoycfg.AuthFilters
	order    []string
	// since is when every proxy was first seen running each filter.
	jwtSince, extSince, oidcSince time.Time
	// held are the routes answering 503 for want of confirmation; guarded
	// all those asking for authentication.
	held, guarded map[policy.ObjectRef]bool
	// refused: a proxy refused the configuration in effect. What it runs
	// instead may be an older route table, without these routes' settings
	// or their 503, so none of them can be called in effect.
	refused bool
}

func (g *authGate) state(key string) *gateState {
	if g.gateways == nil {
		g.gateways = map[string]*gateState{}
	}
	s, ok := g.gateways[key]
	if !ok {
		s = &gateState{versions: map[string]envoycfg.AuthFilters{}}
		g.gateways[key] = s
	}
	return s
}

// hold marks the routes whose filters are not yet in effect everywhere, and
// says when to look again (0: nothing held). proxies are what each proxy
// connected here runs (xds.Server.AcceptedVersions); settle is the drain
// time to wait out.
func (g *authGate) hold(key string, gw *envoycfg.Gateway, owners map[string]policy.ObjectRef, proxies []map[string]string, settle time.Duration, t time.Time) time.Duration {
	if settle <= 0 {
		settle = defaultAuthSettle
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.state(key)
	// Proxies that have run nothing yet get listeners and routes together;
	// those that run something must run a listener known to hold the filter.
	jwtOK, extOK, oidcOK, running := true, true, true, 0
	for _, p := range proxies {
		v := p[resourcev3.ListenerType]
		if v == "" {
			continue
		}
		running++
		f, known := s.versions[v]
		// The JWT filter takes its configuration over ECDS: without it the
		// listener does not serve.
		jwtOK = jwtOK && known && f.JWT && p[resourcev3.ExtensionConfigType] != ""
		extOK = extOK && known && f.ExtAuth
		oidcOK = oidcOK && known && f.OIDC
	}
	if running == 0 {
		jwtOK, extOK, oidcOK = false, false, false
	}
	since := func(ok bool, at *time.Time) (released bool, left time.Duration) {
		if !ok {
			*at = time.Time{}
			return false, authPoll
		}
		if at.IsZero() {
			*at = t
		}
		if d := t.Sub(*at); d < settle {
			return false, settle - d
		}
		return true, 0
	}
	jwtFree, jwtLeft := since(jwtOK, &s.jwtSince)
	extFree, extLeft := since(extOK, &s.extSince)
	oidcFree, oidcLeft := since(oidcOK, &s.oidcSince)
	s.held, s.guarded = map[policy.ObjectRef]bool{}, map[policy.ObjectRef]bool{}
	var wait time.Duration
	for li := range gw.Listeners {
		for ri := range gw.Listeners[li].Routes {
			r := &gw.Listeners[li].Routes[ri]
			if r.Unavailable || r.Auth == nil {
				continue
			}
			s.guarded[owners[r.Name]] = true
			var left time.Duration
			if r.Auth.JWT != nil && !jwtFree {
				left = max(left, jwtLeft)
			}
			if r.Auth.ExtAuth != nil && !extFree {
				left = max(left, extLeft)
			}
			// A sign-in needs its own filter and the JWT one, which checks
			// the ID token.
			if r.Auth.OIDC != nil {
				if !oidcFree {
					left = max(left, oidcLeft)
				}
				if !jwtFree {
					left = max(left, jwtLeft)
				}
			}
			if left == 0 {
				continue
			}
			r.AuthPending = true
			s.held[owners[r.Name]] = true
			if wait == 0 || left < wait {
				wait = left
			}
		}
	}
	return wait
}

// sent records what filters the listeners of a version hold.
func (g *authGate) sent(key, version string, f envoycfg.AuthFilters) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.state(key)
	if _, ok := s.versions[version]; ok {
		return
	}
	s.versions[version] = f
	s.order = append(s.order, version)
	if len(s.order) > authGateVersions {
		delete(s.versions, s.order[0])
		s.order = s.order[1:]
	}
}

// setRefused records whether a proxy of the gateway refused the
// configuration in effect, of any kind (route tables included).
func (g *authGate) setRefused(key string, refused bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state(key).refused = refused
}

// blocked says why a route's authentication is not in effect on some
// gateway: "refused" (a proxy refused the configuration), "held" (the
// route answers 503 for want of confirmation), or "".
func (g *authGate) blocked(route policy.ObjectRef) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := ""
	for _, s := range g.gateways {
		switch {
		case s.refused && s.guarded[route]:
			return "refused"
		case s.held[route]:
			out = "held"
		}
	}
	return out
}

func (g *authGate) forget(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.gateways, key)
}
