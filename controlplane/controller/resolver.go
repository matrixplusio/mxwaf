package controller

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/event"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// The resolver's bounds and timing.
const (
	// MaxResolvedHosts bounds the names resolved across the cluster.
	MaxResolvedHosts = 256
	// resolveEvery is how often each name is resolved again: the most an
	// address change can wait, for the TTL is not read.
	resolveEvery = 30 * time.Second
	// resolveTimeout bounds one lookup.
	resolveTimeout = 5 * time.Second
	// resolveStale is how long the last answer is kept while lookups fail;
	// after it the name has no addresses, and its backends answer 503.
	resolveStale = 5 * time.Minute
	// resolveForget drops a name no conversion has asked for since.
	resolveForget = 10 * time.Minute
	// resolveWorkers bounds the lookups at once.
	resolveWorkers = 8
	// maxAnswer bounds the addresses kept of one answer.
	maxAnswer = 16
)

// Resolver resolves the names of ExternalName Services for the conversion,
// so that the proxies are handed addresses that were checked, never names
// they would resolve, and could be answered differently for, themselves.
// Only names a conversion asked for, that is names the Gateway's class
// allows, are resolved.
type Resolver struct {
	// Resolve looks a name up; net.DefaultResolver when nil.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Log     logr.Logger

	mu      sync.Mutex
	entries map[string]*resolved
	wake    chan struct{}
	changed chan event.GenericEvent
}

type resolved struct {
	addrs []netip.Addr
	// good is when addrs were last answered; zero while never.
	good, asked time.Time
	problem     string
	done        bool
}

// NewResolver makes a resolver; Start runs it.
func NewResolver(log logr.Logger) *Resolver {
	return &Resolver{Log: log, entries: map[string]*resolved{}, wake: make(chan struct{}, 1), changed: make(chan event.GenericEvent, 1)}
}

// Changed sends an event whenever a name's addresses change, for every
// Gateway to be looked at again.
func (r *Resolver) Changed() <-chan event.GenericEvent { return r.changed }

// Lookup gives the addresses a name was last resolved to (see
// kube.ExternalBackends.Lookup), and has it resolved from now on.
func (r *Resolver) Lookup(host string) ([]netip.Addr, string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[host]
	if !ok {
		if len(r.entries) >= MaxResolvedHosts {
			return nil, "more than " + strconv.Itoa(MaxResolvedHosts) + " names of ExternalName Services are in use across the cluster; this one is not resolved", true
		}
		e = &resolved{}
		r.entries[host] = e
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
	e.asked = time.Now()
	return slices.Clone(e.addrs), e.problem, e.done
}

// Start resolves until the context ends: every name at once when one is
// new, and all of them every resolveEvery.
func (r *Resolver) Start(ctx context.Context) error {
	t := time.NewTicker(resolveEvery)
	defer t.Stop()
	for {
		r.round(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-r.wake:
		}
	}
}

// NeedLeaderElection: every replica serves proxies, and resolves for them.
func (r *Resolver) NeedLeaderElection() bool { return false }

func (r *Resolver) round(ctx context.Context) {
	now := time.Now()
	r.mu.Lock()
	var hosts []string
	for h, e := range r.entries {
		if now.Sub(e.asked) > resolveForget {
			delete(r.entries, h)
			continue
		}
		// A new name comes in between rounds: the others wait for theirs.
		// Less a lookup's time, so that a tick never just misses one.
		if !e.done || now.Sub(e.good) >= resolveEvery-resolveTimeout {
			hosts = append(hosts, h)
		}
	}
	r.mu.Unlock()

	type answer struct {
		host  string
		addrs []netip.Addr
		err   error
	}
	work := make(chan string)
	answers := make(chan answer)
	var wg sync.WaitGroup
	for range min(resolveWorkers, len(hosts)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range work {
				c, cancel := context.WithTimeout(ctx, resolveTimeout)
				addrs, err := r.lookup(c, h)
				cancel()
				answers <- answer{h, addrs, err}
			}
		}()
	}
	go func() {
		for _, h := range hosts {
			work <- h
		}
		close(work)
		wg.Wait()
		close(answers)
	}()
	changed := false
	for a := range answers {
		r.mu.Lock()
		e, ok := r.entries[a.host]
		if ok {
			before, beforeProblem := e.addrs, e.problem
			switch {
			case a.err == nil:
				e.addrs, e.good, e.problem = a.addrs, time.Now(), ""
			case !e.good.IsZero() && time.Since(e.good) < resolveStale:
				e.problem = "the name could not be resolved just now; the addresses it last had are used"
			default:
				e.addrs, e.problem = nil, "the name could not be resolved"
			}
			first := !e.done
			e.done = true
			changed = changed || first || !slices.Equal(before, e.addrs) || beforeProblem != e.problem
		}
		r.mu.Unlock()
		if a.err != nil {
			// The name is a Service owner's; the error says no more.
			r.Log.V(1).Info("an ExternalName Service's name did not resolve", "host", a.host, "error", a.err.Error())
		}
	}
	if changed {
		select {
		case r.changed <- event.GenericEvent{Object: &gatewayv1.Gateway{}}:
		default:
		}
	}
}

// lookup resolves a name as fully qualified, so that the search domains of
// the control plane's pod are never tried in front of it.
func (r *Resolver) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	var err error
	if r.Resolve != nil {
		addrs, err = r.Resolve(ctx, host)
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	}
	if err != nil {
		return nil, err
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	if len(addrs) > maxAnswer {
		addrs = addrs[:maxAnswer]
	}
	return addrs, nil
}
