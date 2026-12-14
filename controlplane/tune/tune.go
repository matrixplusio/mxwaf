// Package tune suggests per-value rule exclusions from the gateway's event
// log: which rule keeps flagging which parameter, cookie or header, for how
// many requests from how many clients.
//
// The suggestions are for a person to review, never applied by themselves.
// Events record what the gateway saw, attacks included: a value attackers
// send often enough is indistinguishable here from one a site sends, which is
// why every suggestion carries its counts and the thresholds are on distinct
// clients as well as requests.
package tune

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/matrixplusio/mxwaf/controlplane/challenge"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// Options bound what counts as a suggestion and what the analysis may use.
type Options struct {
	// MinRequests, MinClients and MinHours are the counts a target must
	// reach; MinHours counts distinct clock hours (UTC), so that one burst
	// does not make a suggestion however many networks it comes from.
	MinRequests int
	MinClients  int
	MinHours    int
	// MaxKeys bounds the distinct (host, rule, target) combinations kept.
	// Target names come from requests, so without a bound anyone could
	// grow the analysis without limit.
	MaxKeys int
}

// DefaultOptions are the command's defaults.
var DefaultOptions = Options{MinRequests: 20, MinClients: 5, MinHours: 2, MaxKeys: 100_000}

const (
	// maxLine is the longest event line read. Events are far shorter; a
	// longer line is not one the module wrote.
	maxLine = 1 << 20
	// maxClientsCounted bounds the client set kept per key, and
	// maxClientEntries all of them together.
	maxClientsCounted = 1000
	maxClientEntries  = 5_000_000
	// Longer hosts and configuration versions are not ones Envoy and the
	// module write.
	maxHost          = 255
	maxConfigVersion = 64
)

// Suggestion is one target to consider excluding, with the evidence. The
// target names a parameter, cookie or header; the values seen under that
// name may all differ.
type Suggestion struct {
	Host string
	// Target is set for a rule that misjudges a value, Semantic for the
	// semantic layer doing so; the other is the zero value.
	Target   policy.ExcludedTarget
	Semantic policy.SemanticExclusion
	// Blocked and Flagged are the requests by outcome.
	Blocked, Flagged int
	// Clients counts client networks (IPv4 /24, IPv6 /48), not addresses,
	// so that one network's many addresses count once. It stops counting
	// at maxClientsCounted.
	Clients int
	// Hours is the number of distinct clock hours the requests fell in.
	Hours int
	// RulesPerRequest is the mean number of rules that fired in those
	// requests. A false positive tends to trip one or two rules; an attack
	// tends to trip many.
	RulesPerRequest float64
}

// Requests is the number of requests behind the suggestion.
func (s Suggestion) Requests() int { return s.Blocked + s.Flagged }

// Report is the result of one analysis.
type Report struct {
	Suggestions []Suggestion
	// Read is the number of event lines read; Flagged the request decisions
	// among them that were flagged or blocked.
	Read, Flagged int
	// Skipped counts what was not used, by reason.
	Skipped map[string]int
	// ConfigVersions is the number of distinct route configurations the
	// events were decided under, up to maxConfigVersions. More than one
	// means rule ids may refer to different rule sets.
	ConfigVersions int
}

const maxConfigVersions = 1000

type event struct {
	Version       int     `json:"version"`
	Type          string  `json:"type"`
	Phase         string  `json:"phase"`
	Outcome       string  `json:"outcome"`
	Time          string  `json:"time"`
	Host          string  `json:"host"`
	Cause         string  `json:"cause"`
	Client        *string `json:"client"`
	ConfigVersion string  `json:"config_version"`
	Signals       []struct {
		ID         string  `json:"id"`
		Layer      string  `json:"layer"`
		Category   string  `json:"category"`
		Location   string  `json:"location"`
		Confidence *string `json:"confidence"`
	} `json:"signals"`
}

type key struct {
	host     string
	target   policy.ExcludedTarget
	semantic policy.SemanticExclusion
}

type tally struct {
	blocked, flagged int
	rules            int
	clients          map[netip.Prefix]struct{}
	hours            map[string]struct{}
}

// hour is the "YYYY-MM-DDTHH" of an event time, or "".
func hour(t string) string {
	if len(t) < len("2006-01-02T15") || t[10] != 'T' {
		return ""
	}
	return t[:len("2006-01-02T15")]
}

// network is the client's /24 or /64, or false for an address that does
// not parse.
func network(client *string) (netip.Prefix, bool) {
	if client == nil {
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(*client)
	if err != nil {
		return netip.Prefix{}, false
	}
	// Grouped as the behaviour layer and the challenge do: IPv4 by /24,
	// IPv6 by /48 (a site; a /64 is one of thousands a home line may hold),
	// IPv4-mapped and NAT64 addresses as IPv4.
	return challenge.ClientNetwork(a), true
}

// ErrOptions is returned for options that cannot be used.
var ErrOptions = errors.New("invalid options")

// Analyse reads an event log, one JSON event per line.
func Analyse(r io.Reader, o Options) (*Report, error) {
	if o.MinRequests < 1 || o.MinClients < 1 || o.MinHours < 1 || o.MaxKeys < 1 || o.MinClients > maxClientsCounted {
		return nil, ErrOptions
	}
	rep := &Report{Skipped: map[string]int{}}
	tallies := map[key]*tally{}
	// Whether an exclusion may be written at all is judged once each.
	allowed := map[key]bool{}
	versions := map[string]bool{}
	clientEntries := 0

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		rep.Read++
		var e event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			rep.Skipped["unreadable line"]++
			continue
		}
		// Field meanings change only with the version.
		if e.Version != 1 {
			rep.Skipped["other event version"]++
			continue
		}
		if e.Type != "decision" || e.Phase != "request" || (e.Outcome != "flagged" && e.Outcome != "blocked") {
			continue
		}
		if len(e.Host) > maxHost || len(e.ConfigVersion) > maxConfigVersion {
			rep.Skipped["host or configuration version too long"]++
			continue
		}
		// Blocked for not fitting the interface definition: excluding
		// rules would not unblock it and would only weaken the route.
		if e.Outcome == "blocked" && strings.HasPrefix(e.Cause, "context-") {
			rep.Skipped["blocked by the context layer"]++
			continue
		}
		rep.Flagged++
		if len(versions) < maxConfigVersions {
			versions[e.ConfigVersion] = true
		}
		// A request the semantic layer is sure about is not a false
		// positive to tune away, whatever the rules said.
		rules, sure := 0, false
		for _, s := range e.Signals {
			switch {
			case s.Layer == "rules":
				rules++
			case s.Layer == "semantic" && s.Confidence != nil && *s.Confidence == "high":
				sure = true
			}
		}
		client, hasClient := network(e.Client)
		count := func(k key) {
			tl := tallies[k]
			if tl == nil {
				if len(tallies) >= o.MaxKeys {
					rep.Skipped["over the distinct target limit"]++
					return
				}
				tl = &tally{clients: map[netip.Prefix]struct{}{}, hours: map[string]struct{}{}}
				tallies[k] = tl
			}
			if e.Outcome == "blocked" {
				tl.blocked++
			} else {
				tl.flagged++
			}
			tl.rules += rules
			if _, known := tl.clients[client]; hasClient && !known && len(tl.clients) < maxClientsCounted && clientEntries < maxClientEntries {
				tl.clients[client] = struct{}{}
				clientEntries++
			}
			// At most 24 a day; the cap only guards a log spanning years.
			if h := hour(e.Time); h != "" && len(tl.hours) < maxClientsCounted {
				tl.hours[h] = struct{}{}
			}
		}
		// Rule suggestions leave out requests the semantic layer is sure
		// about: those are not false positives of the rules to tune away.
		if sure {
			rep.Skipped["request with a high-confidence semantic finding"]++
		} else {
			seen := map[policy.ExcludedTarget]bool{}
			for _, s := range e.Signals {
				if s.Layer != "rules" {
					continue
				}
				id, err := strconv.ParseInt(s.ID, 10, 64)
				if err != nil {
					rep.Skipped["signal without a rule id"]++
					continue
				}
				// Canonical form, as the policy will hold it.
				spec := policy.WAFSpec{ExcludedTargets: []policy.ExcludedTarget{{Rule: id, Target: s.Location}}}
				t := spec.WithDefaults().ExcludedTargets[0]
				if !valid(allowed, key{target: t}, spec, o) {
					// Scoring rules, whole collections and names the policy
					// cannot express: nothing a target exclusion could fix.
					rep.Skipped["not a target that can be excluded"]++
					continue
				}
				if !seen[t] {
					seen[t] = true
					count(key{host: e.Host, target: t})
				}
			}
		}
		// Semantic suggestions only from the finding that decided: of the
		// kind the cause names, with high confidence. Others in the event
		// may have been held back or not have blocked at all.
		if kind, ok := strings.CutPrefix(e.Cause, "semantic-"); ok && slices.Contains(policy.SemanticKinds(), kind) {
			// A rule of the same kind on the same value agreeing makes the
			// finding look like an attack, not a false positive.
			ruled := map[string]bool{}
			for _, s := range e.Signals {
				if s.Layer == "rules" && s.Category == kind {
					ruled[strings.ToLower(semanticTarget(s.Location))] = true
				}
			}
			seen := map[policy.SemanticExclusion]bool{}
			for _, s := range e.Signals {
				if s.Layer != "semantic" || s.ID != e.Cause || s.Confidence == nil || *s.Confidence != "high" {
					continue
				}
				target := semanticTarget(s.Location)
				if ruled[strings.ToLower(target)] {
					rep.Skipped["semantic finding a rule of the same kind agreed with"]++
					continue
				}
				spec := policy.WAFSpec{ExcludedSemantic: []policy.SemanticExclusion{{Kind: kind, Target: target}}}
				x := spec.WithDefaults().ExcludedSemantic[0]
				if !valid(allowed, key{semantic: x}, spec, o) {
					// The file name, XML, the whole JSON body, names the
					// policy cannot write: exclude_semantic cannot name them.
					rep.Skipped["semantic finding on a value exclude_semantic cannot name"]++
					continue
				}
				if !seen[x] {
					seen[x] = true
					count(key{host: e.Host, semantic: x})
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	rep.ConfigVersions = len(versions)
	for k, tl := range tallies {
		if n := tl.blocked + tl.flagged; n >= o.MinRequests && len(tl.clients) >= o.MinClients && len(tl.hours) >= o.MinHours {
			rep.Suggestions = append(rep.Suggestions, Suggestion{
				Host: k.host, Target: k.target, Semantic: k.semantic, Blocked: tl.blocked, Flagged: tl.flagged,
				Clients: len(tl.clients), Hours: len(tl.hours), RulesPerRequest: float64(tl.rules) / float64(n),
			})
		}
	}
	slices.SortFunc(rep.Suggestions, func(a, b Suggestion) int {
		if c := cmp.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Requests(), a.Requests()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Target.Rule, b.Target.Rule); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Target.Target, b.Target.Target); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Semantic.Kind, b.Semantic.Kind); c != 0 {
			return c
		}
		return cmp.Compare(a.Semantic.Target, b.Semantic.Target)
	})
	return rep, nil
}

// valid reports whether the exclusion spec holds may be written, judging
// each one once while the memo has room.
func valid(memo map[key]bool, k key, spec policy.WAFSpec, o Options) bool {
	ok, known := memo[k]
	if !known {
		ok = len(spec.Validate()) == 0
		if len(memo) < o.MaxKeys {
			memo[k] = ok
		}
	}
	return ok
}

// semanticTarget names a value as exclude_semantic does: the semantic
// layer reports query and form parameters separately, and one ARGS name
// covers both.
func semanticTarget(location string) string {
	collection, name, ok := strings.Cut(location, ":")
	if !ok {
		return location
	}
	switch collection {
	case "ARGS_GET", "ARGS_POST":
		collection = "ARGS"
	case "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		collection = "ARGS_NAMES"
	}
	return collection + ":" + name
}
