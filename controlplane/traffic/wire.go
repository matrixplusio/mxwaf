package traffic

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Message types, as the module writes them next to its events.
const (
	TypeSummary = "summary"
	TypeRate    = "rate"
)

// Version is the message format these parse.
const Version = 1

// MaxSummaryBytes bounds one gathered summary as it arrives: a route's
// minute at worst is about 50 KB (docs/design/traffic-stats.md, section 5).
const MaxSummaryBytes = 64 << 10

// MaxRateBytes bounds one rate message, a datagram's worth.
const MaxRateBytes = 65507

// Bounds of a summary's tables, as the module keeps them.
const (
	maxCodes    = 32 // the rest in counts.codes_other
	maxSignals  = 32
	maxRateRule = 16
	maxLists    = 32
	maxTop      = 32
	maxNetworks = 64
	maxParts    = 8
	// maxCount bounds any one number: far past any minute's real traffic,
	// and far from overflowing once summed.
	maxCount = 1 << 40
	// maxKey bounds a top's key once decoded: 256 bytes after the module's
	// escaping, which writes a byte as up to 6.
	maxKey = 1536
	// maxRateRoutes bounds the routes of one rate message.
	maxRateRoutes = 2048
)

// The window a summary's minute is accepted in (section 7), and a rate's.
const (
	SummaryMaxAge    = 15 * time.Minute
	SummaryMaxFuture = 2 * time.Minute
	RateMaxAge       = 30 * time.Second
	RateMaxFuture    = 10 * time.Second
	RateStep         = 5 * time.Second
)

var (
	// ErrInvalid is a message that is not one of these, or out of bounds.
	ErrInvalid = errors.New("not a valid traffic message")
	// ErrTime is a message outside the window it is accepted in.
	ErrTime = errors.New("time out of range")

	k8sLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	k8sName  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	instance = regexp.MustCompile(`^[0-9a-f]{16}$`)
	signalID = regexp.MustCompile(`^[a-z0-9][-a-z0-9_.]{0,63}$`)
	// The module's alphabet for a rate rule's name (behavior_rate).
	ruleName  = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	listEntry = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// TypeOf says which message a line is, without parsing the rest: "" when it
// is not a JSON object with a string type.
func TypeOf(raw []byte) string {
	var t struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &t) != nil {
		return ""
	}
	return t.Type
}

// Network is a source network and its count: a /24 or a /48, never one
// address.
type Network struct {
	Prefix netip.Prefix
	Count  int64
}

// Summary is one parsed summary: a route's (or the gateway's, Route empty)
// minute from one instance.
type Summary struct {
	Time         time.Time
	Instance     string
	Namespace    string
	Route        string
	Part, Parts  int
	PartsMissing int
	// Gathered says the sidecar put the parts together (it writes
	// parts_missing): the message stands for all of them.
	Gathered  bool
	Counters  Counters
	Extras    Extras
	Addresses HLL
	Visitors  HLL
	// The module's tops: UA is turned into OS and browser by the store.
	UA, ReferrerHost, ReferrerPage, Host, Page Top
	Networks, BlockedNetworks                  []Network
	NetworksOther, BlockedNetworksOther        int64
	// Size is what it weighed as it arrived.
	Size int
}

type statusGroup struct {
	S1xx uint64 `json:"1xx"`
	S2xx uint64 `json:"2xx"`
	S3xx uint64 `json:"3xx"`
	S4xx uint64 `json:"4xx"`
	S5xx uint64 `json:"5xx"`
	None uint64 `json:"none"`
}

type wireCounts struct {
	Requests  uint64       `json:"requests"`
	PageViews uint64       `json:"page_views"`
	Blocked   uint64       `json:"blocked"`
	Recorded  uint64       `json:"recorded"`
	Unjudged  uint64       `json:"unjudged"`
	WAF       *statusGroup `json:"waf"`
	Upstream  *statusGroup `json:"upstream"`
	Challenge *struct {
		Asked   uint64 `json:"asked"`
		Passed  uint64 `json:"passed"`
		Invalid uint64 `json:"invalid"`
	} `json:"challenge"`
	Actions *struct {
		Record    uint64 `json:"record"`
		Challenge uint64 `json:"challenge"`
		Ban       uint64 `json:"ban"`
	} `json:"actions"`
	AllowMiss        uint64 `json:"allow_miss"`
	ListOther        uint64 `json:"list_other"`
	FoldedRoutes     uint64 `json:"folded_routes"`
	CodesOther       uint64 `json:"codes_other"`
	SignalsOther     uint64 `json:"signals_other"`
	ReferrerInternal uint64 `json:"referrer_internal"`
}

type wireSummary struct {
	Version      int                        `json:"version"`
	Type         string                     `json:"type"`
	Time         string                     `json:"time"`
	Instance     string                     `json:"instance"`
	Namespace    string                     `json:"namespace"`
	Route        string                     `json:"route"`
	Part         int                        `json:"part"`
	Parts        int                        `json:"parts"`
	PartsMissing *int                       `json:"parts_missing"`
	Counts       *wireCounts                `json:"counts"`
	Codes        []json.RawMessage          `json:"codes"`
	Latency      []uint64                   `json:"latency"`
	Signals      []json.RawMessage          `json:"signals"`
	Rate         []json.RawMessage          `json:"rate"`
	Lists        []json.RawMessage          `json:"lists"`
	HLL          map[string]string          `json:"hll"`
	Top          map[string]json.RawMessage `json:"top"`
	Networks     *struct {
		All          []json.RawMessage `json:"all"`
		Blocked      []json.RawMessage `json:"blocked"`
		Other        uint64            `json:"all_other"`
		BlockedOther uint64            `json:"blocked_other"`
	} `json:"networks"`
}

func strict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	// One value only: anything after it is not this message.
	if d.More() {
		return ErrInvalid
	}
	var extra json.RawMessage
	if d.Decode(&extra) == nil {
		return ErrInvalid
	}
	return nil
}

func count(n uint64) (int64, error) {
	if n > maxCount {
		return 0, ErrInvalid
	}
	return int64(n), nil
}

// tuple reads an array of exactly n elements into the pointers given.
func tuple(raw json.RawMessage, into ...any) error {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil || len(elems) != len(into) {
		return ErrInvalid
	}
	for i, e := range elems {
		d := json.NewDecoder(bytes.NewReader(e))
		d.DisallowUnknownFields()
		if err := d.Decode(into[i]); err != nil {
			return ErrInvalid
		}
	}
	return nil
}

// cleanKey keeps a top's key as text the database takes: no NUL, valid
// UTF-8. It is the module's folded form, printable once escaped again.
func cleanKey(s string) (string, bool) {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	return s, s != "" && len(s) <= maxKey
}

func minuteOf(s string, now time.Time, step time.Duration, maxAge, maxFuture time.Duration) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || !t.Equal(t.Truncate(step)) {
		return time.Time{}, ErrInvalid
	}
	if t.Before(now.Add(-maxAge)) || t.After(now.Add(maxFuture)) {
		return time.Time{}, ErrTime
	}
	return t.UTC(), nil
}

// claim says whether a namespace and route are a row's identity: both empty
// for the gateway itself, otherwise both set. A namespace alone would be a
// row that no route bound counts.
func claim(ns, route string) bool {
	if ns == "" {
		return route == ""
	}
	return k8sLabel.MatchString(ns) && len(route) <= 253 && k8sName.MatchString(route)
}

// ParseSummary reads one summary, gathered by the sidecar or one part of
// it: strictly, every field known and every table within the module's
// bounds. A summary that breaks one is dropped whole: half of one would
// still be believed.
func ParseSummary(raw []byte, now time.Time) (*Summary, error) {
	if len(raw) > MaxSummaryBytes {
		return nil, ErrInvalid
	}
	var w wireSummary
	if err := strict(raw, &w); err != nil || w.Version != Version || w.Type != TypeSummary || w.Counts == nil ||
		w.Counts.WAF == nil || w.Counts.Upstream == nil {
		return nil, ErrInvalid
	}
	when, err := minuteOf(w.Time, now, time.Minute, SummaryMaxAge, SummaryMaxFuture)
	if err != nil {
		return nil, err
	}
	if !instance.MatchString(w.Instance) || !claim(w.Namespace, w.Route) ||
		w.Parts < 1 || w.Parts > maxParts || w.Part < 1 || w.Part > w.Parts {
		return nil, ErrInvalid
	}
	s := &Summary{Time: when, Instance: w.Instance, Namespace: w.Namespace, Route: w.Route, Part: w.Part, Parts: w.Parts, Size: len(raw)}
	if w.PartsMissing != nil {
		s.Gathered = true
		if *w.PartsMissing < 0 || *w.PartsMissing >= w.Parts {
			return nil, ErrInvalid
		}
		s.PartsMissing = *w.PartsMissing
	}
	if err := s.readCounts(&w); err != nil {
		return nil, err
	}
	if err := s.readTables(&w); err != nil {
		return nil, err
	}
	if err := s.readSketches(&w); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Summary) readCounts(w *wireSummary) error {
	c := w.Counts
	set := func(i int, n uint64) error {
		v, err := count(n)
		s.Counters[i] = v
		return err
	}
	type ix struct {
		i int
		n uint64
	}
	pairs := []ix{
		{CRequests, c.Requests}, {CPageViews, c.PageViews}, {CBlocked, c.Blocked}, {CRecorded, c.Recorded}, {CUnjudged, c.Unjudged},
		{CWAF1xx, c.WAF.S1xx}, {CWAF2xx, c.WAF.S2xx}, {CWAF3xx, c.WAF.S3xx}, {CWAF4xx, c.WAF.S4xx}, {CWAF5xx, c.WAF.S5xx}, {CWAFNone, c.WAF.None},
		{CUp1xx, c.Upstream.S1xx}, {CUp2xx, c.Upstream.S2xx}, {CUp3xx, c.Upstream.S3xx}, {CUp4xx, c.Upstream.S4xx}, {CUp5xx, c.Upstream.S5xx}, {CUpNone, c.Upstream.None},
		{CAllowMiss, c.AllowMiss}, {CListOther, c.ListOther}, {CFoldedRoutes, c.FoldedRoutes},
		{CCodesOther, c.CodesOther}, {CSignalsOther, c.SignalsOther}, {CReferrerInternal, c.ReferrerInternal},
	}
	if c.Challenge != nil {
		pairs = append(pairs, ix{CChallengeAsked, c.Challenge.Asked}, ix{CChallengePassed, c.Challenge.Passed}, ix{CChallengeInvalid, c.Challenge.Invalid})
	}
	if c.Actions != nil {
		pairs = append(pairs, ix{CActionRecord, c.Actions.Record}, ix{CActionChallenge, c.Actions.Challenge}, ix{CActionBan, c.Actions.Ban})
	}
	for _, p := range pairs {
		if err := set(p.i, p.n); err != nil {
			return err
		}
	}
	if len(w.Latency) != LatencyBuckets {
		return ErrInvalid
	}
	for i, n := range w.Latency {
		if err := set(CLatency+i, n); err != nil {
			return err
		}
	}
	s.Counters[CSummaries] = 1
	// A part alone stands for a summary missing parts until the part that
	// completes it takes this back (the store, as it writes): with no sidecar
	// gathering them, nothing else would say any were lost.
	if s.PartsMissing > 0 || (s.PartsMissing == 0 && w.PartsMissing == nil && w.Parts > 1) {
		s.Counters[CPartsMissing] = 1
	}
	return nil
}

func (s *Summary) readTables(w *wireSummary) error {
	if len(w.Codes) > maxCodes || len(w.Signals) > maxSignals || len(w.Rate) > maxRateRule || len(w.Lists) > maxLists {
		return ErrInvalid
	}
	e := &s.Extras
	for _, raw := range w.Codes {
		var code, n uint64
		var group string
		if tuple(raw, &code, &group, &n) != nil || code < 100 || code > 599 || (group != "waf" && group != "upstream") {
			return ErrInvalid
		}
		v, err := count(n)
		if err != nil {
			return err
		}
		k := fmt.Sprintf("%d/%s", code, group)
		if _, dup := e.Codes[k]; dup {
			return ErrInvalid
		}
		if e.Codes == nil {
			e.Codes = Counts{}
		}
		e.Codes[k] = v
	}
	for _, raw := range w.Signals {
		var id string
		var n uint64
		if tuple(raw, &id, &n) != nil || !signalID.MatchString(id) {
			return ErrInvalid
		}
		v, err := count(n)
		if err != nil {
			return err
		}
		if _, dup := e.Signals[id]; dup {
			return ErrInvalid
		}
		if e.Signals == nil {
			e.Signals = Counts{}
		}
		e.Signals[id] = v
	}
	for _, raw := range w.Rate {
		var rule string
		var limited, started uint64
		if tuple(raw, &rule, &limited, &started) != nil || !ruleName.MatchString(rule) {
			return ErrInvalid
		}
		l, err1 := count(limited)
		st, err2 := count(started)
		if err1 != nil || err2 != nil {
			return ErrInvalid
		}
		if _, dup := e.Rate[rule]; dup {
			return ErrInvalid
		}
		if e.Rate == nil {
			e.Rate = map[string][2]int64{}
		}
		e.Rate[rule] = [2]int64{l, st}
		s.Counters[CRateLimited] = satAdd(s.Counters[CRateLimited], l)
		s.Counters[CRateStarted] = satAdd(s.Counters[CRateStarted], st)
	}
	for _, raw := range w.Lists {
		var id string
		var n uint64
		if tuple(raw, &id, &n) != nil || !listEntry.MatchString(id) {
			return ErrInvalid
		}
		v, err := count(n)
		if err != nil {
			return err
		}
		if _, dup := e.Lists[id]; dup {
			return ErrInvalid
		}
		if e.Lists == nil {
			e.Lists = Counts{}
		}
		e.Lists[id] = v
		s.Counters[CListEntries] = satAdd(s.Counters[CListEntries], v)
	}
	return nil
}

var topNames = map[string]bool{"user_agent": true, "referrer_host": true, "referrer_page": true, "host": true, "page": true}

func readTop(raw json.RawMessage, withBlocked bool) (Top, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || len(items) > maxTop {
		return nil, ErrInvalid
	}
	t := Top{}
	for _, it := range items {
		var key string
		var n, blocked uint64
		var err error
		if withBlocked {
			err = tuple(it, &key, &n, &blocked)
		} else {
			err = tuple(it, &key, &n)
		}
		if err != nil {
			return nil, ErrInvalid
		}
		k, ok := cleanKey(key)
		c, err1 := count(n)
		b, err2 := count(blocked)
		if !ok || err1 != nil || err2 != nil {
			return nil, ErrInvalid
		}
		if _, dup := t[k]; dup {
			return nil, ErrInvalid
		}
		t[k] = TopEntry{Count: c, Blocked: b}
	}
	return t, nil
}

func readNetworks(items []json.RawMessage) ([]Network, error) {
	if len(items) > maxNetworks {
		return nil, ErrInvalid
	}
	out := make([]Network, 0, len(items))
	seen := map[netip.Prefix]bool{}
	for _, it := range items {
		var cidr string
		var n uint64
		if tuple(it, &cidr, &n) != nil {
			return nil, ErrInvalid
		}
		p, err := netip.ParsePrefix(cidr)
		// The module sends networks only, /24 and /48: a single address
		// would be one the summaries promise never to hold.
		if err != nil || p.Masked() != p || p.Addr().Zone() != "" || p.Addr().Is4In6() ||
			(p.Addr().Is4() && p.Bits() != 24) || (p.Addr().Is6() && p.Bits() != 48) || seen[p] {
			return nil, ErrInvalid
		}
		seen[p] = true
		c, err := count(n)
		if err != nil {
			return nil, err
		}
		out = append(out, Network{Prefix: p, Count: c})
	}
	return out, nil
}

func (s *Summary) readSketches(w *wireSummary) error {
	for name, b64 := range w.HLL {
		if name != "addresses" && name != "visitors" {
			return ErrInvalid
		}
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || !ValidHLL(b) {
			return ErrInvalid
		}
		if name == "addresses" {
			s.Addresses = b
		} else {
			s.Visitors = b
		}
	}
	for name, raw := range w.Top {
		if !topNames[name] {
			return ErrInvalid
		}
		t, err := readTop(raw, name == "page")
		if err != nil {
			return err
		}
		switch name {
		case "user_agent":
			s.UA = t
		case "referrer_host":
			s.ReferrerHost = t
		case "referrer_page":
			s.ReferrerPage = t
		case "host":
			s.Host = t
		case "page":
			s.Page = t
		}
	}
	if n := w.Networks; n != nil {
		var err error
		if s.Networks, err = readNetworks(n.All); err != nil {
			return err
		}
		if s.BlockedNetworks, err = readNetworks(n.Blocked); err != nil {
			return err
		}
		o, err1 := count(n.Other)
		b, err2 := count(n.BlockedOther)
		if err1 != nil || err2 != nil {
			return ErrInvalid
		}
		s.NetworksOther, s.BlockedNetworksOther = o, b
	}
	return nil
}

// PartMask is the parts of its summary a message carries, as bits: one
// part, or all of them once gathered.
func (s *Summary) PartMask() int32 {
	if s.Gathered {
		return 1<<s.Parts - 1
	}
	return 1 << (s.Part - 1)
}

// RateRoute is one route's requests and blocks in a 5-second slot.
type RateRoute struct {
	Namespace, Route  string
	Requests, Blocked int64
}

// Rate is one parsed rate message.
type Rate struct {
	Time     time.Time
	Instance string
	Routes   []RateRoute
	// Other is what the module folded past traffic_routes_max; the
	// gateway's own requests come as the route ("", "").
	Other [2]int64
}

type wireRate struct {
	Version  int               `json:"version"`
	Type     string            `json:"type"`
	Time     string            `json:"time"`
	Instance string            `json:"instance"`
	Step     int               `json:"step"`
	Routes   []json.RawMessage `json:"routes"`
	Other    []uint64          `json:"other"`
}

// ParseRate reads one rate message, strictly as ParseSummary does.
func ParseRate(raw []byte, now time.Time) (*Rate, error) {
	if len(raw) > MaxRateBytes {
		return nil, ErrInvalid
	}
	var w wireRate
	if err := strict(raw, &w); err != nil || w.Version != Version || w.Type != TypeRate || w.Step != int(RateStep/time.Second) ||
		!instance.MatchString(w.Instance) || len(w.Routes) > maxRateRoutes {
		return nil, ErrInvalid
	}
	when, err := minuteOf(w.Time, now, RateStep, RateMaxAge, RateMaxFuture)
	if err != nil {
		return nil, err
	}
	r := &Rate{Time: when, Instance: w.Instance}
	if w.Other != nil {
		// Into an array Go would drop what is past its length.
		if len(w.Other) != 2 {
			return nil, ErrInvalid
		}
		a, err1 := count(w.Other[0])
		b, err2 := count(w.Other[1])
		if err1 != nil || err2 != nil {
			return nil, ErrInvalid
		}
		r.Other = [2]int64{a, b}
	}
	seen := map[[2]string]bool{}
	for _, raw := range w.Routes {
		var ns, route string
		var req, blocked uint64
		if tuple(raw, &ns, &route, &req, &blocked) != nil || !claim(ns, route) || seen[[2]string{ns, route}] {
			return nil, ErrInvalid
		}
		seen[[2]string{ns, route}] = true
		a, err1 := count(req)
		b, err2 := count(blocked)
		if err1 != nil || err2 != nil {
			return nil, ErrInvalid
		}
		r.Routes = append(r.Routes, RateRoute{Namespace: ns, Route: route, Requests: a, Blocked: b})
	}
	return r, nil
}
