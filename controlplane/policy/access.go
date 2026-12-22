package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// MaxAccessEntries bounds each list of an access policy, its IP groups'
// entries included, and each list of a route's merged rules.
const MaxAccessEntries = 4096

// CheckAccessEntry says what is wrong with an entry of an access list or an
// IP group, or nil: the rules are the same in both.
func CheckAccessEntry(s string) error {
	_, err := parsePrefix(s)
	return err
}

// CanonicalAccessEntry gives an entry in the form merged lists hold it:
// the string given when it is that form already, so that nothing is held
// twice (review 4 H-2).
func CanonicalAccessEntry(s string) (string, error) {
	p, err := parsePrefix(s)
	if err != nil {
		return "", err
	}
	var buf [64]byte
	if b := p.AppendTo(buf[:0]); string(b) != s {
		return string(b), nil
	}
	return s, nil
}

// AccessSpec is the access policy: which client addresses may reach a route.
// The client address is the one the gateway derives from the connection and
// the gateway's trusted proxy hops, never a header the client controls.
type AccessSpec struct {
	// Allow, when set, is the only set of addresses let through. The most
	// specific layer that sets it decides it as a whole, so that a route can
	// narrow what the system setting allows. An empty, non-nil list lets
	// nobody through. Nil means "not set here".
	Allow []string
	// Deny addresses are refused. Deny lists add up across layers: a route
	// cannot lift an address the system setting refuses.
	Deny []string
	// outside collects allow entries that a less specific layer's allow
	// list does not cover. A tenant may narrow what the platform allows but
	// not widen it, so a merge that has any is invalid.
	outside []string
	// denyLayers is the deny entries of every layer merged so far, each
	// layer's counted as its own set and the layers added without removing
	// what they share: an entry a less specific layer also refuses still
	// counts, so neither the limit nor the route table's budget can tell a
	// tenant whether a hidden list holds it (reviews 2 M-2, 3 M-2).
	denyLayers int
	// allowSet is Allow read into a prefix set, made at most once per merge
	// and shared by the layers that inherit the list and by RelaxedFrom.
	allowSet *lazySet
	// canon: Allow and Deny are canonical (parsed, masked, sorted, each
	// once), as merges and prepared policies hold them.
	canon bool
	// checked is the policy's own problems, worked out by PrepareAccess:
	// a prepared policy is checked once, not on every resolve (review 3
	// M-1).
	checked *[]string
	// denyParts, in a merge of layers that each deny something, are those
	// layers' canonical lists, shared with the policies they come from;
	// Deny is then nil. A route's merged list is made only when its rules
	// are written for the proxies (DenyList), so a thousand routes under
	// one namespace's 4095 entries hold a thousand small slices, not a
	// thousand copies (review 4 H-1).
	denyParts [][]string
}

// DenyList is the merged deny list, canonical: made from the layers' lists
// when they are several.
func (s AccessSpec) DenyList() []string {
	if s.denyParts == nil {
		return s.Deny
	}
	var out []string
	for _, p := range s.denyParts {
		out = mergeSorted(out, p)
	}
	return out
}

// denyLists are the canonical deny lists the spec's deny list is made of.
func (s AccessSpec) denyLists() [][]string {
	switch {
	case s.denyParts != nil:
		return s.denyParts
	case len(s.Deny) == 0:
		return nil
	case s.canon:
		return [][]string{s.Deny}
	}
	return [][]string{canonical(s.Deny)}
}

// PrepareAccess checks a policy's lists and puts them in canonical form,
// once: what the control plane keeps from one build to the next. Validate
// then gives the problems found here without looking again.
func PrepareAccess(s AccessSpec) AccessSpec {
	problems := s.Validate()
	if problems == nil {
		problems = []string{}
	}
	s.Allow, s.Deny = canonical(s.Allow), canonical(s.Deny)
	s.canon, s.checked, s.allowSet, s.outside, s.denyLayers = true, &problems, nil, nil, 0
	return s
}

// Entries is how many entries the spec takes, as limits and the route
// table's budget count them: the allow list, and every layer's deny list
// in full.
func (s AccessSpec) Entries() int {
	return len(s.Allow) + max(len(s.Deny), s.denyLayers)
}

// allowList gives Allow in canonical form.
func (s AccessSpec) allowList() []string {
	if s.canon {
		return s.Allow
	}
	return canonical(s.Allow)
}

// Inherit implements Spec. The result is canonical: lists already so are
// merged in one pass, without parsing or sorting again, and a layer that
// adds nothing shares its parent's lists.
func (s AccessSpec) Inherit(parent AccessSpec) AccessSpec {
	own, pAllow := s.allowList(), parent.allowList()
	ownDeny, pDeny := s.denyLists(), parent.denyLists()
	// Clipped, so that appending gives this merge its own array.
	out := AccessSpec{canon: true, outside: slices.Clip(parent.outside)}
	out.denyLayers = count(ownDeny) + max(parent.denyLayers, count(pDeny))
	switch {
	case own == nil:
		out.Allow, out.allowSet = pAllow, parent.allowSet
	default:
		if pAllow != nil {
			// The parent's list is read once, into a trie: a child of n
			// entries costs n walks of at most 128 steps, not n times m
			// parses.
			by := parent.prefixes()
			for _, e := range own {
				if p, err := parsePrefix(e); err == nil && !by.covers(p) {
					out.outside = append(out.outside, e)
				}
			}
		}
		out.Allow = own
		out.allowSet = &lazySet{list: own}
	}
	// The layers' lists, shared, not merged: one is the list itself.
	switch parts := append(slices.Clip(ownDeny), pDeny...); len(parts) {
	case 0:
	case 1:
		out.Deny = parts[0]
	default:
		out.denyParts = parts
	}
	return out
}

func count(lists [][]string) int {
	n := 0
	for _, l := range lists {
		n += len(l)
	}
	return n
}

// mergeSorted merges two sorted lists without repeats into one, sharing a
// list when the other is empty.
func mergeSorted(a, b []string) []string {
	switch {
	case len(a) == 0 && b == nil:
		return a
	case len(a) == 0:
		return b
	case len(b) == 0:
		return a
	}
	out := make([]string, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] < b[j]:
			out = append(out, a[i])
			i++
		case a[i] > b[j]:
			out = append(out, b[j])
			j++
		default:
			out = append(out, a[i])
			i, j = i+1, j+1
		}
	}
	out = append(append(out, a[i:]...), b[j:]...)
	return out
}

// bare drops what only merging needs: the result is compared and copied
// as a value. What limits count (denyLayers) stays, so Entries is right.
func (s AccessSpec) bare() AccessSpec {
	s.outside, s.allowSet, s.checked = nil, nil, nil
	return s
}

// prefixes is Allow as a prefix set: the one Inherit set up, made on first
// use, when there is one.
func (s AccessSpec) prefixes() *prefixSet {
	if s.allowSet != nil {
		return s.allowSet.get()
	}
	set := newPrefixSet(s.Allow)
	return &set
}

// SetFields implements Spec.
func (s AccessSpec) SetFields() []string {
	var f []string
	if s.Allow != nil {
		f = append(f, "allow")
	}
	if len(s.Deny) > 0 || s.denyParts != nil {
		f = append(f, "deny")
	}
	return f
}

// canonical parses, masks, sorts and deduplicates a list of prefixes. It is
// only called on validated lists.
func canonical(list []string) []string {
	if list == nil {
		return nil
	}
	out := make([]string, 0, len(list))
	var buf [64]byte
	for _, s := range list {
		if p, err := parsePrefix(s); err == nil {
			// The string written is kept when it is already the canonical
			// one: lists made from groups share their entries' strings.
			if b := p.AppendTo(buf[:0]); string(b) == s {
				out = append(out, s)
			} else {
				out = append(out, string(b))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var errNotAddress = errors.New("not an IP address or CIDR prefix")

// parsePrefix accepts a CIDR prefix or a single address. A prefix with host
// bits set is refused rather than masked: "10.0.0.1/8" is more likely a
// mistake than a way of writing 10.0.0.0/8.
func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			// Said in the format's own words: netip's error quotes the
			// parser (ParseAddr("…")), which the console shows as is.
			return netip.Prefix{}, errNotAddress
		}
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("zones are not allowed")
		}
		// Refused rather than rewritten: Envoy compares addresses as
		// written, and a mapped entry is not known to match the clients
		// its IPv4 form would.
		if a.Is4In6() {
			return netip.Prefix{}, fmt.Errorf("write IPv4 addresses in IPv4 form")
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, errNotAddress
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("write IPv4 prefixes in IPv4 form")
	}
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("host bits are set; did you mean %s?", p.Masked())
	}
	return p, nil
}

// WithDefaults implements Spec. Nothing set means nothing restricted.
func (s AccessSpec) WithDefaults() AccessSpec {
	if !s.canon {
		s.Allow, s.Deny = canonical(s.Allow), canonical(s.Deny)
		s.canon = true
	}
	return s
}

// Validate implements Spec.
func (s AccessSpec) Validate() []string {
	if s.checked != nil {
		return slices.Clone(*s.checked)
	}
	var problems []string
	if n := len(s.outside); n > 0 {
		// How many, never which: the entries a less specific list does not
		// take in would tell a tenant what that list, hidden from them,
		// holds (review M-2).
		problems = append(problems, fmt.Sprintf("%d allow entries are outside what a less specific policy allows", n))
	}
	for name, list := range map[string][]string{"allow": s.Allow, "deny": s.Deny} {
		// Counted as the set the gateway gets: an address written twice,
		// or in two groups, takes one place. Merged deny lists count each
		// layer's set in full (denyLayers).
		n := len(list)
		if !s.canon {
			n = len(canonical(list))
		}
		if name == "deny" {
			n = max(n, s.denyLayers)
		}
		if n > MaxAccessEntries {
			problems = append(problems, fmt.Sprintf("more than %d %s entries", MaxAccessEntries, name))
			continue
		}
		if s.canon {
			// Canonical lists hold only entries that parsed.
			continue
		}
		for _, e := range list {
			if _, err := parsePrefix(e); err != nil {
				problems = append(problems, fmt.Sprintf("%s entry %s: %v", name, quote(e), err))
			}
		}
	}
	slices.Sort(problems)
	return problems
}

// prefixSet answers whether a prefix lies within any of a list's: a binary
// trie of the list's prefixes, one per family, so that a lookup walks at
// most the prefix's own length in bits (32 or 128 steps), whatever the
// list's size and however many lengths it has (reviews 2 H-1, 3 L-4).
type prefixSet struct {
	v4, v6 trie
}

// trie is a binary trie; node 0 is the root.
type trie struct {
	child [][2]int32
	end   []bool
}

func (t *trie) insert(a netip.Addr, bits int) {
	if len(t.child) == 0 {
		t.child, t.end = [][2]int32{{}}, []bool{false}
	}
	b := a.AsSlice()
	n := int32(0)
	for i := 0; i < bits; i++ {
		if t.end[n] {
			// A shorter prefix already covers this one.
			return
		}
		bit := b[i/8] >> (7 - i%8) & 1
		if t.child[n][bit] == 0 {
			t.child = append(t.child, [2]int32{})
			t.end = append(t.end, false)
			t.child[n][bit] = int32(len(t.child) - 1)
		}
		n = t.child[n][bit]
	}
	t.end[n] = true
}

func (t *trie) covers(a netip.Addr, bits int) bool {
	if len(t.child) == 0 {
		return false
	}
	b := a.AsSlice()
	n := int32(0)
	for i := 0; ; i++ {
		if t.end[n] {
			return true
		}
		if i == bits {
			return false
		}
		next := t.child[n][b[i/8]>>(7-i%8)&1]
		if next == 0 {
			return false
		}
		n = next
	}
}

// newPrefixSet reads a list once; entries that do not parse are left out,
// as they cover nothing (Validate reports them).
func newPrefixSet(list []string) prefixSet {
	var set prefixSet
	for _, e := range list {
		q, err := parsePrefix(e)
		if err != nil {
			continue
		}
		if q.Addr().Is4() {
			set.v4.insert(q.Addr(), q.Bits())
		} else {
			set.v6.insert(q.Addr(), q.Bits())
		}
	}
	return set
}

// covers reports whether every address of p lies in one of the set's
// prefixes: some prefix of the set, no longer than p, is p masked to it.
func (set prefixSet) covers(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return set.v4.covers(p.Addr(), p.Bits())
	}
	return set.v6.covers(p.Addr(), p.Bits())
}

// lazySet is a list's prefix set, made the first time it is asked for and
// shared by the copies of the spec that hold it: a route's own allow list
// is never inherited from, and is not read into one.
type lazySet struct {
	list []string
	set  *prefixSet
}

func (l *lazySet) get() *prefixSet {
	if l.set == nil {
		s := newPrefixSet(l.list)
		l.set = &s
	}
	return l.set
}

// RelaxedFrom implements Spec: an allow list that lets through addresses the
// base would not. Deny lists only add up and cannot relax, and a merge that
// widens an allow list is invalid; this remains for display and for the
// comparison with the built-in defaults, which allow everyone.
func (s AccessSpec) RelaxedFrom(base AccessSpec) []Relaxation {
	if s.Allow == nil || base.Allow == nil {
		// No list here lets everyone through; that is weaker than a base
		// list, and the same as none.
		if s.Allow == nil && base.Allow != nil {
			return []Relaxation{{Field: "allow", From: strings.Join(base.Allow, ","), To: "anyone"}}
		}
		return nil
	}
	if s.allowSet != nil && s.allowSet == base.allowSet {
		// One list, inherited: nothing to compare.
		return nil
	}
	var wider []string
	by := base.prefixes()
	for _, e := range s.Allow {
		p, err := parsePrefix(e)
		if err == nil && !by.covers(p) {
			wider = append(wider, e)
		}
	}
	if len(wider) == 0 {
		return nil
	}
	return []Relaxation{{Field: "allow", From: "only " + strings.Join(base.Allow, ","), To: "also " + strings.Join(wider, ",")}}
}

// Restricts reports whether the policy refuses anyone at all.
func (s AccessSpec) Restricts() bool { return s.Allow != nil || len(s.Deny) > 0 || s.denyParts != nil }
