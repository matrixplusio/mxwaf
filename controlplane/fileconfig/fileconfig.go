// Package fileconfig reads the gateway configuration from a file, for
// deployments without Kubernetes. It produces the same models as the
// Kubernetes conversion, so everything after it is shared.
//
// The format is JSON. A file is accepted as a whole or not at all: on any
// problem the caller keeps the configuration it already has.
package fileconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/matrixplusio/mxwaf/controlplane/sitelocation"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/preflight"
)

const (
	// MaxSize bounds the file before any of it is parsed.
	MaxSize = 16 << 20

	// Namespace is the namespace given to everything read from a file. The
	// policy model is written for Kubernetes and requires one; a file has
	// a single owner, so one fixed value does. It is also the namespace the
	// management API shows in file mode.
	Namespace = "file"

	// MaxGateways bounds the gateways of one file.
	MaxGateways = 64
	maxDepth    = 16
)

// ErrInvalid is returned for a file that is not accepted.
var ErrInvalid = errors.New("invalid configuration file")

// Gateway is one gateway read from the file, in the models the rest of the
// control plane works with.
type Gateway struct {
	Model envoycfg.Gateway
	// Attachments lists every route once, for policy resolution.
	Attachments []policy.Attachment
	// RouteOwner maps each route name to the object policies refer to. In a
	// file a route is its own owner.
	RouteOwner map[string]policy.ObjectRef
	// Policies holds the system setting, if the gateway has one, and the
	// policy of each route that sets one.
	Policies []policy.Policy[policy.WAFSpec]
	// Access holds the access policies, built the same way.
	Access []policy.Policy[policy.AccessSpec]
	// Definitions are the interface definitions the policies name, by path,
	// with their digests where given.
	Definitions Definitions
	// Location is where the gateway's sites are, for display only.
	Location *sitelocation.Location
}

// The types below are the file format. Field names are part of it.

type fileRoot struct {
	Gateways []fileGateway `json:"gateways"`
	// IPGroups are named address lists the gateways' and routes' access
	// lists may name, as the Kubernetes edition's IPGroups.
	IPGroups []fileIPGroup `json:"ipGroups"`
}

// fileIPGroup is a named list of addresses. Entries are written as in an
// access list; an empty group lets nobody through as an allow group and
// refuses no one as a deny group.
type fileIPGroup struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Entries     []string `json:"entries"`
}

type fileGateway struct {
	Name                  string         `json:"name"`
	TrustedProxies        []string       `json:"trustedProxies"`
	AllowLoopbackBackends bool           `json:"allowLoopbackBackends"`
	Settings              *fileSettings  `json:"settings"`
	HTTP                  *fileHTTP      `json:"http"`
	WAF                   *fileWAF       `json:"waf"`
	Access                *fileAccess    `json:"access"`
	Listeners             []fileListener `json:"listeners"`
	// ProxyProtocol, when set, makes every listener of the gateway take a
	// PROXY protocol header from a layer 4 load balancer in front of it, and
	// only from its ranges (envoycfg.Operations).
	ProxyProtocol *fileProxyProtocol `json:"proxyProtocol"`
	// Location is where the gateway's sites are, for the dashboard's map.
	Location *sitelocation.Location `json:"location"`
}

type fileProxyProtocol struct {
	// From are the load balancers' addresses or ranges as the gateway sees
	// the connections' peers.
	From []string `json:"from"`
}

type fileSettings struct {
	NormalizePath     *string `json:"normalizePath"`
	MergeSlashes      *string `json:"mergeSlashes"`
	EscapedSlashes    *string `json:"escapedSlashes"`
	UnderscoreHeaders *string `json:"underscoreHeaders"`

	// The listener parameters, named and bounded as GatewayPolicy's
	// (docs/design/configurable-layer.md, batch 1); unset is the built-in
	// value. Buffers and the connection cap are not among them.
	ConnectTimeout        *string            `json:"connectTimeout"`
	IdleConnectionTimeout *string            `json:"idleConnectionTimeout"`
	RequestHeadersTimeout *string            `json:"requestHeadersTimeout"`
	StreamIdleTimeout     *string            `json:"streamIdleTimeout"`
	MaxRequestHeaders     *int64             `json:"maxRequestHeaders"`
	HTTP2                 *fileHTTP2Settings `json:"http2"`
}

type fileHTTP2Settings struct {
	ConnectionWindowBytes *int64 `json:"connectionWindowBytes"`
	MaxConcurrentStreams  *int64 `json:"maxConcurrentStreams"`
}

// fileHTTP opens methods and HTTP/1.0 beyond the protocol guards and puts
// pages on the gateway's own errors (envoycfg.HTTPOptions).
type fileHTTP struct {
	ExtraMethods []string       `json:"extraMethods"`
	HTTP10       bool           `json:"http10"`
	ErrorPages   []fileResponse `json:"errorPages"`
}

// fileResponse is a fixed answer, its body given inline.
type fileResponse struct {
	Status      uint32 `json:"status"`
	ContentType string `json:"contentType"`
	Body        string `json:"body"`
}

func (f fileResponse) model() envoycfg.Response {
	return envoycfg.Response{Status: f.Status, ContentType: f.ContentType, Body: f.Body}
}

func (f *fileHTTP) options() envoycfg.HTTPOptions {
	var o envoycfg.HTTPOptions
	if f == nil {
		return o
	}
	o.ExtraMethods, o.HTTP10 = append([]string(nil), f.ExtraMethods...), f.HTTP10
	for _, p := range f.ErrorPages {
		o.ErrorPages = append(o.ErrorPages, p.model())
	}
	return o
}

type fileListener struct {
	Name   string      `json:"name"`
	Port   uint32      `json:"port"`
	TLS    *fileTLS    `json:"tls"`
	Routes []fileRoute `json:"routes"`
	// TCP, in place of tls and routes, forwards every connection to its
	// backends as it is: nothing reads what it carries, so neither the WAF
	// nor access lists apply to it.
	TCP *fileTCP `json:"tcp"`
}

// fileTCP is a listener's one TCP route.
type fileTCP struct {
	Name     string         `json:"name"`
	Backend  *fileBackend   `json:"backend"`
	Backends []fileWeighted `json:"backends"`
}

// fileTLS makes a listener terminate TLS. Each certificate serves the
// server name it is listed under; one without a server name is the
// default. Several under one name are served side by side (e.g. RSA and
// ECDSA).
type fileTLS struct {
	Certificates []fileCert `json:"certificates"`
}

type fileCert struct {
	ServerName string `json:"serverName"`
	CertFile   string `json:"certFile"`
	KeyFile    string `json:"keyFile"`
}

type fileRoute struct {
	Name       string       `json:"name"`
	Hostnames  []string     `json:"hostnames"`
	PathPrefix string       `json:"pathPrefix"`
	PathExact  string       `json:"pathExact"`
	Method     string       `json:"method"`
	Headers    []fileMatch  `json:"headers"`
	Query      []fileMatch  `json:"query"`
	Backend    *fileBackend `json:"backend"`
	// Backends splits the route's traffic by weight, in place of Backend.
	Backends []fileWeighted `json:"backends"`
	WAF      *fileWAF       `json:"waf"`
	Access   *fileAccess    `json:"access"`
	Timeouts *fileTimeouts  `json:"timeouts"`
	Retry    *fileRetry     `json:"retry"`
	// DirectResponse answers in place of backends.
	DirectResponse *fileResponse `json:"directResponse"`
	// Redirect answers, in place of backends, with a redirect to HTTPS:
	// same host and path, on a listener without TLS only.
	Redirect *fileRedirect `json:"redirect"`
}

// fileRedirect sends a plain HTTP request to HTTPS and changes nothing
// else: the path is kept, and the host is the route's own name, or the
// request's for a route without one or with "*" (envoycfg.redirectAction),
// which the guard has already checked. No redirect written here can send a
// visitor to another site, or from HTTPS down to HTTP (review M-1).
type fileRedirect struct {
	// Scheme is "https", the default and the only one.
	Scheme string `json:"scheme"`
	// Port 0 is the scheme's well-known port.
	Port uint32 `json:"port"`
	// Status is 301 (the default), 302, 303, 307 or 308.
	Status uint32 `json:"status"`
}

func (f fileRedirect) model(problem func(string)) envoycfg.Redirect {
	d := envoycfg.Redirect{Scheme: f.Scheme, Port: f.Port, Status: f.Status}
	if d.Scheme == "" {
		d.Scheme = "https"
	}
	if d.Scheme != "https" {
		problem("redirect scheme must be https: " + quote(f.Scheme))
	}
	if d.Port > 65535 {
		problem(fmt.Sprintf("redirect port must be 1 to 65535, or 0 for the scheme's own: %d", d.Port))
	}
	if d.Status == 0 {
		d.Status = 301
	}
	switch d.Status {
	case 301, 302, 303, 307, 308:
	default:
		problem(fmt.Sprintf("redirect status must be 301, 302, 303, 307 or 308: %d", d.Status))
	}
	return d
}

// fileTimeouts and fileRetry mirror Gateway API's, durations included
// ("10s", "1m30s"); "0s" asks for no timeout: the longest allowed for the
// whole request, none per try.
type fileTimeouts struct {
	Request        string `json:"request"`
	BackendRequest string `json:"backendRequest"`
}

type fileRetry struct {
	Codes []uint32 `json:"codes"`
	// Attempts defaults to 1.
	Attempts *uint32 `json:"attempts"`
	Backoff  string  `json:"backoff"`
}

// fileMatch matches a header or query parameter by exact value. Header
// names are written in lower case. Regular expressions are not supported;
// see envoycfg.
type fileMatch struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type fileWeighted struct {
	fileBackend
	// Weight defaults to 1; 0 sends this backend nothing.
	Weight *uint32 `json:"weight"`
}

type fileBackend struct {
	Name      string         `json:"name"`
	Endpoints []fileEndpoint `json:"endpoints"`
	// TLS makes the gateway speak TLS to the backend and check its
	// certificate; there is no way to skip the check.
	TLS *fileBackendTLS `json:"tls"`
}

// fileBackendTLS is how a backend's certificate is checked: it must chain to
// the CA file, or to the host's system bundle, and carry one of
// subjectAltNames, or serverName when there are none.
type fileBackendTLS struct {
	ServerName      string   `json:"serverName"`
	CAFile          string   `json:"caFile"`
	SystemCA        bool     `json:"systemCA"`
	SubjectAltNames []string `json:"subjectAltNames"`
}

// systemCAFiles are where Rocky/RHEL and Debian/Ubuntu keep the bundle of
// trusted CAs, in that order.
var systemCAFiles = []string{"/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt"}

// systemCAFile is the host's bundle, "" when there is none. The gateway is
// on the same host as the control plane, so what is found here is what the
// proxy reads.
func systemCAFile() string {
	for _, p := range systemCAFiles {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func (b fileBackend) model(problem func(string)) envoycfg.Backend {
	out := envoycfg.Backend{Name: b.Name}
	for _, e := range b.Endpoints {
		out.Endpoints = append(out.Endpoints, envoycfg.Endpoint{Host: e.Host, Port: e.Port})
	}
	t := b.TLS
	if t == nil {
		return out
	}
	where := "backend " + quote(b.Name) + " tls: "
	u := &envoycfg.UpstreamTLS{ServerName: t.ServerName, CAFile: t.CAFile}
	switch {
	case t.SystemCA == (t.CAFile != ""):
		problem(where + "give either caFile or systemCA")
	case t.SystemCA:
		if u.CAFile = systemCAFile(); u.CAFile == "" {
			problem(where + "this host has no system CA bundle")
		}
	}
	for _, n := range t.SubjectAltNames {
		u.SubjectAltNames = append(u.SubjectAltNames, envoycfg.SubjectAltName{Value: n})
	}
	out.TLS = u
	return out
}

// backends reads a route's backend or its weighted backends; exactly one
// of the two is given.
func backends(one *fileBackend, many []fileWeighted, problem func(string)) (single envoycfg.Backend, split []envoycfg.WeightedBackend) {
	switch {
	case (one == nil) == (many == nil):
		problem("give either backend or backends")
	case one == nil && len(many) == 0:
		problem("backends lists no backend")
	case one != nil:
		single = one.model(problem)
	default:
		for _, b := range many {
			w := uint32(1)
			if b.Weight != nil {
				w = *b.Weight
			}
			split = append(split, envoycfg.WeightedBackend{Backend: b.fileBackend.model(problem), Weight: w})
		}
	}
	return single, split
}

type fileEndpoint struct {
	Host string `json:"host"`
	Port uint32 `json:"port"`
}

// fileWAF mirrors the policy model and the Kubernetes resource one to one,
// with the same value names.
type fileWAF struct {
	Mode                 *string        `json:"mode"`
	Level                *string        `json:"level"`
	OnEngineError        *string        `json:"onEngineError"`
	MaxBodyBytes         *int64         `json:"maxBodyBytes"`
	InspectBodyBytes     *int64         `json:"inspectBodyBytes"`
	OverInspectLimit     *string        `json:"overInspectLimit"`
	Semantic             *string        `json:"semantic"`
	UnparsedBody         *string        `json:"unparsedBody"`
	MalformedBody        *string        `json:"malformedBody"`
	AmbiguousContentType *string        `json:"ambiguousContentType"`
	TooManyArguments     *string        `json:"tooManyArguments"`
	EncodedBody          *string        `json:"encodedBody"`
	RawScan              *string        `json:"rawScan"`
	ExcludedRules        []int64        `json:"excludedRules"`
	ExcludedTargets      []fileTarget   `json:"excludedTargets"`
	ExcludedSemantic     []fileSemantic `json:"excludedSemantic"`
	Context              *fileContext   `json:"context"`
}

// fileContext is the context layer. The definition is a file on the
// gateway, which the control plane may not be able to read: its digest is
// given when known, and the module then checks it.
type fileContext struct {
	Mode              *string         `json:"mode"`
	Definition        *fileDefinition `json:"definition"`
	UnknownParameters *string         `json:"unknownParameters"`
	OnFailure         *string         `json:"onFailure"`
}

type fileDefinition struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Base   string `json:"base"`
}

type fileSemantic struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

type fileTarget struct {
	Rule   int64  `json:"rule"`
	Target string `json:"target"`
}

// proxyRanges parses the trusted proxy ranges. A bad entry is reported, not
// skipped: skipping it would leave that proxy's clients all looking like the
// proxy.
func proxyRanges(problems *[]string, where string, list []string) []netip.Prefix {
	if list == nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			// PrefixFrom would drop a zone silently.
			if aerr != nil || a.Zone() != "" {
				*problems = append(*problems, where+": trustedProxies entry is not an address or prefix: "+quote(s))
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		// Kept as written; the generator refuses one that is not canonical.
		out = append(out, p)
	}
	return out
}

// fileAccess mirrors the access policy. An absent "allow" is not set; an
// empty one lets nobody through.
type fileAccess struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
	// AllowGroups and DenyGroups name IP groups whose entries are added to
	// the lists. Groups set allow even when they hold nothing: an allow list
	// of empty groups lets nobody through rather than everyone.
	AllowGroups []string `json:"allowGroups"`
	DenyGroups  []string `json:"denyGroups"`
}

func (a *fileAccess) spec(problems *[]string, where string, groups *groupExpander) policy.AccessSpec {
	s := policy.AccessSpec{Allow: a.Allow, Deny: a.Deny}
	if len(a.AllowGroups) > 0 {
		s.Allow = groups.expand(problems, where+" allowGroups", append([]string{}, a.Allow...), a.AllowGroups)
	}
	if len(a.DenyGroups) > 0 {
		s.Deny = groups.expand(problems, where+" denyGroups", a.Deny, a.DenyGroups)
	}
	return s
}

// The Kubernetes edition's bounds on groups (api/v1alpha1 IPGroup and
// kube.MaxGroupsPerNamespace): a file is one namespace.
const (
	MaxIPGroups           = 64
	MaxIPGroupEntries     = 1024
	maxIPGroupDescription = 256
	maxIPGroupName        = 63
)

// ipGroups are the file's groups by name, their entries in canonical form;
// nil for a group with a problem, already reported.
type ipGroups map[string][]string

// MaxGroupExpansion bounds the entries groups add across the whole file,
// each reference counting its group's entries (review H-1): a short file
// naming four full groups on thousands of routes would otherwise expand
// into gigabytes before any later budget. It is the gateway access
// budget, envoycfg.MaxGatewayAccessEntries, so a file within it never needs
// more than one gateway may hold.
const MaxGroupExpansion = 400000

// groupExpander expands references within MaxGroupExpansion, reusing one
// set for the checks of every list.
type groupExpander struct {
	groups ipGroups
	added  int
	over   bool
	seen   map[string]struct{}
	// done keeps each expansion made, by its inline list and references:
	// routes naming the same groups share one list, clipped so that an
	// append anywhere copies it rather than writing into another's.
	done map[string][]string
}

func parseIPGroups(problems *[]string, in []fileIPGroup) ipGroups {
	if len(in) > MaxIPGroups {
		*problems = append(*problems, fmt.Sprintf("more than %d IP groups", MaxIPGroups))
		in = in[:MaxIPGroups]
	}
	out := make(ipGroups, len(in))
	for _, fg := range in {
		where := "IP group " + quote(fg.Name)
		if !validGroupName(fg.Name) {
			*problems = append(*problems, where+": the name is 1 to 63 lower-case letters, digits and '-', starting and ending with a letter or digit")
			continue
		}
		if _, dup := out[fg.Name]; dup {
			*problems = append(*problems, where+": defined twice")
			continue
		}
		out[fg.Name] = nil
		// As on Kubernetes: bytes, and only printable characters on one
		// line, the description being shown wherever the group is picked
		// (review L-5).
		if len(fg.Description) > maxIPGroupDescription {
			*problems = append(*problems, fmt.Sprintf("%s: description longer than %d bytes", where, maxIPGroupDescription))
			continue
		}
		if strings.IndexFunc(fg.Description, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
			*problems = append(*problems, where+": description: only printable characters on one line")
			continue
		}
		if len(fg.Entries) > MaxIPGroupEntries {
			*problems = append(*problems, fmt.Sprintf("%s: more than %d entries", where, MaxIPGroupEntries))
			continue
		}
		entries := make([]string, 0, len(fg.Entries))
		seen := make(map[string]bool, len(fg.Entries))
		bad := false
		for _, e := range fg.Entries {
			c, err := policy.CanonicalAccessEntry(e)
			if err != nil {
				*problems = append(*problems, fmt.Sprintf("%s: entry %s: %v", where, quote(e), err))
				bad = true
				break
			}
			if !seen[c] {
				seen[c] = true
				entries = append(entries, c)
			}
		}
		if !bad {
			out[fg.Name] = entries
		}
	}
	return out
}

func validGroupName(n string) bool {
	if n == "" || len(n) > maxIPGroupName || n[0] == '-' || n[len(n)-1] == '-' {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// expand adds to list the entries of the groups refs name, each once. A
// group that does not exist or has a problem, or one named twice, is a
// problem of the file, which is then refused whole; so is a list longer
// than policy.MaxAccessEntries, where the expansion stops, and expansions
// past MaxGroupExpansion in all.
func (x *groupExpander) expand(problems *[]string, where string, list, refs []string) (out []string) {
	if x.seen == nil {
		x.seen = map[string]struct{}{}
	}
	if len(refs) > MaxIPGroups {
		*problems = append(*problems, fmt.Sprintf("%s: more than %d IP groups named", where, MaxIPGroups))
		return list
	}
	// Every part with its length: no entry or name, whatever bytes it holds,
	// can make two inputs one key (review L-A). Only an expansion without
	// problems is kept, so a hit is the same input, already checked.
	var kb strings.Builder
	for _, part := range [][]string{list, refs} {
		fmt.Fprintf(&kb, "%d;", len(part))
		for _, e := range part {
			fmt.Fprintf(&kb, "%d:%s", len(e), e)
		}
	}
	key := kb.String()
	if got, ok := x.done[key]; ok {
		// Counted again: the lists are still each walked downstream.
		for _, ref := range refs {
			x.added += len(x.groups[ref])
		}
		if x.added > MaxGroupExpansion && !x.over {
			x.over = true
			*problems = append(*problems, fmt.Sprintf("%s: the IP groups named across the file add more than %d entries in all; name fewer groups on fewer routes, or put the routes under one gateway-wide list", where, MaxGroupExpansion))
		}
		if x.over {
			// Refused already: past the bound nothing more is expanded.
			return list
		}
		return got
	}
	before := len(*problems)
	defer func() {
		if len(*problems) == before {
			if x.done == nil {
				x.done = map[string][]string{}
			}
			x.done[key] = slices.Clip(list)
		}
	}()
	clear(x.seen)
	for _, e := range list {
		if c, err := policy.CanonicalAccessEntry(e); err == nil {
			x.seen[c] = struct{}{}
		} else {
			x.seen[e] = struct{}{}
		}
	}
	for i, ref := range refs {
		entries, ok := x.groups[ref]
		switch {
		case slices.Contains(refs[:i], ref):
			*problems = append(*problems, fmt.Sprintf("%s: IP group %s is named more than once", where, quote(ref)))
			continue
		case !ok:
			*problems = append(*problems, fmt.Sprintf("%s: IP group %s does not exist", where, quote(ref)))
			continue
		case entries == nil:
			*problems = append(*problems, fmt.Sprintf("%s: IP group %s is not valid", where, quote(ref)))
			continue
		}
		if x.over {
			continue
		}
		if x.added += len(entries); x.added > MaxGroupExpansion {
			x.over = true
			*problems = append(*problems, fmt.Sprintf("%s: the IP groups named across the file add more than %d entries in all; name fewer groups on fewer routes, or put the routes under one gateway-wide list", where, MaxGroupExpansion))
			continue
		}
		for _, e := range entries {
			if _, dup := x.seen[e]; dup {
				continue
			}
			if len(x.seen) == policy.MaxAccessEntries {
				*problems = append(*problems, fmt.Sprintf("%s: more than %d entries with the groups'", where, policy.MaxAccessEntries))
				return list
			}
			x.seen[e] = struct{}{}
			list = append(list, e)
		}
	}
	return list
}

// choice maps a value that is present to the model's, and refuses anything
// it does not know. A value that is present but wrong must never be read as
// absent: absent means "inherit", so a typo would silently swap the setting
// for the parent's.
func choice[T any](problems *[]string, where, field string, v *string, known map[string]T) T {
	var zero T
	if v == nil {
		return zero
	}
	if t, ok := known[*v]; ok {
		return t
	}
	*problems = append(*problems, fmt.Sprintf("%s: %s: unknown value %s", where, field, quote(*v)))
	return zero
}

func quote(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return fmt.Sprintf("%q", s)
}

// Definitions resolves a file's interface definitions: the path is the
// reference itself.
type Definitions map[string]FileDefinition

// FileDefinition is what is known of one definition file: the digest the
// file gives or ReadDefinitions computed, and what is wrong with its
// content when it could be read.
type FileDefinition struct {
	SHA256, Problem string
	// Skip is how the module is told why, when there is a Problem.
	Skip string
}

// Resolve implements dataplane.Definitions.
func (d Definitions) Resolve(ref string) (dataplane.ResolvedDefinition, error) {
	def, ok := d[ref]
	if !ok {
		return dataplane.ResolvedDefinition{}, fmt.Errorf("%s is not named by this file", ref)
	}
	if def.Problem != "" {
		return dataplane.ResolvedDefinition{}, &dataplane.DefinitionProblem{Reason: def.Problem, Skip: def.Skip}
	}
	return dataplane.ResolvedDefinition{Path: ref, SHA256: def.SHA256}, nil
}

// maxDefinitionFile is the module's limit.
const maxDefinitionFile = 4 << 20

// ReadDefinitions reads the definition files a gateway names, where they
// can be read here, which they need not be: the proxies may run elsewhere.
// One read gets its digest when the file gives none, so that a changed
// file is a changed configuration, and its content checked, so that a
// definition the module would refuse closes its routes instead of holding
// back the whole configuration. It returns the paths left without a digest,
// whose content the configuration then does not pin.
//
// The cache, which may be nil, saves reading and parsing files that did not
// change: this runs at every poll. The checker, which may also be nil, is the
// module's own check: without one, only the plainest mistakes are caught, and
// a definition the module refuses holds back the whole gateway's configuration.
func ReadDefinitions(ctx context.Context, g *Gateway, cache *DefinitionCache, checker *preflight.Checker) (unpinned []string) {
	for _, path := range slices.Sorted(maps.Keys(g.Definitions)) {
		def := g.Definitions[path]
		got, problem, err := cache.read(ctx, path, checker)
		if err != nil {
			if def.SHA256 == "" {
				unpinned = append(unpinned, path)
			}
			continue
		}
		switch {
		case def.SHA256 != "" && def.SHA256 != got:
			def.Problem, def.Skip = path+" does not have the sha256 the file gives", dataplane.SkipRefused
		case problem != "":
			def.Problem, def.Skip = path+problem, dataplane.SkipRefused
			if problem == notCheckedProblem {
				def.Skip = dataplane.SkipNotChecked
			}
		}
		def.SHA256 = got
		g.Definitions[path] = def
	}
	return unpinned
}

// DefinitionCache remembers what was found in definition files, by the file
// and its size and modification time.
type DefinitionCache struct {
	files map[string]cachedDefinition
}

type cachedDefinition struct {
	info            os.FileInfo
	sha256, problem string
}

// maxCachedDefinitions bounds a cache that outlives many configurations.
const maxCachedDefinitions = 4096

func (c *DefinitionCache) read(ctx context.Context, path string, checker *preflight.Checker) (digest, problem string, err error) {
	var info os.FileInfo
	if c != nil {
		if info, err = os.Stat(path); err == nil {
			if f, ok := c.files[path]; ok && os.SameFile(f.info, info) && f.info.Size() == info.Size() && f.info.ModTime().Equal(info.ModTime()) {
				return f.sha256, f.problem, nil
			}
		}
	}
	data, err := readRegular(path, maxDefinitionFile)
	if err != nil {
		if c != nil {
			delete(c.files, path)
		}
		return "", "", err
	}
	sum := sha256.Sum256(data)
	digest = hex.EncodeToString(sum[:])
	if !json.Valid(data) {
		problem = " is not JSON"
	} else if p := dataplane.OpenAPIProblem(data); p != "" {
		problem = ": " + p
	} else if checker != nil {
		switch verdict, detail := checker.Check(ctx, data); verdict {
		case preflight.Passed:
		case preflight.Refused:
			// Fixed texts: a problem is part of the file's digest, and the
			// tool's words name a temporary file. Not kept here either: the
			// tool also refuses over a file it could not read.
			slog.Warn("the WAF module would not load an interface definition", "path", path, "detail", detail)
			return digest, ": the WAF module would not load it", nil
		default:
			// Its routes run without the context layer; asked again later.
			slog.Warn("an interface definition could not be checked", "path", path, "detail", detail)
			return digest, notCheckedProblem, nil
		}
	}
	// Stamped from before the read: a change during it is seen at the next
	// poll, at the price of one read too many.
	if c != nil && info != nil {
		if c.files == nil || len(c.files) >= maxCachedDefinitions {
			c.files = map[string]cachedDefinition{}
		}
		c.files[path] = cachedDefinition{info: info, sha256: digest, problem: problem}
	}
	return digest, problem, nil
}

const notCheckedProblem = ": it could not be checked"

var readFailures = map[string]policy.ReadFailure{"Scan": policy.ReadFailureScan, "Block": policy.ReadFailureBlock}

func (w *fileWAF) spec(problems *[]string, where string, defs Definitions) policy.WAFSpec {
	s := policy.WAFSpec{
		Mode: choice(problems, where, "mode", w.Mode, map[string]policy.Mode{
			"Off": policy.ModeOff, "Observe": policy.ModeObserve, "Block": policy.ModeBlock}),
		Level: choice(problems, where, "level", w.Level, map[string]policy.Level{
			"Relaxed": policy.LevelRelaxed, "Balanced": policy.LevelBalanced, "Strict": policy.LevelStrict}),
		OnEngineError: choice(problems, where, "onEngineError", w.OnEngineError, map[string]policy.FailureMode{
			"Allow": policy.FailureAllow, "Deny": policy.FailureDeny}),
		OverInspectLimit: choice(problems, where, "overInspectLimit", w.OverInspectLimit, map[string]policy.OverLimitAction{
			"Reject": policy.OverLimitReject, "InspectPrefix": policy.OverLimitInspectPrefix}),
		Semantic: choice(problems, where, "semantic", w.Semantic, map[string]policy.SemanticMode{
			"Off": policy.SemanticOff, "Record": policy.SemanticRecord, "Combine": policy.SemanticCombine, "Block": policy.SemanticBlock}),
		UnparsedBody: choice(problems, where, "unparsedBody", w.UnparsedBody, map[string]policy.UnparsedAction{
			"Record": policy.UnparsedRecord, "Block": policy.UnparsedBlock}),
		MalformedBody:        choice(problems, where, "malformedBody", w.MalformedBody, readFailures),
		AmbiguousContentType: choice(problems, where, "ambiguousContentType", w.AmbiguousContentType, readFailures),
		TooManyArguments:     choice(problems, where, "tooManyArguments", w.TooManyArguments, readFailures),
		EncodedBody:          choice(problems, where, "encodedBody", w.EncodedBody, readFailures),
		RawScan: choice(problems, where, "rawScan", w.RawScan, map[string]policy.RawScanMode{
			"Off": policy.RawScanOff, "Semantic": policy.RawScanSemantic}),
		ExcludedRules: append([]int64(nil), w.ExcludedRules...),
	}
	for _, t := range w.ExcludedTargets {
		s.ExcludedTargets = append(s.ExcludedTargets, policy.ExcludedTarget{Rule: t.Rule, Target: t.Target})
	}
	for _, e := range w.ExcludedSemantic {
		s.ExcludedSemantic = append(s.ExcludedSemantic, policy.SemanticExclusion{Kind: e.Kind, Target: e.Target})
	}
	if c := w.Context; c != nil {
		s.Context = choice(problems, where, "context.mode", c.Mode, map[string]policy.ContextMode{
			"Off": policy.ContextOff, "Record": policy.ContextRecord, "Block": policy.ContextBlock})
		s.UnknownParameters = choice(problems, where, "context.unknownParameters", c.UnknownParameters, map[string]policy.UnknownParameters{
			"Allow": policy.UnknownAllow, "Record": policy.UnknownRecord, "Block": policy.UnknownBlock})
		s.ContextOnFailure = choice(problems, where, "context.onFailure", c.OnFailure, map[string]policy.ContextFailure{
			"Skip": policy.ContextFailureSkip, "Reject": policy.ContextFailureReject})
		if d := c.Definition; d != nil {
			if !strings.HasPrefix(d.Path, "/") {
				*problems = append(*problems, where+": context.definition.path must be absolute")
			}
			if d.SHA256 != "" && (len(d.SHA256) != 64 || strings.Trim(d.SHA256, "0123456789abcdef") != "") {
				*problems = append(*problems, where+": context.definition.sha256 is 64 lower-case hex digits")
			}
			s.Definition = &policy.Definition{Ref: d.Path, Base: d.Base}
			// One file has one content: two digests for it cannot both hold.
			if prev, seen := defs[d.Path]; seen && prev.SHA256 != d.SHA256 {
				*problems = append(*problems, where+": context.definition.sha256 differs from another use of "+d.Path)
			} else if !seen {
				defs[d.Path] = FileDefinition{SHA256: d.SHA256}
			}
		}
	}
	// An explicit zero is not "unset" either.
	if w.MaxBodyBytes != nil && *w.MaxBodyBytes <= 0 {
		*problems = append(*problems, where+": maxBodyBytes must be positive")
	}
	if w.InspectBodyBytes != nil && *w.InspectBodyBytes <= 0 {
		*problems = append(*problems, where+": inspectBodyBytes must be positive")
	}
	if w.MaxBodyBytes != nil {
		s.MaxBodyBytes = *w.MaxBodyBytes
	}
	if w.InspectBodyBytes != nil {
		s.InspectBodyBytes = *w.InspectBodyBytes
	}
	for _, msg := range s.Validate() {
		*problems = append(*problems, where+": "+msg)
	}
	return s
}

func (f *fileSettings) settings(problems *[]string, where string) policy.GatewaySettings {
	if f == nil {
		return policy.GatewaySettings{}
	}
	toggle := map[string]policy.Toggle{"On": policy.On, "Off": policy.Off}
	out := policy.GatewaySettings{
		NormalizePath: choice(problems, where, "normalizePath", f.NormalizePath, toggle),
		MergeSlashes:  choice(problems, where, "mergeSlashes", f.MergeSlashes, toggle),
		EscapedSlashes: choice(problems, where, "escapedSlashes", f.EscapedSlashes, map[string]policy.EscapedSlashAction{
			"Reject": policy.EscapedSlashReject, "Keep": policy.EscapedSlashKeep}),
		UnderscoreHeaders: choice(problems, where, "underscoreHeaders", f.UnderscoreHeaders, map[string]policy.UnderscoreHeaderAction{
			"RejectRequest": policy.UnderscoreRejectRequest, "DropHeader": policy.UnderscoreDropHeader, "Allow": policy.UnderscoreAllow}),
	}
	dur := func(field string, v *string) *time.Duration {
		if v == nil {
			return nil
		}
		d, ok := envoycfg.ParseDuration(*v)
		if !ok {
			*problems = append(*problems, fmt.Sprintf("%s: %s: %s is not a duration such as 10s", where, field, quote(*v)))
			return nil
		}
		return &d
	}
	// Counts are read wide and bounded here, so that a negative or huge
	// number is named as out of range instead of wrapping.
	count := func(field string, v *int64, lo, hi uint32) *uint32 {
		if v == nil {
			return nil
		}
		if *v < int64(lo) || *v > int64(hi) {
			*problems = append(*problems, fmt.Sprintf("%s: %s must be from %d to %d", where, field, lo, hi))
			return nil
		}
		u := uint32(*v)
		return &u
	}
	out.ConnectTimeout = dur("connectTimeout", f.ConnectTimeout)
	out.IdleConnectionTimeout = dur("idleConnectionTimeout", f.IdleConnectionTimeout)
	out.RequestHeadersTimeout = dur("requestHeadersTimeout", f.RequestHeadersTimeout)
	out.StreamIdleTimeout = dur("streamIdleTimeout", f.StreamIdleTimeout)
	out.MaxRequestHeaders = count("maxRequestHeaders", f.MaxRequestHeaders, policy.MinRequestHeaders, policy.MaxRequestHeadersCap)
	if h := f.HTTP2; h != nil {
		out.ConnectionWindowBytes = count("http2.connectionWindowBytes", h.ConnectionWindowBytes, policy.MinConnectionWindowBytes, policy.MaxConnectionWindowBytes)
		out.MaxConcurrentStreams = count("http2.maxConcurrentStreams", h.MaxConcurrentStreams, policy.MinConcurrentStreams, policy.MaxConcurrentStreamsCap)
	}
	// The durations' bounds are checked once, with the rest of the
	// gateway in Parse (g.Model.Validate), so a value is not named twice.
	return out
}

// Parse reads a configuration file.
//
// Unknown fields are an error rather than ignored: a misspelt "waf" or
// "mode" would otherwise leave a route with the default policy while its
// author believes it is set.
func Parse(data []byte) ([]Gateway, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxSize)
	}
	if err := strictJSON(data); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var root fileRoot
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, clip(err.Error()))
	}
	// One document only: anything after it is not configuration we read,
	// and must not be mistaken for some.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: content after the configuration object", ErrInvalid)
	}
	if len(root.Gateways) == 0 {
		return nil, fmt.Errorf("%w: no gateways", ErrInvalid)
	}
	if len(root.Gateways) > MaxGateways {
		return nil, fmt.Errorf("%w: more than %d gateways", ErrInvalid, MaxGateways)
	}

	var problems []string
	var out []Gateway
	groups := &groupExpander{groups: parseIPGroups(&problems, root.IPGroups)}
	gatewayNames := map[string]bool{}
	// Policies refer to a route by name alone, so a name must mean one route
	// in the whole file, not just in its listener.
	routeNames := map[string]bool{}
	for _, fg := range root.Gateways {
		where := "gateway " + quote(fg.Name)
		if gatewayNames[fg.Name] {
			problems = append(problems, where+": defined twice")
		}
		gatewayNames[fg.Name] = true

		g := Gateway{
			Model: envoycfg.Gateway{
				Name:                  fg.Name,
				Settings:              fg.Settings.settings(&problems, where+" settings"),
				TrustedProxies:        proxyRanges(&problems, where, fg.TrustedProxies),
				AllowLoopbackBackends: fg.AllowLoopbackBackends,
				HTTP:                  fg.HTTP.options(),
				// A host's first file has a listener and no site: the
				// welcome page shows the install works.
				Welcome: true,
			},
			RouteOwner:  map[string]policy.ObjectRef{},
			Definitions: Definitions{},
		}
		if pp := fg.ProxyProtocol; pp != nil {
			g.Model.Operations = &envoycfg.Operations{ProxyProtocol: true, ProxyProtocolFrom: proxyRanges(&problems, where+" proxyProtocol", pp.From)}
			if len(pp.From) == 0 {
				// Envoy believes the header from any peer: without ranges, a
				// client reaching the gateway directly could pick its address.
				problems = append(problems, where+": proxyProtocol needs from")
			}
		}
		if fg.Location != nil {
			for _, p := range fg.Location.Problems() {
				problems = append(problems, where+": "+p)
			}
			loc := *fg.Location
			g.Location = &loc
		}
		gwRef := policy.ObjectRef{Namespace: Namespace, Name: fg.Name}
		if fg.WAF != nil {
			g.Policies = append(g.Policies, policy.Policy[policy.WAFSpec]{
				Meta: policy.Meta{Namespace: Namespace, Name: fg.Name + ".system", Target: policy.Target{Scope: policy.ScopeGateway, Name: fg.Name}},
				Spec: fg.WAF.spec(&problems, where+" waf", g.Definitions),
			})
		}
		if fg.Access != nil {
			g.Access = append(g.Access, policy.Policy[policy.AccessSpec]{
				Meta: policy.Meta{Namespace: Namespace, Name: fg.Name + ".system", Target: policy.Target{Scope: policy.ScopeGateway, Name: fg.Name}},
				Spec: fg.Access.spec(&problems, where+" access", groups),
			})
		}
		if len(fg.Listeners) == 0 {
			// Valid for the generator (see Gateway.Validate), but in a file
			// it can only be a mistake: nothing would be served.
			problems = append(problems, where+": gateway has no listeners")
		}
		for _, fl := range fg.Listeners {
			l := envoycfg.Listener{Name: fl.Name, Port: fl.Port}
			if t := fl.TCP; t != nil {
				lwhere := where + " listener " + quote(fl.Name)
				if fl.TLS != nil || fl.Routes != nil {
					problems = append(problems, lwhere+": a TCP listener has neither tls nor routes")
				}
				if routeNames[t.Name] {
					problems = append(problems, lwhere+": the route name is used more than once in the file")
				}
				routeNames[t.Name] = true
				r := envoycfg.L4Route{Name: t.Name}
				single, split := backends(t.Backend, t.Backends, func(msg string) { problems = append(problems, lwhere+" tcp: "+msg) })
				if t.Backend != nil {
					split = []envoycfg.WeightedBackend{{Backend: single, Weight: 1}}
				}
				r.Backends = split
				l.L4 = &envoycfg.L4Listener{Routes: []envoycfg.L4Route{r}}
				g.Model.Listeners = append(g.Model.Listeners, l)
				continue
			}
			if fl.TLS != nil {
				l.TLS = &envoycfg.ListenerTLS{}
				if len(fl.TLS.Certificates) == 0 {
					problems = append(problems, where+" listener "+quote(fl.Name)+": tls needs certificates")
				}
				for i, c := range fl.TLS.Certificates {
					// Named after the listener, which is unique in the gateway.
					name := fl.Name + ".c" + strconv.Itoa(i)
					g.Model.Secrets = append(g.Model.Secrets, envoycfg.Secret{Name: name, CertFile: c.CertFile, KeyFile: c.KeyFile})
					j := slices.IndexFunc(l.TLS.Chains, func(ch envoycfg.TLSChain) bool { return ch.ServerName == c.ServerName })
					if j < 0 {
						l.TLS.Chains = append(l.TLS.Chains, envoycfg.TLSChain{ServerName: c.ServerName})
						j = len(l.TLS.Chains) - 1
					}
					l.TLS.Chains[j].Certificates = append(l.TLS.Chains[j].Certificates, name)
				}
			}
			for _, fr := range fl.Routes {
				rwhere := where + " route " + quote(fr.Name)
				if routeNames[fr.Name] {
					problems = append(problems, rwhere+": the route name is used more than once in the file")
				}
				routeNames[fr.Name] = true
				r := envoycfg.Route{
					Name:       fr.Name,
					Hostnames:  append([]string(nil), fr.Hostnames...),
					PathPrefix: fr.PathPrefix,
					PathExact:  fr.PathExact,
					Method:     fr.Method,

					// Equally specific routes rank in file order.
					Order: len(g.Attachments),
				}
				for _, m := range fr.Headers {
					r.Headers = append(r.Headers, envoycfg.ValueMatch{Name: m.Name, Value: m.Value})
				}
				for _, m := range fr.Query {
					r.Query = append(r.Query, envoycfg.ValueMatch{Name: m.Name, Value: m.Value})
				}
				switch {
				case fr.DirectResponse != nil && fr.Redirect != nil:
					problems = append(problems, rwhere+": a route answers directly or redirects, not both")
				case fr.Redirect != nil:
					if fr.Backend != nil || fr.Backends != nil {
						problems = append(problems, rwhere+": a route that redirects has no backends")
					}
					// On TLS it would send HTTPS to itself, or to another
					// port of the same host (review L-2).
					if fl.TLS != nil {
						problems = append(problems, rwhere+": a route that redirects to HTTPS belongs on a listener without TLS")
					}
					d := fr.Redirect.model(func(msg string) { problems = append(problems, rwhere+": "+msg) })
					r.Redirect = &d
				case fr.DirectResponse != nil:
					if fr.Backend != nil || fr.Backends != nil {
						problems = append(problems, rwhere+": a route that answers directly has no backends")
					}
					d := fr.DirectResponse.model()
					r.DirectResponse = &d
				default:
					r.Backend, r.Split = backends(fr.Backend, fr.Backends, func(msg string) { problems = append(problems, rwhere+": "+msg) })
				}
				timing(fr, &r, func(msg string) { problems = append(problems, rwhere+": "+msg) })
				l.Routes = append(l.Routes, r)
				ref := policy.ObjectRef{Namespace: Namespace, Name: fr.Name}
				g.RouteOwner[fr.Name] = ref
				g.Attachments = append(g.Attachments, policy.Attachment{Route: ref, Gateway: gwRef})
				if fr.WAF != nil {
					g.Policies = append(g.Policies, policy.Policy[policy.WAFSpec]{
						Meta: policy.Meta{Namespace: Namespace, Name: fr.Name + ".site", Target: policy.Target{Scope: policy.ScopeRoute, Name: fr.Name}},
						Spec: fr.WAF.spec(&problems, rwhere+" waf", g.Definitions),
					})
				}
				if fr.Access != nil {
					g.Access = append(g.Access, policy.Policy[policy.AccessSpec]{
						Meta: policy.Meta{Namespace: Namespace, Name: fr.Name + ".site", Target: policy.Target{Scope: policy.ScopeRoute, Name: fr.Name}},
						Spec: fr.Access.spec(&problems, rwhere+" access", groups),
					})
				}
			}
			g.Model.Listeners = append(g.Model.Listeners, l)
		}
		for _, msg := range g.Model.Validate() {
			problems = append(problems, where+": "+msg)
		}
		// The policies are built here from names in the file; check them as
		// they will be checked later, so that the file is refused now rather
		// than accepted and then partly ignored.
		_, diags := policy.Resolve(g.Policies, g.Attachments)
		for _, d := range diags {
			if d.Severity == policy.Error {
				problems = append(problems, where+": policy "+d.Object.String()+": "+d.Message)
			}
		}
		_, accessDiags := policy.Resolve(g.Access, g.Attachments)
		for _, d := range accessDiags {
			if d.Severity == policy.Error {
				problems = append(problems, where+": access policy "+d.Object.String()+": "+d.Message)
			}
		}
		out = append(out, g)
	}
	if len(problems) > 0 {
		const shown = 20
		msg := ""
		for i, p := range problems {
			if i == shown {
				msg += fmt.Sprintf("; and %d more", len(problems)-shown)
				break
			}
			if i > 0 {
				msg += "; "
			}
			msg += p
		}
		return nil, fmt.Errorf("%w: %s", ErrInvalid, msg)
	}
	return out, nil
}

// clip bounds a decoder message, which can quote the input.
func clip(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return fmt.Sprintf("%q", s)
}

// timing copies a route's timeouts and retry policy; their bounds are
// checked with the rest of the model.
func timing(fr fileRoute, r *envoycfg.Route, problem func(string)) {
	duration := func(s, what string, zeroMeansMax bool) time.Duration {
		if s == "" {
			return 0
		}
		v, ok := envoycfg.ParseDuration(s)
		if !ok {
			problem(what + " is not a duration such as 10s or 1m30s: " + quote(s))
			return 0
		}
		if v == 0 && zeroMeansMax {
			return envoycfg.MaxRequestTimeout
		}
		return v
	}
	if t := fr.Timeouts; t != nil {
		r.RequestTimeout = duration(t.Request, "timeouts.request", true)
		// "0s" sets no per-try timeout, as in kube.
		r.BackendRequestTimeout = duration(t.BackendRequest, "timeouts.backendRequest", false)
	}
	if re := fr.Retry; re != nil {
		p := &envoycfg.Retry{Attempts: 1, Codes: re.Codes, Backoff: duration(re.Backoff, "retry.backoff", false)}
		if re.Attempts != nil {
			p.Attempts = *re.Attempts
		}
		r.Retry = p
	}
}

// fieldNames are the keys the format has, spelt exactly.
var fieldNames = map[string]bool{}

func init() {
	for _, t := range []any{fileRoot{}, fileGateway{}, fileSettings{}, fileListener{}, fileRoute{}, fileBackend{}, fileWeighted{}, fileEndpoint{}, fileWAF{}, fileTarget{}, fileSemantic{}, fileMatch{}, fileAccess{}, fileIPGroup{}, fileTimeouts{}, fileRetry{}, fileTLS{}, fileCert{}, fileContext{}, fileDefinition{}, fileHTTP{}, fileResponse{}, fileRedirect{}, fileProxyProtocol{}, fileTCP{}, fileBackendTLS{}, fileHTTP2Settings{}, sitelocation.Location{}} {
		rt := reflect.TypeOf(t)
		for i := range rt.NumField() {
			// An embedded struct's fields are listed with its own type.
			if rt.Field(i).Anonymous {
				continue
			}
			name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
			fieldNames[name] = true
		}
	}
}

// strictJSON refuses what encoding/json would quietly accept: a key given
// twice (the last one would win, so a reader of the file and the gateway
// could see different values), a key in another case ("Mode" for "mode",
// which encoding/json matches), null (which reads as "absent", and absent
// means "inherit"), and nesting deeper than the format has.
func strictJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		// expectKey is true when the next token in an object is a key.
		expectKey bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.New(clip(err.Error()))
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.expectKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].expectKey = true
				}
				continue
			}
			key, _ := tok.(string)
			if !fieldNames[key] {
				return fmt.Errorf("unknown key %s (keys are case-sensitive)", quote(key))
			}
			if top.keys[key] {
				return fmt.Errorf("key %s is given twice in one object", quote(key))
			}
			top.keys[key] = true
			top.expectKey = false
			continue
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) >= maxDepth {
					return errors.New("nested too deeply")
				}
				stack = append(stack, &frame{object: t == '{', keys: map[string]bool{}, expectKey: t == '{'})
				continue
			case ']':
				stack = stack[:len(stack)-1]
			}
		case nil:
			return errors.New("null is not a value; leave the key out instead")
		}
		// A value inside an object completes a key-value pair.
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].expectKey = true
		}
	}
}

// maxSecretFile bounds a certificate or key file; real ones are a few KiB.
const maxSecretFile = 64 << 10

// LoadSecrets reads the certificate files of a gateway into its model, for
// delivery over xDS. A file that cannot be read, or a pair that does not
// match, fails the gateway: serving it without its certificate is not an
// option, and an earlier certificate is not kept as a guess.
func LoadSecrets(g *Gateway) error {
	secrets := slices.Clone(g.Model.Secrets)
	for i, s := range secrets {
		if s.CertFile == "" {
			continue
		}
		// Checked here as well as by the generator, which sees content
		// only once this has read the files.
		if !envoycfg.ValidFilePath(s.CertFile) || !envoycfg.ValidFilePath(s.KeyFile) {
			return fmt.Errorf("secret %s: certificate and key files must be absolute, clean paths", s.Name)
		}
		cert, err := readSecretFile(s.CertFile)
		if err != nil {
			return fmt.Errorf("secret %s: %w", s.Name, err)
		}
		key, err := readSecretFile(s.KeyFile)
		if err != nil {
			return fmt.Errorf("secret %s: %w", s.Name, err)
		}
		if err := envoycfg.CheckKeyPair(cert, key); err != nil {
			return fmt.Errorf("secret %s: %w", s.Name, err)
		}
		secrets[i] = envoycfg.Secret{Name: s.Name, CertPEM: cert, KeyPEM: key}
	}
	g.Model.Secrets = secrets
	return InlineCAs(g)
}

// InlineCAs reads the CA files of a gateway's backends into its model.
func InlineCAs(g *Gateway) error {
	// A backend's CA is read here and sent inline, as the certificates are:
	// the proxy runs as another user, which cannot read the control plane's
	// files. Only the system's bundle stays a file name: it is readable by
	// all and may hold more CAs than are sent inline.
	read := map[string][]byte{}
	checked := map[string]error{}
	var caErr error
	EachBackend(g, func(b *envoycfg.Backend) {
		t := b.TLS
		if caErr != nil || t == nil || t.CAFile == "" {
			return
		}
		if slices.Contains(systemCAFiles, t.CAFile) {
			// Read and parsed once per gateway, not per backend (review2
			// N-2: a large bundle times many backends, under the lock).
			if _, done := checked[t.CAFile]; !done {
				checked[t.CAFile] = checkCAFile(t.CAFile)
			}
			caErr = checked[t.CAFile]
		} else {
			pemData, ok := read[t.CAFile]
			if !ok {
				var err error
				if pemData, err = readCAFile(t.CAFile); err != nil {
					caErr = fmt.Errorf("backend %s: %w", b.Name, err)
					return
				}
				read[t.CAFile] = pemData
			}
			c := *t
			c.CAPEM, c.CAFile = pemData, ""
			b.TLS = &c
		}
		if caErr != nil {
			caErr = fmt.Errorf("backend %s: %w", b.Name, caErr)
		}
	})
	return caErr
}

// EachBackend calls f with every backend of the gateway's listeners, in
// place.
func EachBackend(g *Gateway, f func(*envoycfg.Backend)) {
	for i := range g.Model.Listeners {
		l := &g.Model.Listeners[i]
		for j := range l.Routes {
			r := &l.Routes[j]
			f(&r.Backend)
			for k := range r.Split {
				f(&r.Split[k].Backend)
			}
		}
		if l.L4 != nil {
			for j := range l.L4.Routes {
				for k := range l.L4.Routes[j].Backends {
					f(&l.L4.Routes[j].Backends[k].Backend)
				}
			}
		}
	}
}

// readCAFile reads a CA file to be sent inline: its certificates alone,
// written out again, so that comments between them are not refused, within
// the bounds of what is inlined.
func readCAFile(path string) ([]byte, error) {
	if err := checkCAFile(path); err != nil {
		return nil, err
	}
	data, err := readRegular(path, maxCAFile)
	if err != nil {
		return nil, err
	}
	var out []byte
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		}
	}
	if err := envoycfg.CheckCABundle(out); err != nil {
		return nil, fmt.Errorf("%s: %w", quote(path), err)
	}
	return out, nil
}

// maxCAFile bounds a CA file, the system's bundle included (about 200 KiB
// on current distributions).
const maxCAFile = 4 << 20

// checkCAFile wants at least one certificate in the file. Text between the
// blocks is allowed: system bundles carry comments, and the proxy's TLS
// library skips them too.
func checkCAFile(path string) error {
	if !envoycfg.ValidFilePath(path) {
		return fmt.Errorf("the CA file must be an absolute, clean path")
	}
	data, err := readRegular(path, maxCAFile)
	if err != nil {
		return err
	}
	n := 0
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("%s: a certificate cannot be parsed", quote(path))
		}
		n++
	}
	if n == 0 {
		return fmt.Errorf("%s holds no certificate", quote(path))
	}
	return nil
}

func readSecretFile(path string) ([]byte, error) { return readRegular(path, maxSecretFile) }

func readRegular(path string, limit int64) ([]byte, error) {
	// Without blocking, and judged by what was opened: a FIFO put in place
	// after a check of the path would otherwise hold up every poll.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", quote(path))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", quote(path))
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", quote(path), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, fmt.Errorf("cannot read %s", quote(path))
	}
	return data, nil
}
