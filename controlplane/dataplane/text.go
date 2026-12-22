package dataplane

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// The functions below render configuration in the WAF module's text format:
// one "name value" item per line, the first line "version 1". The module
// refuses a whole document over any item it does not know, so nothing here
// may be emitted that it has not agreed to. Global and per-route items are
// distinct; neither may appear in the other.

// RuleFile is one rule file or directory the module loads, and optionally
// the digest it must have. Without a digest the module trusts the path, and
// the image or mount it comes from must guarantee its content.
type RuleFile struct {
	Path   string
	SHA256 string
}

// DefaultRules is what the gateway image ships, in loading order: the Core
// Rule Set with mxwaf's setup ahead of its rules (the methods rule 911100
// accepts, mxwaf-setup.conf) and mxwaf's own defaults on top of it (text/plain bodies read as
// JSON or forms, exclusions for well-known third-party cookies of a known
// shape), from the false-positive measurement (false-positives.md). The
// digests pin the image's content; a test recomputes them from the pinned
// rule set.
var DefaultRules = []RuleFile{
	{Path: "/etc/mxwaf/crs/crs-setup.conf", SHA256: "3818cf2a114fc9ac96c184828b8cad20dae78f471edc8cf5b2269a3bc6ee5160"},
	{Path: "/etc/mxwaf/crs/mxwaf-setup.conf", SHA256: "81a843ca97ac0b3f45f44f9b6cb85f1e0bb1a95ba061ab38098f5ca1c2afbb1e"},
	{Path: "/etc/mxwaf/crs/rules", SHA256: "b9ee2dd28979e81ee515c98738a07d5d32919accbe54c35f8cd532fb8107d17c"},
	{Path: "/etc/mxwaf/crs/mxwaf-defaults.conf", SHA256: "6d66ec95c7836a306e851c858d5357a62bea3467b8ddb194484acab7c3d0aea4"},
}

// ErrBadRuleFile is returned for a rule file entry that cannot be written.
var ErrBadRuleFile = errors.New("invalid rule file")

// GlobalText renders the configuration shared by every route of a gateway.
// It carries no policy items: with none, a route that lacks its own
// configuration passes uninspected and counted, rather than falling back to a
// default nobody chose.
func GlobalText(rules []RuleFile) (string, error) {
	return GlobalTextWithEvents(rules, Events{})
}

// GlobalTextWithEvents is GlobalText with the module's event output.
func GlobalTextWithEvents(rules []RuleFile, events Events) (string, error) {
	return GlobalTextWith(rules, events, "")
}

// GlobalTextWith is GlobalTextWithEvents with the file the module checks
// challenge passes with, or "" for none. The module refuses the whole
// configuration when it cannot read that file, so the caller names it only
// once the file is known to be there.
func GlobalTextWith(rules []RuleFile, events Events, challengeKeyFile string) (string, error) {
	return GlobalTextWithReleases(rules, events, challengeKeyFile, nil)
}

// GlobalTextWithReleases is GlobalTextWith with the bans to lift as the
// configuration loads. They are written only when there are some, so that a
// configuration without them still loads in a module from before the item;
// the caller sends them only when the installation says its modules take
// them. The caller keeps the text within the module's limit.
func GlobalTextWithReleases(rules []RuleFile, events Events, challengeKeyFile string, releases []Release) (string, error) {
	return GlobalTextWithPage(rules, events, challengeKeyFile, releases, appearance.Settings{})
}

// GlobalTextWithPage is GlobalTextWithReleases with the block page's look.
// Only what is set is written, so that a configuration without it loads as
// before and the module keeps its own defaults.
func GlobalTextWithPage(rules []RuleFile, events Events, challengeKeyFile string, releases []Release, page appearance.Settings) (string, error) {
	pageLines, err := blockPageLines(page)
	if err != nil {
		return "", err
	}
	rel, err := releaseLines(releases)
	if err != nil {
		return "", err
	}
	ev, err := events.lines()
	if err != nil {
		return "", err
	}
	if challengeKeyFile != "" && (!cleanAbs(challengeKeyFile) || len(challengeKeyFile) > 4096) {
		return "", fmt.Errorf("%w: the challenge key file is a clean absolute path without blanks", ErrBadValue)
	}
	if len(rules) == 0 {
		return "", fmt.Errorf("%w: no rule files", ErrBadRuleFile)
	}
	// The module refuses a mix: either every rule path carries its digest,
	// or none does.
	withDigest := 0
	for _, r := range rules {
		if r.SHA256 != "" {
			withDigest++
		}
	}
	if withDigest != 0 && withDigest != len(rules) {
		return "", fmt.Errorf("%w: digests must be given for every rule path or for none", ErrBadRuleFile)
	}
	var b strings.Builder
	b.WriteString("version 1\n")
	b.WriteString(ev)
	// Written only when given, so that a configuration without it still
	// loads in a module from before the key.
	if challengeKeyFile != "" {
		b.WriteString("challenge_key_file " + challengeKeyFile + "\n")
	}
	for _, r := range rules {
		// The path ends up on a line of its own; anything that could end
		// the line or the value early is refused.
		if !strings.HasPrefix(r.Path, "/") || len(r.Path) > 4096 || !plain(r.Path) {
			return "", fmt.Errorf("%w: path %q", ErrBadRuleFile, clipText(r.Path))
		}
		b.WriteString("rules " + r.Path + "\n")
		if r.SHA256 == "" {
			continue
		}
		if len(r.SHA256) != sha256.Size*2 || strings.ToLower(r.SHA256) != r.SHA256 {
			return "", fmt.Errorf("%w: digest of %q is not 64 lower-case hex digits", ErrBadRuleFile, clipText(r.Path))
		}
		if _, err := hex.DecodeString(r.SHA256); err != nil {
			return "", fmt.Errorf("%w: digest of %q is not hex", ErrBadRuleFile, clipText(r.Path))
		}
		b.WriteString("rules_sha256 " + r.SHA256 + "\n")
	}
	b.WriteString(pageLines)
	b.WriteString(rel)
	return b.String(), nil
}

// blockPageLines are the block_page_* items of what is set. Checked again
// here, with the module's own bounds: a value that slipped past would have
// the module refuse the whole configuration, not one page.
func blockPageLines(s appearance.Settings) (string, error) {
	if p := s.Problems(); len(p) > 0 {
		return "", fmt.Errorf("%w: the block page: %s", ErrBadValue, strings.Join(p, "; "))
	}
	var b strings.Builder
	if s.Title != "" {
		b.WriteString("block_page_title " + s.Title + "\n")
	}
	if s.Description != "" {
		// The module's two escapes, in one pass: a backslash typed stays one
		// once read back, and a line break stays on this line.
		b.WriteString("block_page_message " + strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s.Description) + "\n")
	}
	if s.SiteName != "" {
		b.WriteString("block_page_brand " + s.SiteName + "\n")
	}
	if !s.ShowPoweredBy() {
		b.WriteString("block_page_brand_line off\n")
	}
	if s.BrandColor != "" {
		b.WriteString("block_page_color " + s.BrandColor + "\n")
	}
	return b.String(), nil
}

// plainValue accepts printable ASCII with inner spaces: the module takes a
// variable's value to the end of the line, trimmed, and lists such as the
// accepted content types are space-separated.
func plainValue(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && plain(strings.ReplaceAll(s, " ", "_"))
}

// plain accepts printable ASCII without spaces.
func plain(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return s != ""
}

func clipText(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

// ErrBadValue is returned when a value would not fit on its line.
var ErrBadValue = errors.New("value cannot be written")

// maxValue bounds a single value.
const maxValue = 256

// RouteText renders one route's configuration. Every value comes from a
// translated policy and is one of a fixed set of words or a number today;
// each is still checked, so that a value from anywhere else later cannot
// end its line and smuggle in another item.
func RouteText(w *RouteWAF) (string, error) {
	var b strings.Builder
	line := func(parts ...string) { b.WriteString(strings.Join(parts, " ") + "\n") }
	num := func(v int64) string { return strconv.FormatInt(v, 10) }

	var body strings.Builder
	for _, id := range []struct{ key, value string }{{"route_namespace", w.RouteNamespace}, {"route_name", w.RouteName}} {
		if routeID(id.value) {
			body.WriteString(id.key + " " + id.value + "\n")
		}
	}
	if w.Engine == nil {
		// Not inspected. A body size limit asked for still applies.
		body.WriteString("mode off\n")
		if w.NoPolicy {
			body.WriteString("off_reason no_policy\n")
		}
		if w.MaxBodyBytes > 0 {
			body.WriteString("max_body_bytes " + num(w.MaxBodyBytes) + "\n")
		}
	} else {
		e := w.Engine
		mode, ok := map[EngineMode]string{EngineObserve: "observe", EngineBlock: "block"}[e.Mode]
		if !ok {
			return "", fmt.Errorf("%w: mode %d", ErrBadValue, e.Mode)
		}
		truncated, ok := map[TruncatedBody]string{TruncatedBlock: "block", TruncatedInspectPrefix: "inspect_prefix"}[e.TruncatedBody]
		if !ok {
			return "", fmt.Errorf("%w: truncated-body action %d", ErrBadValue, e.TruncatedBody)
		}
		semantic, ok := map[Semantic]string{SemanticOff: "off", SemanticRecord: "record", SemanticCombine: "combine", SemanticBlock: "block"}[e.Semantic]
		if !ok {
			return "", fmt.Errorf("%w: semantic mode %d", ErrBadValue, e.Semantic)
		}
		body.WriteString("mode " + mode + "\n")
		body.WriteString("truncated_body " + truncated + "\n")
		if e.GRPCHeadersOnly {
			body.WriteString("grpc_body headers_only\n")
		}
		// Written only when it differs from "record", the format's default
		// in version 1. A module from before the semantic layer refuses the
		// line, and with it Envoy refuses the whole configuration: written
		// always, a control plane upgraded ahead of its proxies would take
		// every route down. Never written for "mode off", which the module
		// refuses together with it.
		if e.Semantic != SemanticRecord {
			body.WriteString("semantic " + semantic + "\n")
		}
		// Written only when they differ from the format's defaults, as
		// "semantic": what passes is what the module does unasked.
		for _, f := range []struct {
			on   bool
			line string
		}{
			{e.BlockUnparsed, "unparsed_body block"},
			{e.BlockMalformed, "malformed_body block"},
			{e.BlockAmbiguousType, "ambiguous_content_type block"},
			{e.BlockTooManyArguments, "too_many_arguments block"},
			{e.BlockEncoded, "encoded_body block"},
			{e.RawScanOff, "raw_scan off"},
		} {
			if f.on {
				body.WriteString(f.line + "\n")
			}
		}
		switch e.ContextSkipped {
		case "":
		case SkipUnavailable, SkipRefused, SkipNotChecked:
			if e.Context != nil {
				return "", fmt.Errorf("%w: context layer both on and skipped", ErrBadValue)
			}
			body.WriteString("context_skipped " + e.ContextSkipped + "\n")
		default:
			return "", fmt.Errorf("%w: context skip %q", ErrBadValue, clipText(e.ContextSkipped))
		}
		for _, v := range e.Variables {
			if !plain(v.Name) || !plainValue(v.Value) || len(v.Name) > maxValue || len(v.Value) > maxValue {
				return "", fmt.Errorf("%w: variable %q", ErrBadValue, clipText(v.Name))
			}
			body.WriteString("variable " + v.Name + " " + v.Value + "\n")
		}
		for _, r := range e.ExcludedRules {
			body.WriteString("exclude_rules " + num(r.First) + "-" + num(r.Last) + "\n")
		}
		// Written only when there are any, so that a configuration without
		// them still loads in a module from before the key.
		for _, t := range e.ExcludedTargets {
			if !plain(t.Target) || len(t.Target) > maxValue {
				return "", fmt.Errorf("%w: excluded target %q", ErrBadValue, clipText(t.Target))
			}
			body.WriteString("exclude_target " + num(t.Rules.First) + "-" + num(t.Rules.Last) + " " + t.Target + "\n")
		}
		// Written only when there are any, as exclude_target.
		for _, x := range e.SemanticExclusions {
			if !plain(x.Kind) || !plain(x.Target) || len(x.Target) > maxValue || len(x.Kind) > maxValue {
				return "", fmt.Errorf("%w: semantic exclusion %q", ErrBadValue, clipText(x.Target))
			}
			body.WriteString("exclude_semantic " + x.Kind + " " + x.Target + "\n")
		}
		// Written only when on, as exclude_target: a module from before the
		// context layer refuses the keys.
		if c := e.Context; c != nil {
			if !absolutePlain(c.Path) || len(c.Path) > 1024 || (c.SHA256 != "" && !lowerHex64(c.SHA256)) ||
				(c.Base != "" && (!plain(c.Base) || len(c.Base) > maxValue)) || !plain(c.Unknown) {
				return "", fmt.Errorf("%w: context layer %q", ErrBadValue, clipText(c.Path))
			}
			mode := "record"
			if c.Block {
				mode = "block"
			}
			body.WriteString("context " + mode + "\n")
			body.WriteString("openapi " + c.Path + "\n")
			if c.SHA256 != "" {
				body.WriteString("openapi_sha256 " + c.SHA256 + "\n")
			}
			if c.Base != "" {
				body.WriteString("openapi_base " + c.Base + "\n")
			}
			if c.Unknown != "record" {
				body.WriteString("openapi_unknown_parameters " + c.Unknown + "\n")
			}
		}
		// Written only when on, as the context layer: a module from before
		// the behaviour layer refuses the keys.
		if bh := e.Behavior; bh != nil {
			// The module names a rate rule's counts after the route and
			// refuses the route's whole configuration without both names.
			if len(bh.Rate) > 0 && (!routeID(w.RouteNamespace) || !routeID(w.RouteName)) {
				return "", fmt.Errorf("%w: rate rules need the route's namespace and name", ErrBadValue)
			}
			lines, err := behaviorLines(bh)
			if err != nil {
				return "", err
			}
			body.WriteString(lines)
		}
		body.WriteString("inspect_body_bytes " + num(w.InspectBodyBytes) + "\n")
		if w.MaxBodyBytes > 0 {
			body.WriteString("max_body_bytes " + num(w.MaxBodyBytes) + "\n")
		}
		failure := "allow"
		if w.DenyOnEngineError {
			failure = "deny"
		}
		body.WriteString("on_engine_error " + failure + "\n")
	}
	// On a route off or on alike: it is about load, not inspection. Written
	// only when on, as the behaviour layer: an older module refuses the key.
	if wr := w.WaitingRoom; wr != nil && wr.Share > 0 {
		if wr.Share > 1_000_000 || wr.IdleSeconds < 60 || wr.IdleSeconds > 3600 {
			return "", fmt.Errorf("%w: waiting room %d/%d", ErrBadValue, wr.Share, wr.IdleSeconds)
		}
		body.WriteString("waiting_room " + num(wr.Share) + " " + num(wr.IdleSeconds) + "\n")
	}
	// The version names the content, so that a verdict can be traced to the
	// configuration it was made under.
	sum := sha256.Sum256([]byte(body.String()))
	line("version", "1")
	line("config_version", hex.EncodeToString(sum[:8]))
	b.WriteString(body.String())
	return b.String(), nil
}

// routeID is what the module takes for a route's namespace and name: queries
// are authorised by these.
func routeID(s string) bool {
	return s != "" && len(s) <= 253 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-.") == ""
}

// absolutePlain is an absolute path of plain characters, without "." or
// ".." segments: the module reads the file at it.
func absolutePlain(p string) bool {
	if !plain(p) || p[0] != '/' {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func lowerHex64(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

func thresholdText(t BehaviorThreshold) (string, error) {
	if t.Limit < 1 || t.Limit > 1<<32-1 {
		return "", fmt.Errorf("%w: behaviour threshold %d", ErrBadValue, t.Limit)
	}
	limit := strconv.FormatInt(t.Limit, 10)
	switch t.Act {
	case "record", "challenge":
		return limit + " " + t.Act, nil
	case "ban":
		if t.BanSeconds < 1 || t.BanSeconds > 24*60*60 {
			return "", fmt.Errorf("%w: ban of %d seconds", ErrBadValue, t.BanSeconds)
		}
		return limit + " ban " + strconv.FormatInt(t.BanSeconds, 10), nil
	}
	return "", fmt.Errorf("%w: behaviour action %q", ErrBadValue, clipText(t.Act))
}

// rateText renders a rate rule after its key (behavior.md, section 13),
// every field checked to be one word of what the module takes.
func rateText(r BehaviorRate) (string, error) {
	bad := func(what string) (string, error) {
		return "", fmt.Errorf("%w: rate rule %q: %s", ErrBadValue, clipText(r.Name), what)
	}
	if r.Name == "" || len(r.Name) > 63 || strings.Trim(r.Name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return bad("name")
	}
	if r.Per != "address" && r.Per != "network" || r.Match != "prefix" && r.Match != "exact" {
		return bad("source or match")
	}
	if !plain(r.Path) || r.Path[0] != '/' || len(r.Path) > 1024 || strings.ContainsAny(r.Path, "?#") || !policy.RatePathNormal(r.Path) {
		return bad("path")
	}
	if r.Methods != "*" {
		methods := strings.Split(r.Methods, ",")
		if len(methods) > 16 {
			return bad("more than 16 methods")
		}
		seen := make(map[string]bool, len(methods))
		for _, m := range methods {
			if m == "" || len(m) > 16 || strings.Trim(m, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" || seen[m] {
				return bad("methods")
			}
			seen[m] = true
		}
	}
	if r.Limit < 1 || r.Limit > 1_000_000 || r.Window < 1 || r.Window > 3600 {
		return bad("threshold or window")
	}
	head := r.Name + " " + r.Per + " " + r.Match + " " + r.Path + " " + r.Methods + " " + strconv.FormatInt(r.Limit, 10) + " " + strconv.FormatInt(r.Window, 10) + " "
	switch r.Act {
	case "record", "limit", "challenge":
		if r.BanSeconds != 0 {
			return bad("banSeconds without ban")
		}
		return head + r.Act, nil
	case "ban":
		if r.BanSeconds < 1 || r.BanSeconds > 24*60*60 {
			return bad("ban seconds")
		}
		return head + "ban " + strconv.FormatInt(r.BanSeconds, 10), nil
	}
	return bad("action")
}

// behaviorLines renders the behaviour layer's route items. The values come
// from a validated policy; each is still checked against what fits on its
// line, as the other items are.
func behaviorLines(b *BehaviorSettings) (string, error) {
	var out strings.Builder
	out.WriteString("behavior on\n")
	for _, t := range []struct {
		key string
		v   *BehaviorThreshold
	}{{"behavior_score", b.Score}, {"behavior_scan", b.Scan}, {"behavior_enumeration", b.Enumeration}} {
		if t.v == nil {
			continue
		}
		text, err := thresholdText(*t.v)
		if err != nil {
			return "", err
		}
		out.WriteString(t.key + " " + text + "\n")
	}
	if l := b.Login; l != nil {
		text, err := thresholdText(l.BehaviorThreshold)
		if err != nil {
			return "", err
		}
		if !plain(l.Method) || !plain(l.Path) || len(l.Path) > 1024 || len(l.Method) > 16 || len(l.Statuses) == 0 {
			return "", fmt.Errorf("%w: login %q", ErrBadValue, clipText(l.Path))
		}
		statuses := make([]string, len(l.Statuses))
		for i, s := range l.Statuses {
			statuses[i] = strconv.Itoa(s)
		}
		out.WriteString("behavior_login " + l.Method + " " + l.Path + " " + strings.Join(statuses, ",") + " " + text + "\n")
	}
	// The model checked these; a configuration the module would refuse
	// whole must not be sent even so.
	if len(b.Rate) > 16 {
		return "", fmt.Errorf("%w: %d rate rules", ErrBadValue, len(b.Rate))
	}
	names := make(map[string]bool, len(b.Rate))
	for _, r := range b.Rate {
		if names[r.Name] {
			return "", fmt.Errorf("%w: rate rule %q twice", ErrBadValue, clipText(r.Name))
		}
		names[r.Name] = true
	}
	for _, r := range b.Rate {
		text, err := rateText(r)
		if err != nil {
			return "", err
		}
		out.WriteString("behavior_rate " + text + "\n")
	}
	for _, x := range b.Exempt {
		if !plain(x) || len(x) > 64 {
			return "", fmt.Errorf("%w: exempt network %q", ErrBadValue, clipText(x))
		}
		out.WriteString("behavior_exempt " + x + "\n")
	}
	return out.String(), nil
}
