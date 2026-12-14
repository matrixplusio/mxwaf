package envoycfg

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

// sanRegex matches a certificate's DNS name to exactly this one. Anchored,
// not exact: Envoy's exact match lets a wildcard in the certificate stand
// for the name.
func sanRegex(name string) string {
	return "^" + regexp.QuoteMeta(strings.ToLower(name)) + "$"
}

// MaxRegexProgram bounds the estimated size of every expression built from
// what owners write. Envoy refuses an expression whose RE2 program is over
// 100 instructions, and with it the whole resource: a route table of every
// owner, a listener, a cluster. The margin covers the estimate.
const MaxRegexProgram = 90

// regexProgram estimates an expression's RE2 program size with Go's
// compiler. Measured against Envoy 1.39.4 (envoy --mode validate with the
// error threshold at 1), it came out at or above RE2's on every expression
// this generator writes: RE2 takes an anchored literal prefix out of the
// program, Go does not. So it refuses some that Envoy would take, never the
// reverse for these shapes. -1 when it does not parse.
func regexProgram(re string) int {
	parsed, err := syntax.Parse(re, syntax.Perl)
	if err != nil {
		return -1
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return -1
	}
	return len(prog.Inst)
}

// regexFits says whether an expression is safe to send.
func regexFits(re string) bool {
	n := regexProgram(re)
	return n >= 0 && n <= MaxRegexProgram
}
