package envoycfg

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// statNamePattern is what a cluster's statistics are named with. Envoy's
// default tag extraction takes envoy_cluster_name from "cluster.<x>." up to
// the first dot, so a name with dots ("ns.gw/ns.svc.80") gives the tag its
// first label and folds the rest into the metric name; '/' is no Prometheus
// name character either. Lower-case letters, digits, '_' and '-' leave the
// whole name to the tag: no default regular expression splits on them.
var statNamePattern = regexp.MustCompile(`^[a-z0-9_-]+$`)

// statNameReplacer turns a cluster name into its statistics name. '/' is
// doubled so that "gw/backend" stays apart from a dot in either part.
var statNameReplacer = strings.NewReplacer("/", "__", ".", "_")

// statName is a cluster's alt_stat_name. The cluster's own name is not
// changed: route tables, endpoints and xDS versions refer to it. A name
// that would not come out in the pattern, or that another cluster of the
// snapshot already took, gets a digest of the full name appended, so every
// cluster's statistics are its own.
func statName(name string, taken map[string]bool) string {
	s := strings.TrimLeft(statNameReplacer.Replace(name), "_")
	if !statNamePattern.MatchString(s) || taken[s] {
		sum := sha256.Sum256([]byte(name))
		s = strings.Trim(strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
				return r
			}
			return '_'
		}, strings.ToLower(s)), "_") + "_" + hex.EncodeToString(sum[:4])
		s = strings.TrimLeft(s, "_")
	}
	taken[s] = true
	return s
}
