// Command rbaccheck reads `helm template` output on standard input and
// fails when a Role or ClusterRole grants anything on ConfigMaps without
// naming them, writes Secrets without naming them, or deletes HTTPRoutes: the control plane's namespace holds ConfigMaps (the
// database's start-up files, the UI's state) that are not its to read.
// A wildcard in apiGroups or resources counts as ConfigMaps. Exit 1 on such
// a rule, 2 when the input holds no ConfigMap rule at all (nothing was
// checked), 3 when it cannot be read.
//
// One exception: BackendTLSPolicies name CA ConfigMaps in any namespace, so
// the ClusterRole for them (named with caRoleSuffix) may read ConfigMaps
// without names, as long as that is all it does: one rule, ConfigMaps
// alone, get, list and watch alone.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

func main() {
	seen, problems, err := check(os.Stdin)
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "rbaccheck:", p)
	}
	switch {
	case err != nil:
		fmt.Fprintln(os.Stderr, "rbaccheck:", err)
		os.Exit(3)
	case len(problems) > 0:
		os.Exit(1)
	case seen == 0:
		fmt.Fprintln(os.Stderr, "rbaccheck: no rule on ConfigMaps in the input; nothing was checked")
		os.Exit(2)
	}
}

// doc is any rendered object; only roles are looked at.
type doc struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Rules []rbacv1.PolicyRule `json:"rules"`
}

// caRoleSuffix ends the name of the ClusterRole for BackendTLSPolicy's CA
// ConfigMaps.
const caRoleSuffix = "-backend-tls-ca"

// caRole reports whether a role is that ClusterRole, read-only on
// ConfigMaps and nothing else.
func caRole(d doc) bool {
	if d.Kind != "ClusterRole" || !strings.HasSuffix(d.Metadata.Name, caRoleSuffix) || len(d.Rules) != 1 {
		return false
	}
	r := d.Rules[0]
	if !slices.Equal(r.APIGroups, []string{""}) || !slices.Equal(r.Resources, []string{"configmaps"}) || len(r.ResourceNames) > 0 || len(r.NonResourceURLs) > 0 || len(r.Verbs) == 0 {
		return false
	}
	for _, v := range r.Verbs {
		if v != "get" && v != "list" && v != "watch" {
			return false
		}
	}
	return true
}

// check counts the rules on ConfigMaps and says which do not name them.
func check(r io.Reader) (seen int, problems []string, err error) {
	dec := utilyaml.NewYAMLOrJSONDecoder(r, 4096)
	for {
		var d doc
		if err := dec.Decode(&d); err != nil {
			if errors.Is(err, io.EOF) {
				return seen, problems, nil
			}
			return seen, problems, err
		}
		if d.Kind != "Role" && d.Kind != "ClusterRole" {
			continue
		}
		if caRole(d) {
			seen++
			continue
		}
		for i, rule := range d.Rules {
			if removesRoutes(rule) {
				problems = append(problems, fmt.Sprintf("%s %s rule %d may delete HTTPRoutes; the chart grants none", d.Kind, d.Metadata.Name, i))
			}
			if writesSecrets(rule) {
				problems = append(problems, fmt.Sprintf("%s %s rule %d may write Secrets it does not name; the chart grants none", d.Kind, d.Metadata.Name, i))
			}
			if !onConfigMaps(rule) {
				continue
			}
			seen++
			if len(rule.ResourceNames) == 0 || slices.Contains(rule.ResourceNames, "") || slices.Contains(rule.ResourceNames, "*") {
				problems = append(problems, fmt.Sprintf("%s %s rule %d grants on ConfigMaps without naming them", d.Kind, d.Metadata.Name, i))
			}
		}
	}
}

func onConfigMaps(r rbacv1.PolicyRule) bool {
	core := slices.Contains(r.APIGroups, "") || slices.Contains(r.APIGroups, "*")
	cm := slices.Contains(r.Resources, "configmaps") || slices.Contains(r.Resources, "*")
	return core && cm
}

// removesRoutes: the control plane writes routes for the UI's wizard, which
// never deletes one, so no rule of the chart may.
func removesRoutes(r rbacv1.PolicyRule) bool {
	group := slices.Contains(r.APIGroups, "gateway.networking.k8s.io") || slices.Contains(r.APIGroups, "*")
	routes := slices.Contains(r.Resources, "httproutes") || slices.Contains(r.Resources, "*")
	verb := slices.Contains(r.Verbs, "delete") || slices.Contains(r.Verbs, "deletecollection") || slices.Contains(r.Verbs, "*")
	return group && routes && verb
}

// writesSecrets: the control plane writes no Secret but the few it owns, by
// name (its keys). The UI's sign-in pages name a client Secret the
// installer makes; a grant to write any Secret would let an account's write,
// made as the control plane, reach every namespace's.
func writesSecrets(r rbacv1.PolicyRule) bool {
	core := slices.Contains(r.APIGroups, "") || slices.Contains(r.APIGroups, "*")
	secrets := slices.Contains(r.Resources, "secrets") || slices.Contains(r.Resources, "*")
	named := len(r.ResourceNames) > 0 && !slices.Contains(r.ResourceNames, "") && !slices.Contains(r.ResourceNames, "*")
	for _, v := range r.Verbs {
		if v != "get" && v != "list" && v != "watch" && core && secrets && !named {
			return true
		}
	}
	return false
}
