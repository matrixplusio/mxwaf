package main

import (
	"strings"
	"testing"
)

const named = `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: ok}
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["a"]
    verbs: ["get"]
`

func TestCheck(t *testing.T) {
	if seen, problems, err := check(strings.NewReader(named + "---\nkind: ConfigMap\nmetadata: {name: x}\n")); err != nil || seen != 1 || len(problems) != 0 {
		t.Fatalf("%d %v %v", seen, problems, err)
	}
	bad := map[string]string{
		"no names": `kind: Role
metadata: {name: r}
rules:
- apiGroups: [""]
  resources: [configmaps]
  verbs: [get]
`,
		"block list": `kind: Role
metadata: {name: r}
rules:
  - apiGroups:
      - ""
    resources:
      - secrets
      - configmaps
    verbs: [list]
`,
		"wildcard resources": `kind: ClusterRole
metadata: {name: r}
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: [get]
`,
		"wildcard groups": `kind: Role
metadata: {name: r}
rules:
  - apiGroups: ["*"]
    resources: [configmaps]
    verbs: [get]
`,
		"empty names": `kind: Role
metadata: {name: r}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: []
    verbs: [get]
`,
		"null names": `kind: Role
metadata: {name: r}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames:
    verbs: [get]
`,
		"empty name": `kind: Role
metadata: {name: r}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: [""]
    verbs: [get]
`,
		"after a good one": named + "---\n" + `kind: Role
metadata: {name: second}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: [watch]}
`,
	}
	bad["CA role that writes"] = `kind: ClusterRole
metadata: {name: x-backend-tls-ca}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: [get, update]}
`
	bad["CA role with more"] = `kind: ClusterRole
metadata: {name: x-backend-tls-ca}
rules:
- {apiGroups: [""], resources: [configmaps, secrets], verbs: [get]}
`
	bad["CA role with a wildcard"] = `kind: ClusterRole
metadata: {name: x-backend-tls-ca}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: ["*"]}
`
	bad["CA role in a namespace"] = `kind: Role
metadata: {name: x-backend-tls-ca}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: [get]}
`
	bad["CA role with two rules"] = `kind: ClusterRole
metadata: {name: x-backend-tls-ca}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: [get]}
- {apiGroups: [""], resources: [configmaps], verbs: [list]}
`
	for name, in := range bad {
		if _, problems, err := check(strings.NewReader(in)); err != nil || len(problems) == 0 {
			t.Errorf("%s: passed (%v)", name, err)
		}
	}
	// BackendTLSPolicy's CA ConfigMaps: read-only, cluster-wide, alone.
	ca := `kind: ClusterRole
metadata: {name: t-mxwaf-controlplane-backend-tls-ca}
rules:
- {apiGroups: [""], resources: [configmaps], verbs: [get, list, watch]}
`
	if seen, problems, err := check(strings.NewReader(ca)); err != nil || seen != 1 || len(problems) != 0 {
		t.Errorf("CA role: %d %v %v", seen, problems, err)
	}
	// Nothing to check is not a pass.
	if seen, _, err := check(strings.NewReader("")); err != nil || seen != 0 {
		t.Errorf("empty: %d %v", seen, err)
	}
	// Another group's configmaps are not core ConfigMaps.
	if seen, _, _ := check(strings.NewReader("kind: Role\nmetadata: {name: r}\nrules:\n- {apiGroups: [example.com], resources: [configmaps], verbs: [get]}\n")); seen != 0 {
		t.Error("another group counted")
	}
	if _, _, err := check(strings.NewReader("kind: Role\nrules: [{apiGroups: \"\"}]\n")); err == nil {
		t.Error("unreadable input passed")
	}
}

func TestRouteDeletes(t *testing.T) {
	for name, rule := range map[string]string{
		"block verbs":    "  - apiGroups: [gateway.networking.k8s.io]\n    resources:\n      - gateways\n      - httproutes\n    verbs:\n      - get\n      - delete\n",
		"collection":     "  - apiGroups: [gateway.networking.k8s.io]\n    resources: [httproutes]\n    verbs: [deletecollection]\n",
		"every verb":     "  - apiGroups: [\"*\"]\n    resources: [httproutes]\n    verbs: [\"*\"]\n",
		"every resource": "  - apiGroups: [gateway.networking.k8s.io]\n    resources: [\"*\"]\n    verbs: [delete]\n",
	} {
		_, problems, err := check(strings.NewReader(named + "---\nkind: ClusterRole\nmetadata: {name: w}\nrules:\n" + rule))
		if err != nil || len(problems) != 1 {
			t.Errorf("%s: %v %v", name, problems, err)
		}
	}
	_, problems, _ := check(strings.NewReader(named + "---\nkind: ClusterRole\nmetadata: {name: w}\nrules:\n  - apiGroups: [gateway.networking.k8s.io]\n    resources: [httproutes]\n    verbs: [get, create, patch]\n"))
	if len(problems) != 0 {
		t.Errorf("%v", problems)
	}
}

func TestSecretWrites(t *testing.T) {
	for name, rule := range map[string]string{
		"create":        "  - apiGroups: [\"\"]\n    resources: [secrets]\n    verbs: [create]\n",
		"patch in list": "  - apiGroups: [\"\"]\n    resources: [configmaps2, secrets]\n    verbs: [get, patch]\n",
		"every verb":    "  - apiGroups: [\"*\"]\n    resources: [secrets]\n    verbs: [\"*\"]\n",
		"every name":    "  - apiGroups: [\"\"]\n    resources: [secrets]\n    resourceNames: [\"*\"]\n    verbs: [update]\n",
		"every kind":    "  - apiGroups: [\"\"]\n    resources: [\"*\"]\n    verbs: [delete]\n",
	} {
		_, problems, err := check(strings.NewReader(named + "---\nkind: ClusterRole\nmetadata: {name: w}\nrules:\n" + rule))
		if err != nil || !strings.Contains(strings.Join(problems, "\n"), "write Secrets") {
			t.Errorf("%s: %v %v", name, problems, err)
		}
	}
	// Its own keys, by name, and reading any: as the chart grants.
	_, problems, _ := check(strings.NewReader(named + "---\nkind: Role\nmetadata: {name: k}\nrules:\n  - apiGroups: [\"\"]\n    resources: [secrets]\n    resourceNames: [t-oidc-key]\n    verbs: [get, update]\n  - apiGroups: [\"\"]\n    resources: [secrets]\n    verbs: [get, list, watch]\n"))
	if len(problems) != 0 {
		t.Errorf("%v", problems)
	}
}
