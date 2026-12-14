package controller

import (
	"strings"
	"testing"
)

// Review L-4: an AccessPolicy CRD without the group fields stops the
// control plane; one with them, or the others of the group, do not.
func TestAccessPolicySchemaProblem(t *testing.T) {
	doc := func(fields string) []byte {
		return []byte(`{"components":{"schemas":{
			"io.matrixplus.mxwaf.v1alpha1.WAFPolicy":{"x-kubernetes-group-version-kind":[{"group":"mxwaf.matrixplus.io","kind":"WAFPolicy","version":"v1alpha1"}],"properties":{"spec":{"properties":{"mode":{}}}}},
			"io.matrixplus.mxwaf.v1alpha1.AccessPolicy":{"x-kubernetes-group-version-kind":[{"group":"mxwaf.matrixplus.io","kind":"AccessPolicy","version":"v1alpha1"}],"properties":{"spec":{"properties":{` + fields + `}}}}}}}`)
	}
	if p, err := accessPolicySchemaProblem(doc(`"allow":{},"deny":{},"allowGroups":{},"denyGroups":{},"targetRef":{}`)); p != "" || err != nil {
		t.Errorf("current CRD: %q %v", p, err)
	}
	if p, _ := accessPolicySchemaProblem(doc(`"allow":{},"deny":{},"targetRef":{}`)); !strings.Contains(p, "predates IP groups") {
		t.Errorf("old CRD: %q", p)
	}
	if p, _ := accessPolicySchemaProblem([]byte(`{"components":{"schemas":{}}}`)); !strings.Contains(p, "no AccessPolicy") {
		t.Errorf("no CRD: %q", p)
	}
	if _, err := accessPolicySchemaProblem([]byte(`{`)); err == nil {
		t.Error("an unreadable document is not an error")
	}
}
