package kube

import (
	"strconv"

	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// A rule answers by itself with an ExtensionRef filter naming a ConfigMap of
// the route's namespace (Gateway API has no direct response of its own).
// The keys are named after the feature, so that the cache, which every
// ConfigMap of the cluster passes through, keeps nothing of ConfigMaps
// written for something else.
const (
	DirectResponseStatusKey      = "directResponse.status"
	DirectResponseContentTypeKey = "directResponse.contentType"
	DirectResponseBodyKey        = "directResponse.body"
)

// DirectResponseDroppedKey marks a ConfigMap whose direct response the
// control plane's cache left out, over its cluster-wide bound. A ConfigMap
// key cannot hold ':', so no ConfigMap can carry it itself.
const DirectResponseDroppedKey = "mxwaf:directResponseDropped"

// DirectResponseKeys are those keys, with the largest value each may have.
var DirectResponseKeys = map[string]int{
	DirectResponseStatusKey:      3,
	DirectResponseContentTypeKey: 32,
	DirectResponseBodyKey:        envoycfg.MaxDirectResponseBody,
}

// extensionRefProblem says why an ExtensionRef is not one this
// implementation serves, or "".
func extensionRefProblem(ref *gatewayv1.LocalObjectReference) string {
	if ref.Group != "" || ref.Kind != "ConfigMap" {
		return "ExtensionRef must name a ConfigMap (group \"\", kind ConfigMap) holding a direct response"
	}
	if !dnsName(string(ref.Name)) {
		return "ExtensionRef names no valid ConfigMap"
	}
	return ""
}

// directResponseOf reads the direct response a ConfigMap holds, or says why
// it cannot be had. Nothing of a request is ever put into it.
func directResponseOf(in Input, namespace, name string) (*envoycfg.Response, string) {
	cm := "ConfigMap " + safe(name)
	if !in.ConfigMapsReadable {
		return nil, "this installation does not read ConfigMaps (gateway.backendTLSPolicy is false), so the direct response in " + cm + " cannot be had"
	}
	data, ok := in.ConfigMaps[policy.ObjectRef{Namespace: namespace, Name: name}]
	if _, dropped := data[DirectResponseDroppedKey]; dropped {
		return nil, cm + " is over the control plane's cluster-wide bound on direct responses (--direct-response-configmaps, --direct-response-bytes) and is not held; it is taken once room is made and it changes"
	}
	status, hasStatus := data[DirectResponseStatusKey]
	if !ok || !hasStatus {
		return nil, cm + " does not exist or has no " + DirectResponseStatusKey
	}
	// Exactly three digits: "0200" or "+200" is not a status as written.
	code, err := strconv.ParseUint(status, 10, 32)
	if err != nil || len(status) != 3 || status[0] < '1' || status[0] > '9' {
		return nil, cm + ": " + DirectResponseStatusKey + " is not a three-digit status"
	}
	r := envoycfg.Response{Status: uint32(code), ContentType: data[DirectResponseContentTypeKey], Body: data[DirectResponseBodyKey]}
	if problems := envoycfg.DirectResponseProblems(r); len(problems) > 0 {
		return nil, cm + ": " + problems[0]
	}
	return &r, ""
}

// DirectResponseConfigMapRefs lists the ConfigMaps the routes' rules name
// for direct responses, for reading only those.
func DirectResponseConfigMapRefs(routes []*gatewayv1.HTTPRoute) []policy.ObjectRef {
	var out []policy.ObjectRef
	seen := map[policy.ObjectRef]bool{}
	for _, r := range routes {
		for _, rule := range r.Spec.Rules {
			for _, f := range rule.Filters {
				if f.Type != gatewayv1.HTTPRouteFilterExtensionRef || f.ExtensionRef == nil || extensionRefProblem(f.ExtensionRef) != "" {
					continue
				}
				ref := policy.ObjectRef{Namespace: r.Namespace, Name: string(f.ExtensionRef.Name)}
				if !seen[ref] {
					seen[ref] = true
					out = append(out, ref)
				}
			}
		}
	}
	return out
}
