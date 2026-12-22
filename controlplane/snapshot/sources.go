package snapshot

import (
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
)

// FromFile turns a gateway read from a configuration file into build input.
func FromFile(g fileconfig.Gateway, rules []dataplane.RuleFile) Input {
	return Input{Gateway: g.Model, Attachments: g.Attachments, RouteOwner: g.RouteOwner, Policies: g.Policies, Access: g.Access, Rules: rules, Definitions: g.Definitions, Location: g.Location}
}

// FromKube turns a converted Kubernetes Gateway and the WAF policies of the
// cluster into build input. Policies that target nothing this Gateway serves
// are harmless here; they are reported as matching no route.
func FromKube(res kube.Result, policies []policy.Policy[policy.WAFSpec], access []policy.Policy[policy.AccessSpec], rules []dataplane.RuleFile) Input {
	return Input{Gateway: res.Gateway, Attachments: res.Attachments, RouteOwner: res.RouteOwner, Policies: policies, Access: access, Rules: rules,
		TrustedProxiesFrom: res.TrustedProxiesFrom}
}
