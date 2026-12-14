// Package render writes a snapshot as an Envoy bootstrap configuration, for
// running Envoy from a file instead of from the control plane: local tests,
// and deployments that want no control plane at run time.
package render

import (
	"fmt"
	"slices"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// Bootstrap returns the snapshot's listeners and clusters as static
// resources of an Envoy bootstrap, in JSON. It is checked against Envoy's own
// schema before it is returned.
//
// The output is stable in meaning, not in bytes: the JSON encoder varies its
// whitespace between builds on purpose. Compare snapshot versions, not files.
//
// Certificates are written as file references only: a key inlined here
// would end up in a configuration file that is copied around and read by
// whoever deploys it.
//
// maxConnections caps the proxy's client connections; see
// DefaultMaxConnections. stats, when not nil, exposes the proxy's
// statistics; see Stats.
func Bootstrap(s *snapshot.Snapshot, maxConnections int64, stats *Stats) ([]byte, error) {
	for _, sec := range s.Resources.Secrets {
		if c := sec.GetTlsCertificate(); c.GetPrivateKey().GetFilename() == "" || c.GetCertificateChain().GetFilename() == "" {
			return nil, fmt.Errorf("secret %s: a rendered bootstrap refers to certificate files and does not contain keys", sec.Name)
		}
	}
	overload, err := overloadManager(maxConnections, 0)
	if err != nil {
		return nil, err
	}
	// Route tables and endpoints inline: there is no control plane to ask.
	res, err := s.Resources.Static()
	if err != nil {
		return nil, err
	}
	// A node is required by secrets read from files over SDS, which the
	// challenge cluster's TLS uses; it names the gateway and nothing else.
	b := &bootstrapv3.Bootstrap{OverloadManager: overload, StatsConfig: statsConfig(), Node: &corev3.Node{Id: s.Gateway, Cluster: s.Gateway}, StaticResources: &bootstrapv3.Bootstrap_StaticResources{
		// Copies: Stats appends to them, and the snapshot is not ours.
		Listeners: slices.Clone(res.Listeners),
		Clusters:  slices.Clone(res.Clusters),
		Secrets:   res.Secrets,
	}}
	if stats != nil {
		// A clash would only show when Envoy fails to bind.
		for _, l := range res.Listeners {
			if l.GetName() == statsListenerName || l.GetAddress().GetSocketAddress().GetPortValue() == stats.Port {
				return nil, fmt.Errorf("listener %s: the stats port or name is taken", l.GetName())
			}
		}
		if err := stats.apply(b); err != nil {
			return nil, err
		}
	}
	if err := b.ValidateAll(); err != nil {
		return nil, err
	}
	return protojson.MarshalOptions{Multiline: true, Indent: "  "}.Marshal(b)
}
