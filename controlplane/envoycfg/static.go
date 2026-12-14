package envoycfg

import (
	"fmt"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/proto"
)

// Static returns the same configuration for a proxy with no control plane:
// each listener carries its route table, and each EDS cluster its endpoints,
// as a STATIC cluster. The resources given are left as they are; what is
// returned shares nothing with them that it changes.
//
// A name that refers to nothing is an error rather than a listener without
// routes: the generator never writes one.
func (r *Resources) Static() (*Resources, error) {
	routes := make(map[string]*routev3.RouteConfiguration, len(r.Routes))
	for _, rc := range r.Routes {
		routes[rc.Name] = rc
	}
	endpoints := make(map[string]*endpointv3.ClusterLoadAssignment, len(r.Endpoints))
	for _, cla := range r.Endpoints {
		endpoints[cla.ClusterName] = cla
	}
	// The JWT filter's configuration comes over ECDS only; file mode has no
	// way to ask for a token, so this is a defect if it happens.
	if len(r.Extensions) > 0 {
		return nil, fmt.Errorf("filter configurations delivered apart (%d) cannot be inlined", len(r.Extensions))
	}
	out := &Resources{Secrets: r.Secrets}
	for _, l := range r.Listeners {
		l = proto.Clone(l).(*listenerv3.Listener)
		for _, chain := range l.FilterChains {
			for _, f := range chain.Filters {
				if f.Name != hcmFilterName {
					continue
				}
				hcm := &hcmv3.HttpConnectionManager{}
				if err := f.GetTypedConfig().UnmarshalTo(hcm); err != nil {
					return nil, fmt.Errorf("listener %s: %w", l.Name, err)
				}
				rds := hcm.GetRds()
				if rds == nil {
					continue
				}
				rc, ok := routes[rds.RouteConfigName]
				if !ok {
					return nil, fmt.Errorf("listener %s names route table %s, which is not there", l.Name, rds.RouteConfigName)
				}
				hcm.RouteSpecifier = &hcmv3.HttpConnectionManager_RouteConfig{RouteConfig: rc}
				typed, err := packed(hcm)
				if err != nil {
					return nil, err
				}
				f.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: typed}
			}
		}
		out.Listeners = append(out.Listeners, l)
	}
	for _, c := range r.Clusters {
		if c.GetType() != clusterv3.Cluster_EDS {
			out.Clusters = append(out.Clusters, c)
			continue
		}
		name := c.GetEdsClusterConfig().GetServiceName()
		if name == "" {
			name = c.Name
		}
		cla, ok := endpoints[name]
		if !ok {
			return nil, fmt.Errorf("cluster %s names endpoints %s, which are not there", c.Name, name)
		}
		c = proto.Clone(c).(*clusterv3.Cluster)
		c.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC}
		c.EdsClusterConfig = nil
		c.LoadAssignment = cla
		out.Clusters = append(out.Clusters, c)
	}
	return out, nil
}
