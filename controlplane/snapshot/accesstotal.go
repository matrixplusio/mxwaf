package snapshot

import "github.com/matrixplusio/mxwaf/controlplane/envoycfg"

// DefaultAccessTotal is the access-list entries all gateways may hold
// together when the control plane's memory limit is unknown: what
// AccessTotalFor gives the chart's default of 384 MiB.
const DefaultAccessTotal = 2_097_152

// accessEntryBytes is what AccessTotalFor counts an entry at. Measured
// (TestAccessTotalBoundsManyGateways), the snapshots hold about 30 bytes
// an entry: the total takes about a sixth of the memory limit.
const accessEntryBytes = 24

// AccessTotalFor is the total for a memory limit: an eighth of it at 24
// bytes an entry, so that the access rules of every gateway together stay a
// small part of it whatever the tenants hold.
func AccessTotalFor(memoryLimit int64) int {
	if memoryLimit <= 0 {
		return DefaultAccessTotal
	}
	return int(memoryLimit / 8 / accessEntryBytes)
}

// GatewayAccessBudget is one gateway's share of the total: an equal part
// for each place among the Gateways served (maxGateways), at most a
// gateway's own budget (envoycfg.MaxGatewayAccessEntries). Fixed, so that
// no gateway's budget depends on what another holds or how many there are:
// the total holds at every moment (quota reviews H-3, 2 M-A, M-B). With no
// bound on Gateways there is no total to share, and each gets at most the
// total. total 0 is no total.
func GatewayAccessBudget(total, maxGateways int) int {
	if total <= 0 {
		return envoycfg.MaxGatewayAccessEntries
	}
	return min(envoycfg.MaxGatewayAccessEntries, total/max(maxGateways, 1))
}
