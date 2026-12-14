package traffic

import (
	"testing"
	"time"
)

// A gateway's view starts when the Gateway was made: a predecessor's rows
// under the same names are not in it.
func TestGatewayViewStartsWithTheGateway(t *testing.T) {
	made := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	sc := Scope{Gateways: []string{"team.gw"}, GatewaySince: made}
	if sc.Matches("team.gw", "shop", "web", made.Add(-time.Minute)) {
		t.Error("a row from before the Gateway was made is in its view")
	}
	if !sc.Matches("team.gw", "shop", "web", made) {
		t.Error("a row of the Gateway is not in its view")
	}
}
