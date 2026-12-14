package dataplane

import (
	"encoding/hex"
	"fmt"
	"strconv"
)

// Traffic is what the WAF module needs to keep traffic statistics
// (docs/design/traffic-stats.md, section 12). It is sent only while the
// installation's switch is on: a module from before the items refuses a
// configuration naming them.
type Traffic struct {
	// RoutesMax is how many routes a worker tracks a minute; PartBytes the
	// most one datagram of a summary carries.
	RoutesMax, PartBytes int
	// Key is the SipHash key of the HyperLogLog sketches, the same for every
	// gateway so that their sketches merge. It is a secret: without it no one
	// can craft input that raises a chosen register.
	Key []byte
}

// Defaults and bounds of the module's statistics settings (section 3): the
// module's own (crates/envoy-module/src/traffic), which refuses a whole
// configuration past them.
const (
	DefaultTrafficRoutesMax = 256
	MaxTrafficRoutesMax     = 4096
	DefaultTrafficPartBytes = 60000
	MinTrafficPartBytes     = 1024
	MaxTrafficPartBytes     = 65507
	// TrafficKeyBytes is a SipHash key's size.
	TrafficKeyBytes = 16
)

// Validate reports what is wrong with the settings.
func (t *Traffic) Validate() error {
	if t.RoutesMax < 1 || t.RoutesMax > MaxTrafficRoutesMax || t.PartBytes < MinTrafficPartBytes || t.PartBytes > MaxTrafficPartBytes || len(t.Key) != TrafficKeyBytes {
		return fmt.Errorf("%w: traffic statistics take routes from 1 to %d, parts from %d to %d bytes and a %d-byte key",
			ErrBadEvents, MaxTrafficRoutesMax, MinTrafficPartBytes, MaxTrafficPartBytes, TrafficKeyBytes)
	}
	return nil
}

func (t *Traffic) lines() (string, error) {
	if t == nil {
		return "", nil
	}
	if err := t.Validate(); err != nil {
		return "", err
	}
	return "traffic_stats on\n" +
		"traffic_routes_max " + strconv.Itoa(t.RoutesMax) + "\n" +
		"traffic_part_bytes " + strconv.Itoa(t.PartBytes) + "\n" +
		"traffic_hash_key " + hex.EncodeToString(t.Key) + "\n", nil
}
