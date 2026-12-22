package filemode

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
)

// Turning the statistics on or off is delivered though the file is the
// same, and reaches the gateway's WAF text.
func TestTrafficSwitchIsDelivered(t *testing.T) {
	r, rec, path := newRunner(t)
	r.Events = dataplane.Events{Log: "unix:/run/mxwaf-events/events/events.sock"}
	var on *dataplane.Traffic
	r.Traffic = func() *dataplane.Traffic { return on }
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := rec.published["edge"]
	if bytes.Contains(listenerBytes(t, r, "edge"), []byte("traffic_stats")) || r.TrafficInEffect() {
		t.Fatal("statistics sent while off")
	}
	on = &dataplane.Traffic{RoutesMax: dataplane.DefaultTrafficRoutesMax, PartBytes: dataplane.DefaultTrafficPartBytes, Key: bytes.Repeat([]byte{7}, dataplane.TrafficKeyBytes)}
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec.published["edge"] == first || !r.TrafficInEffect() {
		t.Fatal("turning them on was not delivered")
	}
	all := listenerBytes(t, r, "edge")
	for _, want := range []string{"traffic_stats on\n", "traffic_hash_key 07070707"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Errorf("no %q in the listeners", want)
		}
	}
	if err := r.Sync(context.Background()); !errors.Is(err, ErrUnchanged) {
		t.Errorf("same switch: %v", err)
	}
	on = nil
	if err := r.Sync(context.Background()); err != nil || r.TrafficInEffect() {
		t.Fatalf("off again: %v", err)
	}
	if bytes.Contains(listenerBytes(t, r, "edge"), []byte("traffic_stats")) {
		t.Error("statistics still sent")
	}
}
