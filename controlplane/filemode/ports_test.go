package filemode

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// A port another program listens on is refused before the file is
// written: the proxy would refuse the whole listener update with it. The
// gateway's own ports, which it listens on itself, are not looked at.
func TestWriteRefusesAPortInUse(t *testing.T) {
	ctx := context.Background()
	r, _, path := writer(t)
	_, base, err := r.Read()
	if err != nil {
		t.Fatal(err)
	}
	busy := map[uint32]bool{8080: true, 9090: true}
	asked := 0
	defer func(f func() (map[uint32]bool, error)) { listening = f }(listening)
	listening = func() (map[uint32]bool, error) { asked++; return busy, nil }

	// Its own port, 8080, with another mode: nothing looked up.
	same := []byte(file(gateway("edge", "Block")))
	w, err := r.Write(ctx, same, base, true)
	if err != nil || asked != 0 {
		t.Fatalf("own port: %v, asked %d", err, asked)
	}
	if len(w.Gateways) != 1 || w.Gateways[0] != "edge" {
		t.Errorf("gateways %v", w.Gateways)
	}
	base = w.Digest

	taken := []byte(strings.Replace(file(gateway("edge", "Block")), `"port":8080`, `"port":9090`, 1))
	_, err = r.Write(ctx, taken, base, true)
	var refused *RefusedError
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), "port 9090 is already in use") {
		t.Fatalf("taken port: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(same) {
		t.Error("the file was written")
	}
	if _, err := r.CheckFile(ctx, taken); !errors.As(err, &refused) {
		t.Errorf("check: %v", err)
	}

	// A free port goes through; one that cannot be told about too.
	free := []byte(strings.Replace(string(taken), "9090", "9091", 1))
	if _, err := r.CheckFile(ctx, free); err != nil {
		t.Errorf("free port: %v", err)
	}
	listening = func() (map[uint32]bool, error) { return nil, errors.New("no /proc") }
	if _, err := r.CheckFile(ctx, taken); err != nil {
		t.Errorf("unknown: %v", err)
	}
}

func TestProcListeningParses(t *testing.T) {
	// Off Linux there is nothing to read, and that is not an error.
	got, err := procListening()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/proc/self/net/tcp"); err != nil && len(got) != 0 {
		t.Errorf("found %v without /proc", got)
	}
}

func TestParseListening(t *testing.T) {
	v4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:24D4 00000000:0000 0A 00000000:00000000 00:00000000 00000000   990        0 2 1 0000000000000000 100 0 0 10 0
   2: 0A00000A:1F90 0A00000B:C350 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
`
	v6 := `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0
   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 0
`
	out := map[uint32]bool{}
	if err := parseListening(strings.NewReader(v4), false, out); err != nil {
		t.Fatal(err)
	}
	if err := parseListening(strings.NewReader(v6), true, out); err != nil {
		t.Fatal(err)
	}
	// 80 and 9428 listening on IPv4 (any address), 22 on the IPv6 wildcard;
	// 8080 is a connection, 3306 on ::1 alone does not collide.
	want := map[uint32]bool{80: true, 9428: true, 22: true}
	if len(out) != len(want) {
		t.Fatalf("%v", out)
	}
	for p := range want {
		if !out[p] {
			t.Errorf("missing %d: %v", p, out)
		}
	}
}

// A write names the gateways it changed only: another in the same file says
// nothing about it, and may have no proxy here at all.
func TestWriteNamesTheGatewaysItChanged(t *testing.T) {
	ctx := context.Background()
	r, _, path := newRunner(t)
	r.HistoryDir = t.TempDir()
	other := strings.Replace(gateway("other", "Observe"), `"port":8080`, `"port":8081`, 1)
	write(t, path, file(gateway("edge", "Observe"), other))
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, base, _ := r.Read()
	w, err := r.Write(ctx, []byte(file(gateway("edge", "Block"), other)), base, true)
	if err != nil || len(w.Gateways) != 1 || w.Gateways[0] != "edge" {
		t.Fatalf("%v %v", w.Gateways, err)
	}
}
