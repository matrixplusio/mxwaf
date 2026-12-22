package filemode

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
)

// listening gives the TCP ports something on this host listens on at an
// IPv4 address, where a gateway listener, bound to 0.0.0.0, would collide.
// IPv6 sockets are left out: one on [::] may be v6-only and not collide,
// and a wrong refusal is worse than the proxy's own (which the write then
// reports). It reads /proc/self/net, which the control plane's
// ProcSubset=pid leaves visible where /proc/net is not. Off Linux it finds
// nothing.
var listening = procListening

func procListening() (map[uint32]bool, error) {
	out := map[uint32]bool{}
	for _, name := range []string{"/proc/self/net/tcp"} {
		f, err := os.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		err = parseListening(f, strings.HasSuffix(name, "6"), out)
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// parseListening adds the listening ports of a /proc net/tcp or tcp6 table
// that collide with a 0.0.0.0 bind.
func parseListening(f io.Reader, v6 bool, out map[uint32]bool) error {
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// sl local_address rem_address st ...; 0A is LISTEN.
		if len(fields) < 4 || fields[3] != "0A" {
			continue
		}
		addr, port, ok := strings.Cut(fields[1], ":")
		if !ok || v6 && strings.Trim(addr, "0") != "" {
			continue
		}
		p, err := strconv.ParseUint(port, 16, 16)
		if err != nil {
			continue
		}
		out[uint32(p)] = true
	}
	return sc.Err()
}

// portsFree refuses a file whose listeners take a port another program on
// this host already listens on: the proxy would refuse the whole listener
// update, the other changes of the same write with it. Only ports neither
// the file on disk nor the gateways in effect use are looked at, the
// gateway itself listening on those. What it cannot tell it lets through:
// the proxies' refusal is then what reports it (Written.Gateways).
func (r *Runner) portsFree(current, data []byte) error {
	next, err := fileconfig.Parse(data)
	if err != nil {
		return nil
	}
	ours := map[uint32]bool{}
	if gs, err := fileconfig.Parse(current); err == nil {
		for _, g := range gs {
			for _, l := range g.Model.Listeners {
				ours[l.Port] = true
			}
		}
	}
	applied, _ := r.Effect()
	for _, a := range applied {
		for _, l := range a.Gateway.Model.Listeners {
			ours[l.Port] = true
		}
	}
	var fresh []uint32
	for _, g := range next {
		for _, l := range g.Model.Listeners {
			if !ours[l.Port] && !slices.Contains(fresh, l.Port) {
				fresh = append(fresh, l.Port)
			}
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	busy, err := listening()
	if err != nil {
		r.log().Warn("cannot tell which ports are in use", "error", err)
		return nil
	}
	slices.Sort(fresh)
	for _, p := range fresh {
		if busy[p] {
			return fmt.Errorf("port %d is already in use by another program on this host: choose another port, or stop that program first", p)
		}
	}
	return nil
}
