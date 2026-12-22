package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/alerting"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/geoip"
	"github.com/matrixplusio/mxwaf/controlplane/mgmtapi"
)

// checkHostData checks the traffic statistics' and the region database's
// flags.
func (h hostFlags) checkHostData() error {
	if h.trafficFile != "" && h.historyDir == "" {
		return errors.New("-traffic-file needs -config-history-dir")
	}
	if h.trafficKeyFile != "" && h.trafficFile == "" {
		return errors.New("-traffic-key-file needs -traffic-file")
	}
	if h.geoipDir != "" && h.historyDir == "" {
		return errors.New("-geoip-dir needs -config-history-dir")
	}
	for flagName, p := range map[string]string{"-traffic-file": h.trafficFile, "-traffic-key-file": h.trafficKeyFile, "-geoip-dir": h.geoipDir} {
		if p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
			return fmt.Errorf("%s is an absolute, clean path", flagName)
		}
	}
	// The region database is replaced whole in its directory: none of the
	// other directories may be it or hold it.
	if h.geoipDir != "" {
		for _, d := range []string{h.historyDir, h.uploadDir} {
			if d != "" && (under(d, h.geoipDir) || under(h.geoipDir, d)) {
				return fmt.Errorf("-geoip-dir and %s overlap: give it a directory of its own", d)
			}
		}
	}
	return nil
}

// geoipCommand runs mxwaf-controlplane-file geoip bundle FILE, from
// install.sh as the control plane's user: the package's region database is
// put in place through the same checks and writes as the console's.
func geoipCommand(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("geoip", flag.ContinueOnError)
	fs.SetOutput(out)
	dir := fs.String("dir", geoip.DefaultDir, "the region database's directory, as -geoip-dir names it")
	fs.Usage = func() {
		fmt.Fprintln(out, `usage: mxwaf-controlplane-file geoip [-dir DIR] bundle FILE

bundle puts FILE, the region database a package carries, in place when
there is none, or when the one in place came from a package and FILE is
newer; one downloaded or uploaded through the console is kept. Run it as
the control plane's user (sudo -u mxwaf).`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 || fs.Arg(0) != "bundle" || !filepath.IsAbs(*dir) || filepath.Clean(*dir) != *dir {
		fs.Usage()
		return 2
	}
	changed, err := (&geoip.Store{Dir: *dir}).Bundle(fs.Arg(1), "install.sh")
	if err != nil {
		fmt.Fprintln(out, "geoip bundle:", err)
		return 1
	}
	if changed {
		fmt.Fprintln(out, "geoip bundle: the packaged region database is in place")
	} else {
		fmt.Fprintln(out, "geoip bundle: the region database in place is kept")
	}
	return 0
}

// trafficSwitchStore is the store of the statistics' switch, nil without
// -traffic-file.
func (h hostFlags) trafficSwitchStore() *mgmtapi.KubeTrafficSwitch {
	if h.trafficFile == "" {
		return nil
	}
	objects := &alerting.FileObjects{Path: h.trafficFile, Namespace: fileconfig.Namespace, ConfigMap: "traffic"}
	return &mgmtapi.KubeTrafficSwitch{Reader: objects, Writer: objects, Namespace: fileconfig.Namespace, Name: "traffic"}
}

const maxTrafficKeyFile = 1024

// loadTrafficKey reads the statistics' hash key: a regular file of this
// user's, kept from group writes and from others, holding 16 bytes raw or
// in base64.
func loadTrafficKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("the traffic key file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("the traffic key file: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o027 != 0 {
		return nil, fmt.Errorf("the traffic key file %s must be a regular file, readable by its owner and group alone and written by its owner alone", path)
	}
	if uid, ok := ownerOf(fi); ok && uid != os.Geteuid() {
		return nil, fmt.Errorf("the traffic key file %s is not owned by this user", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxTrafficKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("the traffic key file: %w", err)
	}
	if len(b) > maxTrafficKeyFile {
		return nil, errors.New("the traffic key file is too large: 16 bytes, raw or in base64, are expected")
	}
	if len(b) == dataplane.TrafficKeyBytes {
		return b, nil
	}
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil || len(raw) != dataplane.TrafficKeyBytes {
		return nil, errors.New("the traffic key file does not hold 16 bytes, raw or in base64")
	}
	return raw, nil
}

// trafficSetup reads the key once and gives the runner the statistics at
// each check: on when the switch says so and they can be kept, off
// otherwise. blocked says why the switch turned on would have no effect.
func (h hostFlags) trafficSetup(log *slog.Logger, store *mgmtapi.KubeTrafficSwitch, eventLog bool) (read func() *dataplane.Traffic, blocked string) {
	var key []byte
	switch {
	case !eventLog:
		blocked = "no-event-log"
	case h.trafficKeyFile == "":
		blocked = "no-key"
	default:
		k, err := loadTrafficKey(h.trafficKeyFile)
		if err != nil {
			log.Error("traffic statistics are unavailable: the key does not read; the switch has no effect", "error", err)
			blocked = "no-key"
		} else {
			key = k
		}
	}
	var last string
	read = func() *dataplane.Traffic {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		on, _, err := store.Get(ctx)
		msg := ""
		switch {
		case err != nil:
			// Unreadable is off: the statistics are a view, not a guard.
			msg, on = "the traffic switch cannot be read; statistics are off: "+err.Error(), false
		case on && blocked != "":
			msg, on = "traffic statistics are switched on but cannot be kept ("+blocked+"); they are off", false
		}
		if msg != last {
			if msg != "" {
				log.Warn(msg)
			}
			last = msg
		}
		if !on {
			return nil
		}
		return &dataplane.Traffic{RoutesMax: dataplane.DefaultTrafficRoutesMax, PartBytes: dataplane.DefaultTrafficPartBytes, Key: key}
	}
	return read, blocked
}
