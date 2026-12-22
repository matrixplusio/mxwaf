package filemode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
	"github.com/matrixplusio/mxwaf/controlplane/dataplane"
	"github.com/matrixplusio/mxwaf/controlplane/envoycfg"
)

func listenerBytes(t *testing.T, r *Runner, gw string) []byte {
	t.Helper()
	var all []byte
	for _, a := range r.Current() {
		if a.Gateway.Model.Name != gw {
			continue
		}
		for _, l := range a.Snapshot.Resources.Listeners {
			b, err := proto.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, b...)
		}
	}
	if all == nil {
		t.Fatalf("gateway %s not in effect", gw)
	}
	return all
}

// A changed look is delivered though the file is the same, and reaches the
// gateway's WAF text.
func TestAppearanceChangeIsDelivered(t *testing.T) {
	r, rec, path := newRunner(t)
	look := appearance.Settings{}
	r.Appearance = func() appearance.Settings { return look }
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := rec.published["edge"]
	if bytes.Contains(listenerBytes(t, r, "edge"), []byte("block_page_title")) {
		t.Error("a look sent while none is set")
	}
	look = appearance.Settings{Title: "访问被拒绝", SiteName: "示例商城"}
	if err := r.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec.published["edge"] == first {
		t.Error("the new look was not delivered")
	}
	all := listenerBytes(t, r, "edge")
	for _, want := range []string{"block_page_title 访问被拒绝\n", "block_page_brand 示例商城\n"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Errorf("no %q in the listeners", want)
		}
	}
	if err := r.Sync(context.Background()); !errors.Is(err, ErrUnchanged) {
		t.Errorf("same file, same look: %v", err)
	}
	if got := r.LookLeftOut(); len(got) != 0 {
		t.Errorf("a look that fits is said left out on %v", got)
	}
}

// A look that would keep the gateway from building is left out: the file
// is still applied, with the module's defaults.
func TestAppearanceNeverStopsTheFile(t *testing.T) {
	r, rec, path := newRunner(t)
	r.Appearance = func() appearance.Settings {
		return appearance.Settings{Description: strings.Repeat("拦", appearance.MaxDescription)}
	}
	var rules []dataplane.RuleFile
	for i := 0; ; i++ {
		next := append(rules, dataplane.RuleFile{Path: "/" + strings.Repeat("r", 3990) + fmt.Sprintf("%04d", i)})
		text, err := dataplane.GlobalText(next)
		if err != nil {
			t.Fatal(err)
		}
		if len(text) > envoycfg.MaxWAFText-2000 {
			break
		}
		rules = next
	}
	for {
		pad, _ := dataplane.GlobalText(rules)
		room := envoycfg.MaxWAFText - len(pad) - 600 - len("rules /\n")
		if room <= 0 {
			break
		}
		rules = append(rules, dataplane.RuleFile{Path: "/" + strings.Repeat("p", min(room, 4000))})
	}
	r.Rules = rules
	write(t, path, file(gateway("edge", "Block")))
	if err := r.Sync(context.Background()); err != nil {
		t.Fatalf("the file was refused for its look: %v", err)
	}
	if rec.published["edge"] == "" {
		t.Fatal("not delivered")
	}
	if bytes.Contains(listenerBytes(t, r, "edge"), []byte("block_page_message")) {
		t.Error("the look was sent though it does not fit")
	}
	// Where it is left out is said, for the management API to show.
	if got := r.LookLeftOut(); len(got) != 1 || got[0] != "edge" {
		t.Errorf("left out on %v", got)
	}
}
