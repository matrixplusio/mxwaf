package snapshot

import (
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/appearance"
)

// The block page's texts in any script build, and reach the gateway's
// configuration as written (review H-1).
func TestBuildWithTextOtherThanASCII(t *testing.T) {
	off := false
	for _, a := range []appearance.Settings{
		{Title: "访问被拒绝 · Access denied"},
		{SiteName: "示例商城"},
		{Description: "é"},
		{Description: "第一行\n第二行\n\\ 第三行", SiteName: "示例商城", Title: "拦截", BrandColor: "#C81E1E", PoweredBy: &off},
	} {
		in := input(system)
		in.Appearance = a
		snap, err := Build(in)
		if err != nil {
			t.Fatalf("%+v: %v", a, err)
		}
		got := listenerBytes(t, snap)
		for _, want := range []string{a.Title, a.SiteName} {
			if want != "" && !strings.Contains(got, want) {
				t.Errorf("%q not in the listener", want)
			}
		}
		if a.Description != "" && !strings.Contains(got, strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(a.Description)) {
			t.Errorf("%q not in the listener", a.Description)
		}
	}
}
