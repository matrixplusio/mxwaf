package main

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
)

// check-quota takes the control plane's flags, with its defaults: what it
// lists is what an installation with those flags leaves out.
func TestQuotaFlags(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	q := addQuotaFlags(fs, nil, nil)
	if err := fs.Parse([]string{"--quota-routes=10", "--max-gateways=3"}); err != nil {
		t.Fatal(err)
	}
	s := q.settings()
	if s.Namespaces[kube.QuotaRoutes] != 10 || s.Namespaces[kube.QuotaWAFPolicies] != kube.DefaultQuotas()[kube.QuotaWAFPolicies] || s.MaxGateways != 3 || s.MaxGatewaysPerNamespace != 4 {
		t.Errorf("%+v", s)
	}
	if err := q.validate(); err != nil {
		t.Error(err)
	}
	if err := fs.Parse([]string{"--quota-auth-policies=-1"}); err != nil {
		t.Fatal(err)
	}
	if q.validate() == nil {
		t.Error("a negative quota is taken")
	}
	if code := checkQuotaCommand([]string{"--no-such-flag"}, io.Discard, io.Discard); code != 2 {
		t.Errorf("exit %d", code)
	}
}

func TestPrintQuotaReport(t *testing.T) {
	var b bytes.Buffer
	printQuotaReport(&b, controller.QuotaReport{
		Past:  []controller.QuotaPast{{Kind: "HTTPRoute", Namespace: "shop", Name: "c", Reason: "past the 2"}},
		Usage: []kube.QuotaUsage{{Kind: kube.QuotaRoutes, Namespace: "shop", Used: 3, Limit: 2, Over: 1}, {Kind: kube.QuotaWAFPolicies, Namespace: "shop", Used: 1, Limit: 10}},
	})
	out := b.String()
	if !strings.Contains(out, "1 objects would not be in effect") || !strings.Contains(out, "HTTPRoute  shop") || !strings.Contains(out, "routes") || strings.Contains(out, "wafpolicies") {
		t.Errorf("%s", out)
	}
	b.Reset()
	printQuotaReport(&b, controller.QuotaReport{})
	if !strings.Contains(b.String(), "No object is past a quota") {
		t.Errorf("%s", b.String())
	}
}
