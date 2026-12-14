package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/matrixplusio/mxwaf/controlplane/api/v1alpha1"
	"github.com/matrixplusio/mxwaf/controlplane/controller"
	"github.com/matrixplusio/mxwaf/controlplane/kube"
	"github.com/matrixplusio/mxwaf/controlplane/provision"
	"github.com/matrixplusio/mxwaf/controlplane/snapshot"
)

// quotaFlags are the processing quotas' flags, the same for the control
// plane and check-quota, so that the check runs with what it would.
type quotaFlags struct {
	namespaces         map[kube.QuotaKind]*int
	maxGateways, perNS *int
	accessEntries      *int
	defaults           kube.Quotas
}

var quotaFlagNames = map[kube.QuotaKind]string{
	kube.QuotaRoutes:             "quota-routes",
	kube.QuotaWAFPolicies:        "quota-waf-policies",
	kube.QuotaAccessPolicies:     "quota-access-policies",
	kube.QuotaBackendPolicies:    "quota-backend-policies",
	kube.QuotaGatewayPolicies:    "quota-gateway-policies",
	kube.QuotaAuthPolicies:       "quota-auth-policies",
	kube.QuotaBackendTLSPolicies: "quota-backend-tls-policies",
}

// addQuotaFlags registers the quota flags on fs; the Gateway bounds are
// given when fs already has them (the control plane's own flags).
func addQuotaFlags(fs *flag.FlagSet, maxGateways, perNS *int) *quotaFlags {
	q := &quotaFlags{namespaces: map[kube.QuotaKind]*int{}, defaults: kube.DefaultQuotas(), maxGateways: maxGateways, perNS: perNS}
	for _, k := range kube.QuotaKinds {
		what := string(k)
		if k == kube.QuotaRoutes {
			what = "routes (HTTPRoutes, GRPCRoutes, TLSRoutes and TCPRoutes together)"
		}
		q.namespaces[k] = fs.Int(quotaFlagNames[k], q.defaults[k], "how many "+what+" one namespace may have in effect, the oldest first; the newest past it are not applied and their status says so (docs/design/controlplane.md). 0 is no limit")
	}
	if maxGateways == nil {
		q.maxGateways = fs.Int("max-gateways", provision.DefaultMaxGateways, "as the control plane's")
		q.perNS = fs.Int("max-gateways-per-namespace", provision.DefaultMaxGatewaysPerNamespace, "as the control plane's")
	}
	q.accessEntries = fs.Int("max-access-entries", 0, "the access-list entries all gateways may hold together, shared fairly between namespaces; past it the namespaces past their share lose their largest routes (503). 0 derives it from the container's memory limit (an eighth of it, at 24 bytes an entry)")
	return q
}

// validate checks the values given.
func (q *quotaFlags) validate() error {
	for _, k := range kube.QuotaKinds {
		if v := *q.namespaces[k]; v < 0 || v > 1_000_000 {
			return fmt.Errorf("--%s must be from 0 (no limit) to 1000000, got %d", quotaFlagNames[k], v)
		}
	}
	if *q.accessEntries < 0 {
		return fmt.Errorf("--max-access-entries must be 0 (from the memory limit) or more, got %d", *q.accessEntries)
	}
	return nil
}

func (q *quotaFlags) quotas() kube.Quotas {
	out := kube.Quotas{}
	for k, v := range q.namespaces {
		out[k] = *v
	}
	return out
}

func (q *quotaFlags) settings() controller.QuotaSettings {
	return controller.QuotaSettings{Namespaces: q.quotas(), MaxGateways: *q.maxGateways, MaxGatewaysPerNamespace: *q.perNS}
}

// checkQuotaCommand is "mxwaf-controlplane check-quota": before an upgrade
// that brings in quotas, or before lowering one, it lists what would stop
// being in effect. It only reads.
func checkQuotaCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-quota", flag.ContinueOnError)
	fs.SetOutput(stderr)
	q := addQuotaFlags(fs, nil, nil)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := q.validate(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		fmt.Fprintln(stderr, "reaching the cluster:", err)
		return 1
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, gatewayv1.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	kinds, err := controller.GatewayKinds(dc)
	if err != nil {
		fmt.Fprintln(stderr, "looking up the resources:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ro := client.NewDryRunClient(c)
	rep, err := controller.ReportQuota(ctx, ro, q.settings(), controller.Served(kinds), "")
	if err != nil {
		fmt.Fprintln(stderr, "reading the objects:", err)
		return 1
	}
	// Run apart from the control plane, its memory limit cannot be read
	// here: the chart's default stands for it unless given.
	total := *q.accessEntries
	if total == 0 {
		total = snapshot.DefaultAccessTotal
	}
	closed, budget, err := controller.ReportAccessBudgets(ctx, ro, q.settings(), controller.Served(kinds), total)
	if err != nil {
		fmt.Fprintln(stderr, "building the Gateways:", err)
		return 1
	}
	if code := printQuotaReport(stdout, rep); code != 0 {
		return code
	}
	return printBudgetReport(stdout, total, budget, closed)
}

// printBudgetReport lists the routes the gateways' access budgets close.
func printBudgetReport(w io.Writer, total, budget int, closed []controller.QuotaPast) int {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "\nAccess rules: %d entries over all gateways, %d each (--max-access-entries to check another total).\n", total, budget)
	if len(closed) == 0 {
		fmt.Fprintln(tw, "No route is closed for its access rules.")
	} else {
		fmt.Fprintln(tw, "WHAT\tNAMESPACE\tOWNER\tREASON")
		for _, p := range closed {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Kind, p.Namespace, p.Name, p.Reason)
		}
	}
	if err := tw.Flush(); err != nil {
		return 1
	}
	return 0
}

// printQuotaReport lists the objects left out, then each namespace over 80%
// of a quota.
func printQuotaReport(w io.Writer, rep controller.QuotaReport) int {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if len(rep.Past) == 0 {
		fmt.Fprintln(tw, "No object is past a quota: with these quotas everything stays in effect.")
	} else {
		fmt.Fprintf(tw, "%d objects would not be in effect with these quotas:\n", len(rep.Past))
		fmt.Fprintln(tw, "KIND\tNAMESPACE\tNAME\tREASON")
		for _, p := range rep.Past {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Kind, p.Namespace, p.Name, p.Reason)
		}
	}
	var near []kube.QuotaUsage
	for _, u := range rep.Usage {
		if u.Limit > 0 && u.Used*5 >= u.Limit*4 {
			near = append(near, u)
		}
	}
	if len(near) > 0 {
		fmt.Fprintln(tw, "\nNamespaces at 80% of a quota or more:")
		fmt.Fprintln(tw, "QUOTA\tNAMESPACE\tUSED\tLIMIT\tLEFT OUT")
		for _, u := range near {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\n", u.Kind, u.Namespace, u.Used, u.Limit, u.Over)
		}
	}
	if err := tw.Flush(); err != nil {
		return 1
	}
	return 0
}
