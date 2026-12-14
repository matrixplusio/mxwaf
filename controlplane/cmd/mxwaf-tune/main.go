// Command mxwaf-tune reads a gateway event log and suggests excludedTargets
// for WAF policies: rules that keep flagging the same parameter, cookie or
// header. It prints the suggestions as policy fragments and changes nothing.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"

	"github.com/matrixplusio/mxwaf/controlplane/inventory"
	"github.com/matrixplusio/mxwaf/controlplane/policy"
	"github.com/matrixplusio/mxwaf/controlplane/tune"
)

func main() {
	o := tune.DefaultOptions
	flag.IntVar(&o.MinRequests, "min-requests", o.MinRequests, "flagged requests a target needs before it is suggested")
	flag.IntVar(&o.MinClients, "min-clients", o.MinClients, "distinct client networks (IPv4 /24, IPv6 /48) a target needs before it is suggested")
	flag.IntVar(&o.MinHours, "min-hours", o.MinHours, "distinct clock hours a target's requests must span before it is suggested")
	flag.IntVar(&o.MaxKeys, "max-targets", o.MaxKeys, "distinct host, rule and target combinations kept")
	inv := flag.String("rule-inventory", "", "the rule inventory of the rules the gateways load; without it, the built-in one for the default rules")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s [flags] [event-log ...]\nReads standard input when no file is given.\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if err := run(o, *inv, flag.Args(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "mxwaf-tune:", err)
		os.Exit(1)
	}
}

func run(o tune.Options, invPath string, files []string, stdin io.Reader, stdout io.Writer) error {
	if err := useInventory(invPath); err != nil {
		return err
	}
	readers := []io.Reader{stdin}
	if len(files) > 0 {
		readers = nil
		for _, name := range files {
			f, err := os.Open(name)
			if err != nil {
				return err
			}
			defer f.Close()
			readers = append(readers, f)
		}
	}
	rep, err := tune.Analyse(io.MultiReader(readers...), o)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(stdout)
	write(w, rep, o)
	return w.Flush()
}

// useInventory decides which rules may have targets excluded, as the control
// plane would. The inventory is not checked against rule files here: this
// command does not know which ones the gateways load.
func useInventory(path string) error {
	var inv *inventory.Inventory
	var err error
	if path == "" {
		inv, err = inventory.Default()
	} else {
		var f *os.File
		if f, err = os.Open(path); err != nil {
			return err
		}
		defer f.Close()
		inv, err = inventory.Parse(f)
	}
	if err != nil {
		return err
	}
	policy.UseInventory(inv)
	return nil
}

// write prints YAML. Hosts come from requests, so they are only ever
// written quoted and inside comments; targets passed the policy's own check,
// which admits no character YAML would read specially at that place.
func write(w io.Writer, rep *tune.Report, o tune.Options) {
	fmt.Fprintf(w, "# %d events read, %d flagged or blocked requests.\n", rep.Read, rep.Flagged)
	fmt.Fprintf(w, "# Suggested where one rule flagged the same parameter, cookie or header name (the values may differ)\n# in at least %d requests from at least %d client networks (IPv4 /24, IPv6 /48) over at least %d clock hours.\n", o.MinRequests, o.MinClients, o.MinHours)
	fmt.Fprintln(w, "# Review each one: attacks are flagged too, and excluding a target stops the rule reading it.")
	fmt.Fprintln(w, "# Many rules per request points to an attack rather than a false positive. A site under attack")
	fmt.Fprintln(w, "# produces suggestions to exclude the very rules stopping it.")
	fmt.Fprintln(w, "# excludedTargets keep one rule from reading one value. excludedSemantic keep one kind of semantic")
	fmt.Fprintln(w, "# finding on one value from blocking; they come from the high-confidence finding that decided a request,")
	fmt.Fprintln(w, "# with no rule of the same kind agreeing on that value, under the same thresholds. Those are requests the")
	fmt.Fprintln(w, "# semantic layer judged to be attacks: be most careful with them.")
	if rep.ConfigVersions > 1 {
		fmt.Fprintf(w, "# The events span %d route configurations: rule ids may refer to different rule sets.\n", rep.ConfigVersions)
	}
	reasons := make([]string, 0, len(rep.Skipped))
	for r := range rep.Skipped {
		reasons = append(reasons, r)
	}
	slices.Sort(reasons)
	for _, r := range reasons {
		fmt.Fprintf(w, "# Not used: %d, %s.\n", rep.Skipped[r], r)
	}
	if len(rep.Suggestions) == 0 {
		fmt.Fprintln(w, "# No suggestions.")
		return
	}
	// Per host, the rule exclusions and then the semantic ones, each in
	// the order of the report.
	for start := 0; start < len(rep.Suggestions); {
		host := rep.Suggestions[start].Host
		end := start
		for end < len(rep.Suggestions) && rep.Suggestions[end].Host == host {
			end++
		}
		fmt.Fprintf(w, "---\n# Host %s\n", strconv.Quote(host))
		for _, semantic := range []bool{false, true} {
			header := false
			for _, s := range rep.Suggestions[start:end] {
				if (s.Semantic.Kind != "") != semantic {
					continue
				}
				counts := fmt.Sprintf("%d blocked, %d flagged, %d client networks, %d hours, %.1f rules per request", s.Blocked, s.Flagged, s.Clients, s.Hours, s.RulesPerRequest)
				if !semantic {
					if !header {
						fmt.Fprintln(w, "excludedTargets:")
						header = true
					}
					fmt.Fprintf(w, "- rule: %d\n  target: %s # %s\n", s.Target.Rule, strconv.Quote(s.Target.Target), counts)
					continue
				}
				if !header {
					fmt.Fprintln(w, "excludedSemantic:")
					header = true
				}
				fmt.Fprintf(w, "- kind: %s\n  target: %s # %s\n", s.Semantic.Kind, strconv.Quote(s.Semantic.Target), counts)
			}
		}
		start = end
	}
}
