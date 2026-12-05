package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"dnsview/checks"
	"dnsview/engine"
)

// builtin finds a built-in resolver profile by ID.
func builtin(id string) (engine.Profile, bool) {
	for _, p := range engine.Builtins() {
		if p.ID == strings.ToLower(strings.TrimSpace(id)) {
			return p, true
		}
	}
	return engine.Profile{}, false
}

// resolverArg reads a resolver given on the command line: a built-in ID or
// an address.
func resolverArg(s string) (engine.Profile, error) {
	if p, ok := builtin(s); ok {
		return p, nil
	}
	return engine.ParseResolverSpec(s)
}

// args is a parsed command line: flags may come before or after names.
type args struct {
	names  []string
	values map[string][]string
	bools  map[string]bool
}

// parseArgs separates flags from names. valueFlags maps each flag that takes
// a value to its canonical name, boolFlags lists the switches.
func parseArgs(in []string, valueFlags map[string]string, boolFlags ...string) (args, error) {
	a := args{values: map[string][]string{}, bools: map[string]bool{}}
	isBool := map[string]bool{}
	for _, b := range boolFlags {
		isBool[b] = true
	}
	for i := 0; i < len(in); i++ {
		name, val, hasVal := strings.Cut(in[i], "=")
		switch {
		case valueFlags[name] != "":
			if !hasVal {
				if i+1 >= len(in) {
					return a, fmt.Errorf("%s needs a value", name)
				}
				i++
				val = in[i]
			}
			a.values[valueFlags[name]] = append(a.values[valueFlags[name]], val)
		case isBool[in[i]]:
			a.bools[in[i]] = true
		case strings.HasPrefix(in[i], "-") && in[i] != "-":
			return a, fmt.Errorf("unknown flag %s", in[i])
		default:
			a.names = append(a.names, in[i])
		}
	}
	return a, nil
}

func usageError(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "dnsview:", err)
	fmt.Fprintln(stderr, `Run "dnsview --help" for usage.`)
	return 2
}

func printJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func compare(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"-t": "type", "--type": "type", "-r": "resolver", "--resolver": "resolver"}, "--json")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one name or IP address")
	}
	if err == nil && len(a.values["type"]) > 1 {
		err = fmt.Errorf("compare takes one record type")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.CompareRequest{Name: a.names[0]}
	if t := a.values["type"]; len(t) == 1 {
		req.Type = t[0]
	}
	for _, r := range a.values["resolver"] {
		p, err := resolverArg(r)
		if err != nil {
			return usageError(stderr, err)
		}
		req.Profiles = append(req.Profiles, p)
	}
	if len(req.Profiles) == 0 {
		for _, p := range engine.Builtins() {
			if p.Default {
				req.Profiles = append(req.Profiles, p)
			}
		}
	}
	res, err := checks.Compare(context.Background(), engine.New(opts), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
	} else {
		printCompare(stdout, res)
	}
	for _, q := range res.Queries {
		if q.OK() {
			return 0
		}
	}
	return 1
}

func printCompare(w io.Writer, res *engine.Result) {
	if len(res.Queries) > 0 {
		fmt.Fprintf(w, "%s across %d resolvers\n\n", res.Queries[0].Question, len(res.Queries))
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  \tRESOLVER\tSERVER\tVIA\tSTATUS\tTIME\tANSWER")
	for _, q := range res.Queries {
		mark := " "
		for _, t := range q.Tags {
			// Other addresses behind the same alias are expected, not a problem.
			if t != checks.TagOtherAddresses {
				mark = "!"
			}
		}
		if !q.OK() {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\tFAILED\t\t%s\n", mark, clean(q.Resolver, false), orDash(q.Server), orDash(q.Transport), clean(q.Error, false))
			continue
		}
		var data []string
		for _, r := range q.Answers {
			data = append(data, r.Type+" "+clean(r.Data, false))
		}
		answer := strings.Join(data, ", ")
		if answer == "" {
			answer = emptyReason(q)
		}
		if len(q.Tags) > 0 {
			answer += "  [" + strings.ReplaceAll(strings.Join(q.Tags, ", "), checks.TagOtherAddresses, "same alias, other addresses") + "]"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s ms\t%s\n", mark, clean(q.Resolver, false), q.Server, q.Transport, q.Rcode, formatMS(q.RTTMS), answer)
	}
	tw.Flush()
	printFindings(w, res.Findings)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// printFindings prints each finding as its severity, title and explanation.
func printFindings(w io.Writer, findings []engine.Finding) {
	for _, f := range findings {
		fmt.Fprintf(w, "\n%s  %s\n  %s\n", strings.ToUpper(f.Severity), clean(f.Title, false), clean(f.Explanation, false))
		// What the finding rests on: each question, who answered and the
		// answer in full.
		for _, src := range checks.SourcesOf(f) {
			what := ""
			if src.For != "" {
				what = clean(src.For, false) + ": "
			}
			fmt.Fprintf(w, "    %sasked %s of %s\n", what, clean(src.Asked, false), clean(src.Of, false))
			for _, a := range src.Answer {
				fmt.Fprintf(w, "      %s\n", clean(a, false))
			}
		}
	}
}

func system(in []string, stdout, stderr io.Writer) int {
	a, err := parseArgs(in, nil, "--json")
	if err == nil && len(a.names) > 1 {
		err = fmt.Errorf("give at most one name")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	name := ""
	if len(a.names) == 1 {
		name = a.names[0]
	}
	info, err := engine.New(engine.Options{}).System(context.Background(), name)
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	if a.bools["--json"] {
		printJSON(stdout, info)
		return 0
	}
	if info.Match != nil {
		fmt.Fprintf(stdout, "%s\n\n", info.Match.Explanation)
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tUSED FOR\tNAMESERVERS\tINTERFACE\tNOTES")
	for _, r := range info.Resolvers {
		used := "everything else (default)"
		switch {
		case r.Scoped:
			used = "traffic bound to " + orDash(r.Interface)
		case r.Domain != "":
			used = "*." + r.Domain
		}
		var notes []string
		if strings.Contains(r.Options, "mdns") {
			notes = append(notes, "multicast DNS")
		}
		if !r.Reachable {
			notes = append(notes, "not reachable")
		}
		if len(r.SearchDomains) > 0 {
			notes = append(notes, "search: "+strings.Join(r.SearchDomains, " "))
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", r.Number, used, orDash(strings.Join(r.Nameservers, ", ")), orDash(r.Interface), strings.Join(notes, "; "))
	}
	tw.Flush()
	fmt.Fprintf(stdout, "\nTo clear this Mac's DNS cache (needs your password):\n  %s\n", info.FlushCommand)
	return 0
}

func profiles(in []string, stdout, stderr io.Writer) int {
	a, err := parseArgs(in, nil, "--json")
	if err == nil && len(a.names) > 0 {
		err = fmt.Errorf("profiles takes no arguments")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	list := engine.Builtins()
	if a.bools["--json"] {
		printJSON(stdout, map[string]any{"profiles": list})
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tVIA\tADDRESSES\tIN DEFAULT SET")
	for _, p := range list {
		via, addrs := p.Transport, strings.Join(p.Addresses, ", ")
		switch {
		case p.Kind == engine.KindSystem:
			via, addrs = "udp", "this Mac's resolver"
		case p.Kind == engine.KindAuthoritative:
			via, addrs = "udp", "the zone's own nameservers"
		case addrs == "":
			addrs = "not set (use the app's Settings)"
		}
		if p.ServerName != "" {
			addrs += " as " + p.ServerName
		}
		def := ""
		if p.Default {
			def = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.ID, p.Name, via, addrs, def)
	}
	tw.Flush()
	return 0
}
