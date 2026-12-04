package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"dnsview/checks"
	"dnsview/engine"
)

func dnssec(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	name, typ, asJSON, err := questionArgs(in, "dnssec")
	if err != nil {
		return usageError(stderr, err)
	}
	res, err := checks.DNSSEC(context.Background(), engine.New(opts), checks.DNSSECRequest{Name: name, Type: typ}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON {
		printJSON(stdout, res)
	} else {
		printChain(stdout, res)
		printFindings(stdout, res.Findings)
	}
	return worst(res)
}

// listOf joins one field of each row, such as the key tags of a DS set.
func listOf(rows any, format func(map[string]any) string) string {
	list, _ := rows.([]map[string]any)
	var out []string
	for _, r := range list {
		out = append(out, format(r))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ", ")
}

// printChain prints the chain of trust, one zone per block, from the first
// finding's evidence.
func printChain(w io.Writer, res *engine.Result) {
	if len(res.Findings) == 0 {
		return
	}
	chain, _ := res.Findings[0].Evidence["chain"].([]map[string]any)
	for _, l := range chain {
		name := fmt.Sprint(l["zone"])
		if a, ok := l["answer"]; ok {
			name = "answer: " + fmt.Sprint(a)
		}
		fmt.Fprintf(w, "%s  %s\n", clean(name, false), strings.ToUpper(fmt.Sprint(l["status"])))
		if v, ok := l["vouched_for_by"]; ok {
			fmt.Fprintf(w, "    vouched for by: %s\n", clean(fmt.Sprint(v), false))
		}
		if l["ds"] != nil {
			fmt.Fprintf(w, "    DS at parent:   %s\n", listOf(l["ds"], func(r map[string]any) string {
				s := fmt.Sprintf("key %v, %v, %v", r["key_tag"], r["algorithm"], r["digest"])
				if r["matches_key"] == true {
					s += " (matches)"
				}
				return s
			}))
		}
		if l["keys"] != nil {
			fmt.Fprintf(w, "    keys:           %s\n", listOf(l["keys"], func(r map[string]any) string {
				role := "ZSK"
				if strings.Contains(fmt.Sprint(r["role"]), "KSK") {
					role = "KSK"
				}
				return fmt.Sprintf("%v %s %v", r["key_tag"], role, r["algorithm"])
			}))
		}
		sigs, _ := l["signatures"].([]map[string]any)
		for _, s := range sigs {
			state := "valid"
			if s["valid"] != true {
				state = "INVALID: " + fmt.Sprint(s["problem"])
			}
			fmt.Fprintf(w, "    signature:      over %v by key %v, expires %v  %s\n", clean(fmt.Sprint(s["covers"]), false), s["key_tag"], s["expires"], clean(state, false))
		}
		if p, ok := l["no_ds_proof"]; ok {
			fmt.Fprintf(w, "    no DS record:   %v\n", p)
		}
		if p, ok := l["problem"]; ok {
			fmt.Fprintf(w, "    problem:        %s\n", clean(fmt.Sprint(p), false))
		}
	}
}

func health(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, nil, "--json")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one name")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	res, err := checks.Health(context.Background(), engine.New(opts), checks.HealthRequest{Name: a.names[0]}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	for _, f := range res.Findings {
		rows, ok := f.Evidence["servers"].([]map[string]any)
		if !ok {
			continue
		}
		fmt.Fprintf(stdout, "Nameservers of %v\n", f.Evidence["zone"])
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  \tNAMESERVER\tSERVER\tUDP\tTCP\tSERIAL\tTIME")
		for _, r := range rows {
			mark, serial, rtt := " ", "-", ""
			if r["udp"] != "ok" || r["tcp"] == "failed" {
				mark = "!"
			}
			if r["udp"] == "ok" {
				serial, rtt = fmt.Sprint(r["serial"]), formatMS(r["rtt_ms"].(float64))+" ms"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%v\t%s\t%s\n", mark, clean(fmt.Sprint(r["nameserver"]), false), orDash(fmt.Sprint(r["server"])), r["udp"], r["tcp"], clean(serial, false), rtt)
		}
		tw.Flush()
		break
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

func email(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"-s": "selector", "--selector": "selector"}, "--json", "--exact")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one domain name")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.EmailRequest{Name: a.names[0], Selectors: a.values["selector"], Exact: a.bools["--exact"]}
	res, err := checks.Email(context.Background(), engine.New(opts), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	// Say first which domain the records below belong to, when it is not
	// the name entered.
	for _, f := range res.Findings {
		if checked, ok := f.Evidence["checked"].(string); ok && checked != f.Evidence["entered"] {
			fmt.Fprintf(stdout, "Email records of %s, the registered domain of %s (use --exact for the name as entered)\n\n", clean(checked, false), clean(fmt.Sprint(f.Evidence["entered"]), false))
		}
	}
	for _, f := range res.Findings {
		if lines, ok := f.Evidence["tree_text"].([]string); ok {
			fmt.Fprintf(stdout, "SPF  %s\n", clean(fmt.Sprint(f.Evidence["record"]), false))
			for _, l := range lines {
				fmt.Fprintf(stdout, "    %s\n", clean(l, false))
			}
			fmt.Fprintf(stdout, "    total: %v of %v DNS lookups\n", f.Evidence["lookups"], f.Evidence["limit"])
		}
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}
