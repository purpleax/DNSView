package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"dnsview/checks"
	"dnsview/engine"
)

// questionArgs reads the command line shared by trace and propagation: one
// name, at most one type, and --json.
func questionArgs(in []string, what string) (name, typ string, asJSON bool, err error) {
	a, err := parseArgs(in, map[string]string{"-t": "type", "--type": "type"}, "--json")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one name or IP address")
	}
	if err == nil && len(a.values["type"]) > 1 {
		err = fmt.Errorf("%s takes one record type", what)
	}
	if err != nil {
		return "", "", false, err
	}
	if t := a.values["type"]; len(t) == 1 {
		typ = t[0]
	}
	return a.names[0], typ, a.bools["--json"], nil
}

// worst is the exit code for a result: 1 when a finding is an error.
func worst(res *engine.Result) int {
	for _, f := range res.Findings {
		if f.Severity == checks.SevError {
			return 1
		}
	}
	return 0
}

func hasTag(q engine.Query, tag string) bool {
	for _, t := range q.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

func trace(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	name, typ, asJSON, err := questionArgs(in, "trace")
	if err != nil {
		return usageError(stderr, err)
	}
	res, err := checks.Trace(context.Background(), engine.New(opts), checks.TraceRequest{Name: name, Type: typ}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON {
		printJSON(stdout, res)
	} else {
		printTrace(stdout, res)
	}
	return worst(res)
}

// nsNames lists the NS targets in a section, for one line of trace output.
func nsNames(rs []engine.Record) (owner string, hosts []string) {
	for _, r := range rs {
		if r.Type == "NS" {
			owner = r.Name
			hosts = append(hosts, clean(strings.TrimSuffix(r.Data, "."), false))
		}
	}
	return owner, hosts
}

func printTrace(w io.Writer, res *engine.Result) {
	step := 0
	var checksSeen []engine.Query
	for _, q := range res.Queries {
		if hasTag(q, checks.TagCheck) {
			checksSeen = append(checksSeen, q)
			continue
		}
		step++
		who := clean(q.Resolver, false)
		if q.Server != "" {
			who += " (" + q.Server + ")"
		}
		if !q.OK() {
			fmt.Fprintf(w, "%d  %s  FAILED\n   %s\n", step, who, clean(q.Error, false))
			continue
		}
		fmt.Fprintf(w, "%d  %s  %s  %s ms\n", step, who, q.Rcode, formatMS(q.RTTMS))
		switch {
		case hasTag(q, checks.TagRoots):
			_, hosts := nsNames(q.Answers)
			if len(hosts) == 0 {
				fmt.Fprintln(w, "   no root nameservers in the answer; using the built-in list")
			} else {
				fmt.Fprintf(w, "   root servers: %s\n", strings.Join(hosts, ", "))
			}
		case len(q.Answers) > 0:
			for _, r := range q.Answers {
				fmt.Fprintf(w, "   %s  %d  %s  %s\n", clean(r.Name, false), r.TTL, r.Type, clean(r.Data, false))
			}
		default:
			owner, hosts := nsNames(q.Authority)
			switch {
			case len(hosts) > 0 && !hasTag(q, checks.TagLame):
				fmt.Fprintf(w, "   referral to %s: %s\n", clean(owner, false), strings.Join(hosts, ", "))
			case len(hosts) > 0:
				fmt.Fprintf(w, "   pointed to %s instead of answering\n", clean(owner, false))
			default:
				fmt.Fprintf(w, "   %s\n", emptyReason(q))
			}
		}
	}
	if len(checksSeen) > 0 {
		fmt.Fprintf(w, "\nNameserver check (%s, recursion off)\n", checksSeen[0].Question)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  \tNAMESERVER\tSERVER\tSTATUS\tTIME\tSERIAL")
		for _, q := range checksSeen {
			if hasTag(q, checks.TagLame) {
				why := q.Error
				if why == "" {
					why = q.Rcode + ", flags: " + strings.Join(q.Flags, " ")
				}
				fmt.Fprintf(tw, "!\t%s\t%s\tLAME\t\t%s\n", clean(q.Resolver, false), orDash(q.Server), clean(why, false))
				continue
			}
			fmt.Fprintf(tw, " \t%s\t%s\tok\t%s ms\t%s\n", clean(q.Resolver, false), q.Server, formatMS(q.RTTMS), serialOf(q))
		}
		tw.Flush()
	}
	printFindings(w, res.Findings)
}

func serialOf(q engine.Query) string {
	for _, r := range q.Answers {
		if r.Type == "SOA" {
			if f := strings.Fields(r.Data); len(f) >= 3 {
				return clean(f[2], false)
			}
		}
	}
	return "-"
}

func propagation(in []string, stdin *os.File, stdout, stderr io.Writer, opts engine.Options) int {
	for _, arg := range in {
		if arg == "--regional" {
			a, err := parseArgs(in, map[string]string{"-t": "type", "--type": "type", "--expect": "expect", "--moved-to": "moved"}, "--json", "--regional")
			if err != nil {
				return usageError(stderr, err)
			}
			return regional(a, stdin, stdout, stderr, opts)
		}
	}
	name, typ, asJSON, err := questionArgs(in, "propagation")
	if err != nil {
		return usageError(stderr, err)
	}
	res, err := checks.Propagation(context.Background(), engine.New(opts), checks.PropagationRequest{Name: name, Type: typ}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON {
		printJSON(stdout, res)
	} else {
		printPropagation(stdout, res)
	}
	return worst(res)
}

func printPropagation(w io.Writer, res *engine.Result) {
	// The table is the overview finding's evidence, which the check has
	// already worked out per nameserver.
	for _, f := range res.Findings {
		rows, ok := f.Evidence["servers"].([]map[string]any)
		if !ok {
			continue
		}
		fmt.Fprintf(w, "%s\n\n", clean(f.Title, false))
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  \tNAMESERVER\tSERVER\tLISTED BY\tSERIAL\tTIME\tANSWER")
		for _, r := range rows {
			listed := "parent, zone"
			switch inP, inC := r["in_parent"] == true, r["in_child"] == true; {
			case inP && !inC:
				listed = "parent only"
			case !inP && inC:
				listed = "zone only"
			case !inP && !inC:
				listed = "-"
			}
			host, server := clean(fmt.Sprint(r["nameserver"]), false), orDash(fmt.Sprint(r["server"]))
			if r["status"] != "ok" {
				fmt.Fprintf(tw, "!\t%s\t%s\t%s\tFAILED\t\t%s\n", host, server, listed, clean(fmt.Sprint(r["why"]), false))
				continue
			}
			fmt.Fprintf(tw, " \t%s\t%s\t%s\t%s\t%s ms\t%s\n", host, server, listed, clean(fmt.Sprint(r["serial"]), false),
				formatMS(r["rtt_ms"].(float64)), clean(fmt.Sprint(r["answer"]), false))
		}
		tw.Flush()
	}
	var rest []engine.Finding
	for _, f := range res.Findings {
		if _, ok := f.Evidence["servers"]; !ok {
			rest = append(rest, f)
		}
	}
	printFindings(w, rest)
}
