package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"dnsview/checks"
	"dnsview/engine"
)

func edge(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"--subnet": "subnet"}, "--owner", "--json")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one name or IP address")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.EdgeRequest{Name: a.names[0], Owner: a.bools["--owner"], Subnets: a.values["subnet"]}
	res, err := checks.Edge(context.Background(), engine.New(opts), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	for _, f := range res.Findings {
		if steps, ok := f.Evidence["chain"].([]checks.AliasStep); ok {
			for _, s := range steps {
				fmt.Fprintf(stdout, "%s  CNAME  %s\n", clean(s.From, false), clean(s.To, false))
			}
			rows, _ := f.Evidence["addresses"].([]map[string]any)
			for _, r := range rows {
				fmt.Fprintf(stdout, "%v  %v  %v  (TTL %v)\n", f.Evidence["final_name"], r["family"], r["address"], r["ttl"])
			}
		}
		if _, ok := f.Evidence["owners"]; ok {
			rows, _ := f.Evidence["addresses"].([]map[string]any)
			fmt.Fprintln(stdout)
			tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ADDRESS\tREVERSE NAME\tNETWORK\tOWNER\tREGISTERED IN")
			for _, r := range rows {
				owner, where := fmt.Sprint(r["owner"]), fmt.Sprintf("%v (%v)", r["country"], r["registry"])
				if p, ok := r["problem"]; ok {
					owner, where = fmt.Sprint(p), "-"
				}
				fmt.Fprintf(tw, "%v\t%s\t%s\t%s\t%s\n", r["address"], orDash(clean(fmt.Sprint(r["reverse"]), false)),
					orDash(str(r["network"])), clean(owner, false), where)
			}
			tw.Flush()
		}
		if rows, ok := f.Evidence["subnets"].([]checks.SubnetRow); ok {
			fmt.Fprintln(stdout)
			tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "CLIENT SUBNET\tANSWER\tVIA\tASKED\tSERVER SAID")
			for _, r := range rows {
				subnet, answer, via := orDash(r.Subnet), strings.Join(r.Answers, ", "), "-"
				if r.Subnet == "" {
					subnet = "(none sent)"
				}
				if r.Problem != "" {
					answer = r.Problem
				}
				if n := len(r.Chain); n > 0 {
					via = r.Chain[n-1].To
				}
				said := "-"
				switch {
				case r.Subnet == "":
				case r.Scope < 0:
					said = "ignored the subnet"
				case r.Scope == 0:
					said = "same for every network"
				default:
					said = "answer is for a /" + strconv.Itoa(r.Scope)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", subnet, clean(answer, false), clean(via, false), orDash(clean(r.Server, false)), said)
			}
			tw.Flush()
		}
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// splitList splits flag values that may each hold several comma-separated items.
func splitList(in []string) []string {
	var out []string
	for _, s := range in {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// readNames reads names from files; "-" is standard input.
func readNames(files []string, stdin io.Reader) ([]string, error) {
	var out []string
	for _, f := range files {
		var data []byte
		var err error
		if f == "-" {
			data, err = io.ReadAll(io.LimitReader(stdin, 1<<20))
		} else {
			data, err = os.ReadFile(f)
		}
		if err != nil {
			return nil, fmt.Errorf("cannot read names: %v", err)
		}
		out = append(out, string(data))
	}
	return out, nil
}

func bulk(in []string, stdin io.Reader, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"-t": "type", "--type": "type", "-s": "server", "--server": "server",
		"-f": "file", "--file": "file"}, "--tcp", "--csv", "--json")
	if err == nil && len(a.values["server"]) > 1 {
		err = fmt.Errorf("bulk asks one resolver; give -s once")
	}
	if err == nil && a.bools["--csv"] && a.bools["--json"] {
		err = fmt.Errorf("choose one of --csv and --json")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	fromFiles, err := readNames(a.values["file"], stdin)
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.BulkRequest{Names: append(a.names, fromFiles...), Types: splitList(a.values["type"])}
	if s := a.values["server"]; len(s) == 1 {
		if p, ok := builtin(s[0]); ok {
			req.Profile = &p
		} else {
			req.Server = s[0]
		}
	}
	if a.bools["--tcp"] {
		if req.Profile != nil {
			return usageError(stderr, fmt.Errorf("--tcp cannot be combined with a built-in resolver; use its -tcp profile, such as google-tcp"))
		}
		req.Transport = "tcp"
	}
	res, err := checks.Bulk(context.Background(), engine.New(opts), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	switch {
	case a.bools["--json"]:
		printJSON(stdout, res)
	case a.bools["--csv"]:
		stdout.Write(checks.BulkCSV(res))
	default:
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tTYPE\tSTATUS\tTTL\tANSWER")
		for _, r := range checks.BulkRows(res) {
			ttl, answer := "-", strings.Join(r.Answers, ", ")
			if len(r.Answers) > 0 {
				ttl = strconv.FormatUint(uint64(r.TTL), 10)
			}
			if r.Error != "" {
				answer = r.Error
			}
			if len(r.Alias) > 0 {
				answer = strings.TrimSpace(answer + "  (via " + strings.Join(r.Alias, ", ") + ")")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", clean(r.Name, false), r.Type, r.Status, ttl, orDash(clean(answer, false)))
		}
		tw.Flush()
		printFindings(stdout, res.Findings)
	}
	return worst(res)
}

func bench(in []string, stdin io.Reader, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"-r": "resolver", "--resolver": "resolver", "-f": "file", "--file": "file",
		"--rounds": "rounds"}, "--csv", "--json")
	if err == nil && a.bools["--csv"] && a.bools["--json"] {
		err = fmt.Errorf("choose one of --csv and --json")
	}
	if err == nil && len(a.values["rounds"]) > 1 {
		err = fmt.Errorf("give --rounds once")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	fromFiles, err := readNames(a.values["file"], stdin)
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.BenchRequest{Names: append(a.names, fromFiles...)}
	if r := a.values["rounds"]; len(r) == 1 {
		if req.Rounds, err = strconv.Atoi(r[0]); err != nil || req.Rounds < 1 {
			return usageError(stderr, fmt.Errorf("--rounds needs a number from 1 to %d", checks.MaxBenchRounds))
		}
	}
	for _, r := range splitList(a.values["resolver"]) {
		p, err := resolverArg(r)
		if err != nil {
			return usageError(stderr, err)
		}
		req.Resolvers = append(req.Resolvers, p)
	}
	if len(req.Resolvers) == 0 {
		req.Resolvers = checks.BenchDefaults(engine.Builtins())
	}
	if err := checks.ValidateBench(req); err != nil {
		return usageError(stderr, err)
	}
	if !a.bools["--json"] && !a.bools["--csv"] {
		fmt.Fprintf(stderr, "Benchmarking %d resolvers; this usually takes under a minute...\n", len(req.Resolvers))
	}
	res, err := checks.Bench(context.Background(), engine.New(opts), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	switch {
	case a.bools["--json"]:
		printJSON(stdout, res)
	case a.bools["--csv"]:
		stdout.Write(checks.BenchCSV(res))
	default:
		pct := func(f float64) string { return strconv.FormatFloat(f*100, 'f', 1, 64) + "%" }
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RANK\tRESOLVER\tHOW\tCACHED MEDIAN\tCACHED P95\tUNCACHED MEDIAN\tUNCACHED P95\tTIMEOUTS\tFAILURES\tFIRST QUESTION")
		for _, r := range checks.BenchRowsOf(res) {
			rank := "-"
			if r.Rank > 0 {
				rank = strconv.Itoa(r.Rank)
			}
			sent := r.Cached.Sent + r.Uncached.Sent
			timeouts, failures := "-", "-"
			if sent > 0 {
				timeouts = pct(float64(r.Cached.Timeouts+r.Uncached.Timeouts) / float64(sent))
				failures = pct(float64(r.Cached.Failures+r.Uncached.Failures) / float64(sent))
			}
			ms := func(s checks.BenchStats, v float64) string {
				if s.Answered == 0 {
					return "-"
				}
				return formatMS(v) + " ms"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", rank, clean(r.Name, false), engine.TransportLabel(r.Transport),
				ms(r.Cached, r.Cached.Median), ms(r.Cached, r.Cached.P95), ms(r.Uncached, r.Uncached.Median), ms(r.Uncached, r.Uncached.P95),
				timeouts, failures, formatMS(r.FirstMS)+" ms")
		}
		tw.Flush()
		printFindings(stdout, res.Findings)
	}
	return worst(res)
}
