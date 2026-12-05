package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
)

// newExternal builds the client for third-party services. Tests replace it
// with one that asks local stand-ins.
var newExternal = func(log *engine.RequestLog) *external.Client {
	return external.New(external.Options{Log: log, Version: version})
}

// oneName reads a command line of one name and --json.
func oneName(in []string, what string) (name string, asJSON bool, err error) {
	a, err := parseArgs(in, nil, "--json")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one %s", what)
	}
	if err != nil {
		return "", false, err
	}
	return a.names[0], a.bools["--json"], nil
}

func day(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format("2006-01-02")
}

func registration(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	name, asJSON, err := oneName(in, "domain name")
	if err != nil {
		return usageError(stderr, err)
	}
	e := engine.New(opts)
	res, err := checks.Registration(context.Background(), e, newExternal(e.Log()), checks.RegistrationRequest{Name: name}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON {
		printJSON(stdout, res)
		return worst(res)
	}
	for _, f := range res.Findings {
		reg, ok := f.Evidence["registration"].(*external.Registration)
		if !ok {
			continue
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Domain\t%s\n", clean(reg.Domain, false))
		fmt.Fprintf(tw, "Registrar\t%s\n", orDash(clean(reg.Registrar, false)))
		fmt.Fprintf(tw, "Created\t%s\n", day(reg.Created))
		fmt.Fprintf(tw, "Expires\t%s\n", day(reg.Expires))
		fmt.Fprintf(tw, "Last changed\t%s\n", day(reg.Updated))
		fmt.Fprintf(tw, "Status\t%s\n", orDash(clean(strings.Join(reg.Status, ", "), false)))
		fmt.Fprintf(tw, "Nameservers\t%s\n", orDash(clean(strings.Join(reg.Nameservers, ", "), false)))
		fmt.Fprintf(tw, "Source\t%s at %s\n", strings.ToUpper(reg.Source), clean(reg.Server, false))
		tw.Flush()
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

func subdomains(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	name, asJSON, err := oneName(in, "domain name")
	if err != nil {
		return usageError(stderr, err)
	}
	e := engine.New(opts)
	res, err := checks.Subdomains(context.Background(), e, newExternal(e.Log()), checks.SubdomainsRequest{Name: name}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON {
		printJSON(stdout, res)
		return worst(res)
	}
	for _, f := range res.Findings {
		rows, ok := f.Evidence["rows"].([]checks.SubdomainRow)
		if !ok || len(rows) == 0 {
			continue
		}
		states := map[string]string{checks.SubResolves: "resolves", checks.SubNoAddr: "no address", checks.SubGone: "GONE",
			checks.SubDangling: "DANGLING", checks.SubFailed: "FAILED", checks.SubSkipped: "not looked up"}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  \tNAME\tNOW\tHOSTED BY\tPOINTS TO\tLAST CERTIFICATE ENDS")
		for _, r := range rows {
			mark := " "
			if r.State == checks.SubDangling || r.State == checks.SubFailed {
				mark = "!"
			}
			to := strings.Join(r.Addresses, ", ")
			if len(r.Alias) > 0 {
				to = strings.TrimSuffix("alias "+strings.Join(r.Alias, " > ")+" > "+to, " > ")
			}
			if r.Error != "" {
				to = r.Error
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", mark, clean(r.Name, false), states[r.State], orDash(r.Service), orDash(clean(to, false)), day(r.LastExpiry))
		}
		tw.Flush()
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

func vendors(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	name, asJSON, err := oneName(in, "domain name")
	if err != nil {
		return usageError(stderr, err)
	}
	e := engine.New(opts)
	res, err := checks.Vendors(context.Background(), e, checks.VendorsRequest{Name: name}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON {
		printJSON(stdout, res)
		return worst(res)
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

// cutover prints the cutover readiness check for a hostname.
func cutover(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"--to": "to", "--target": "target"}, "--json")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one hostname")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	last := func(key string) string {
		if v := a.values[key]; len(v) > 0 {
			return v[len(v)-1]
		}
		return ""
	}
	req := checks.CutoverRequest{Name: a.names[0], Provider: last("to"), Target: last("target")}
	if err := checks.ValidateCutover(req); err != nil {
		return usageError(stderr, err)
	}
	res, err := checks.Cutover(context.Background(), engine.New(opts), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

// web prints what a site's response headers and certificate show.
func web(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	name, asJSON, err := oneName(in, "hostname or web address")
	if err != nil {
		return usageError(stderr, err)
	}
	if err := checks.ValidateWeb(checks.WebRequest{Name: name}); err != nil {
		return usageError(stderr, err)
	}
	e := engine.New(opts)
	res, err := checks.Web(context.Background(), newExternal(e.Log()), checks.WebRequest{Name: name}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON {
		printJSON(stdout, res)
		return worst(res)
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

// hosts compares a site as its current host and another host serve it.
func hosts(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"--new": "new"}, "--json")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one hostname or web address")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.HostsRequest{Name: a.names[0]}
	if v := a.values["new"]; len(v) > 0 {
		req.New = v[len(v)-1]
	}
	if err := checks.ValidateHosts(req); err != nil {
		return usageError(stderr, err)
	}
	e := engine.New(opts)
	res, err := checks.Hosts(context.Background(), newExternal(e.Log()), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

// snapshot prints the records published at a name. With --compare it
// reads an earlier snapshot saved with --json and prints what differs.
func snapshot(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"--compare": "compare"}, "--json")
	if err == nil && len(a.names) > 1 {
		err = fmt.Errorf("give one hostname")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.SnapshotRequest{}
	if len(a.names) == 1 {
		req.Name = a.names[0]
	}
	if files := a.values["compare"]; len(files) > 0 {
		data, err := os.ReadFile(files[len(files)-1])
		if err != nil {
			return usageError(stderr, fmt.Errorf("cannot read the earlier snapshot: %v", err))
		}
		var old engine.Result
		if err := json.Unmarshal(data, &old); err != nil {
			return usageError(stderr, fmt.Errorf("%s is not a snapshot saved with --json: %v", files[len(files)-1], err))
		}
		req.Before = &old
		if req.Name == "" {
			req.Name = old.Target
		}
	}
	if req.Name == "" {
		return usageError(stderr, fmt.Errorf("give the hostname to take a snapshot of"))
	}
	if err := checks.ValidateSnapshot(req); err != nil {
		return usageError(stderr, err)
	}
	res, err := checks.Snapshot(context.Background(), engine.New(opts), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}

// report prints a discovery report. The parts that contact a third party
// are left out unless asked for.
func report(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, nil, "--json", "--subdomains", "--registration", "--owner", "--all", "--web")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one domain name")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	all := a.bools["--all"]
	e := engine.New(opts)
	res, err := checks.Report(context.Background(), e, newExternal(e.Log()), checks.ReportRequest{Name: a.names[0],
		Subdomains: all || a.bools["--subdomains"], Registration: all || a.bools["--registration"], Owner: all || a.bools["--owner"], Web: all || a.bools["--web"]}, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	// The plain account first, section by section; the technical findings
	// and what each rests on follow under EVIDENCE.
	section := ""
	for _, f := range res.Findings {
		if sec, _ := f.Evidence["section"].(string); sec != section {
			section = sec
			fmt.Fprintf(stdout, "\n%s\n", strings.ToUpper(sec))
		}
		text := f.Plain
		if text == "" {
			text = f.Title
		}
		fmt.Fprintf(stdout, "  [%s] %s\n", f.Severity, text)
	}
	fmt.Fprintf(stdout, "\nEVIDENCE\n")
	section = ""
	for _, f := range res.Findings {
		if sec, _ := f.Evidence["section"].(string); sec != section {
			section = sec
			fmt.Fprintf(stdout, "\n%s\n", strings.ToUpper(sec))
		}
		printFindings(stdout, []engine.Finding{f})
	}
	return worst(res)
}

// security prints what shows of a domain's protections: a plain line per
// kind first, then each finding with what it rests on.
func security(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, nil, "--json", "--owner", "--all", "--web")
	if err == nil && len(a.names) != 1 {
		err = fmt.Errorf("give exactly one domain name")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.SecurityRequest{Name: a.names[0], Web: a.bools["--all"] || a.bools["--web"], Owner: a.bools["--all"] || a.bools["--owner"]}
	if err := checks.ValidateSecurity(req); err != nil {
		return usageError(stderr, err)
	}
	e := engine.New(opts)
	res, err := checks.Security(context.Background(), e, newExternal(e.Log()), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	for _, f := range res.Findings {
		text := f.Plain
		if text == "" {
			text = f.Title
		}
		fmt.Fprintf(stdout, "  [%s] %s\n", f.Severity, text)
	}
	fmt.Fprintf(stdout, "\nEVIDENCE\n\n")
	printFindings(stdout, res.Findings)
	return worst(res)
}

// stdinCredentials reads the credentials JSON from standard input when it is
// piped in. They are used for this one command and never stored.
func stdinCredentials(stdin *os.File) external.Credentials {
	c, _ := parseCredentials(stdin)
	return c
}

func provider(in []string, stdin *os.File, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, nil, "--json")
	if err == nil && len(a.names) > 1 {
		err = fmt.Errorf("give one domain, or none to list the domains in the account")
	}
	if err != nil {
		return usageError(stderr, err)
	}
	req := checks.ProviderRequest{}
	if len(a.names) == 1 {
		req.Zone = a.names[0]
	}
	if err := checks.ValidateProvider(req); err != nil {
		return usageError(stderr, err)
	}
	creds := stdinCredentials(stdin)
	if !creds.HasProvider() {
		fmt.Fprintln(stderr, `dnsview: no provider key. Pipe it in on standard input as JSON:`)
		fmt.Fprintln(stderr, `  {"porkbun": {"api_key": "…", "secret_key": "…"}}`)
		fmt.Fprintln(stderr, `The key is used for this command only and is never saved. In the Mac app it comes from the Keychain.`)
		return 2
	}
	e := engine.New(opts)
	ext := newExternal(e.Log())
	res, err := checks.Provider(context.Background(), e, external.NewPorkbun(ext, creds.Porkbun.APIKey, creds.Porkbun.SecretKey), req, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if asJSON := a.bools["--json"]; asJSON {
		printJSON(stdout, res)
		return worst(res)
	}
	for _, f := range res.Findings {
		if zones, ok := f.Evidence["zones"].([]external.Zone); ok && len(zones) > 0 {
			tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "DOMAIN\tSTATUS\tEXPIRES\tAUTO-RENEW\tAPI ACCESS")
			for _, z := range zones {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", clean(z.Name, false), orDash(clean(z.Status, false)), day(z.Expires),
					map[bool]string{true: "on", false: "off"}[z.AutoRenew], map[bool]string{true: "on", false: "off"}[z.APIAccess])
			}
			tw.Flush()
		}
		if rows, ok := f.Evidence["rows"].([]checks.DriftRow); ok && len(rows) > 0 {
			states := map[string]string{checks.DriftMatch: "match", checks.DriftDiffers: "DIFFERS", checks.DriftMissing: "MISSING",
				checks.DriftUncertain: "may differ", checks.DriftUnchecked: "no answer", checks.DriftSkipped: "not compared"}
			tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "  \tNAME\tTYPE\tRESULT\tAT PROVIDER\tLIVE")
			for _, r := range rows {
				mark := " "
				if r.State == checks.DriftDiffers || r.State == checks.DriftMissing {
					mark = "!"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", mark, clean(r.Name, false), r.Type, states[r.State],
					clean(strings.Join(r.Provider, " | "), false), orDash(clean(strings.Join(r.Live, " | "), false)))
			}
			tw.Flush()
		}
	}
	printFindings(stdout, res.Findings)
	if sent, ok := res.Findings[0].Evidence["requests"].([]external.Sent); ok && len(sent) > 0 {
		fmt.Fprintf(stdout, "\nRequests to %s (all reads):\n", clean(sent[0].Destination, false))
		for _, s := range sent {
			fmt.Fprintf(stdout, "  %s\n", clean(s.Question, false))
		}
	}
	return worst(res)
}

// regional runs one round of regional propagation. The app repeats rounds
// on a timer; the command line runs one and stops.
func regional(a args, stdin *os.File, stdout, stderr io.Writer, opts engine.Options) int {
	if len(a.names) != 1 {
		return usageError(stderr, fmt.Errorf("give exactly one name"))
	}
	if len(a.values["type"]) > 1 || len(a.values["expect"]) > 1 {
		return usageError(stderr, fmt.Errorf("--regional takes one record type and at most one --expect VALUE, the new value you are waiting for"))
	}
	req := checks.RegionalRequest{Name: a.names[0]}
	if v := a.values["expect"]; len(v) == 1 {
		req.Expected = v[0]
	}
	if v := a.values["moved"]; len(v) > 0 {
		req.MovedTo = v[len(v)-1]
	}
	if t := a.values["type"]; len(t) == 1 {
		req.Type = t[0]
	}
	if err := checks.ValidateRegional(req); err != nil {
		return usageError(stderr, err)
	}
	e := engine.New(opts)
	res, _, err := checks.Regional(context.Background(), e, newExternal(e.Log()), req, stdinCredentials(stdin).Globalping.Token, nil)
	if err != nil {
		return usageError(stderr, err)
	}
	if a.bools["--json"] {
		printJSON(stdout, res)
		return worst(res)
	}
	head := res.Findings[0]
	fmt.Fprintf(stdout, "%s\n", clean(head.Title, false))
	if table, ok := head.Evidence["regions"].([]checks.RegionRow); ok {
		fmt.Fprintln(stdout)
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "REGION\tNEW\tOLD\tERRORS\tPROPAGATED")
		for _, r := range table {
			pct := "-"
			if r.Pct >= 0 {
				pct = fmt.Sprintf("%d%%", r.Pct)
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\n", r.Region, r.New, r.Old, r.Errors, pct)
		}
		tw.Flush()
	}
	points, _ := head.Evidence["points"].([]checks.RegionalPoint)
	reference, _ := head.Evidence["reference"].([]checks.RegionalPoint)
	if all := append(append([]checks.RegionalPoint{}, points...), reference...); len(all) > 0 {
		fmt.Fprintln(stdout)
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  \tREGION\tVANTAGE POINT\tRESULT\tANSWER\tTTL LEFT")
		for _, p := range all {
			mark, result := " ", "new"
			switch p.State {
			case checks.PointOld:
				mark, result = "~", "old"
			case checks.PointError:
				mark, result = "!", "error"
			}
			answer := strings.Join(p.Answer, ", ")
			switch {
			case p.Error != "":
				answer = p.Error
			case answer == "":
				answer = p.Status
			}
			ttl := "-"
			if p.HasTTL {
				ttl = fmt.Sprintf("%ds", p.TTL)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", mark, p.Region, clean(p.Label, false), result, clean(answer, false), ttl)
		}
		tw.Flush()
	}
	printFindings(stdout, res.Findings)
	return worst(res)
}
