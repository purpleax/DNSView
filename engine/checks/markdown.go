package checks

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"dnsview/engine"
)

// maxMarkdownQueries bounds the query table of one export.
const maxMarkdownQueries = 300

var featureLabels = map[string]string{
	"lookup": "Lookup", "compare": "Resolver comparison", "trace": "Delegation trace",
	"propagation": "Propagation check", "dnssec": "DNSSEC validation", "health": "Zone health",
	"email": "Email records", "edge": "Edge and CDN view", "bulk": "Bulk lookup", "bench": "Resolver benchmark",
	"subdomains": "Subdomain discovery", "registration": "Registration data", "provider": "Provider view", "regional": "Regional propagation",
	"vendors": "Vendor footprint", "report": "Discovery report", "security": "Security", "cutover": "Cutover readiness", "snapshot": "Snapshot", "web": "Web check", "hosts": "Host comparison",
}

var severityLabels = map[string]string{SevOK: "OK", SevInfo: "Note", SevWarn: "Warning", SevError: "Problem"}

// oneLine replaces line breaks and tabs with spaces and drops other control
// characters, so text from a DNS record cannot start a new Markdown block.
func oneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.IsControl(r) || r == ' ' || r == ' ':
			return -1
		}
		return r
	}, s))
}

// mdText makes text safe as running Markdown: nothing in it can become
// emphasis, a link, an image, HTML, a table cell boundary or a heading.
// DNS records can hold any text, and a finding may quote one.
func mdText(s string) string {
	s = oneLine(s)
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '`', '*', '_', '[', ']', '<', '>', '|', '~', '&', '#', '!', '@':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	// A bare address would be turned into a link by GitHub and others.
	// Breaking the pattern stops the common renderers; one that still links
	// it shows the same address it links to.
	out := strings.ReplaceAll(b.String(), "://", `\://`)
	for _, w := range []string{"www.", "WWW.", "Www."} {
		out = strings.ReplaceAll(out, w, w[:3]+`\.`)
	}
	return out
}

// mdCode shows record content literally, as a code span: Markdown inside a
// code span is never interpreted, so the content cannot inject formatting,
// links or HTML, and it stays readable as plain text. The fence is made
// longer than any run of backticks in the content, and a pipe is escaped so
// the span can sit in a table cell.
func mdCode(s string) string {
	s = oneLine(s)
	if s == "" {
		return ""
	}
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	s = strings.ReplaceAll(s, "|", `\|`)
	if longest > 0 {
		s = " " + s + " "
	}
	return fence + s + fence
}

func mdTable(b *strings.Builder, header []string, rows [][]string) {
	b.WriteString("| " + strings.Join(header, " | ") + " |\n|")
	for range header {
		b.WriteString(" --- |")
	}
	b.WriteByte('\n')
	for _, r := range rows {
		b.WriteString("| " + strings.Join(r, " | ") + " |\n")
	}
	b.WriteByte('\n')
}

func mdMS(ms float64) string {
	if ms <= 0 {
		return ""
	}
	if ms < 10 {
		return strconv.FormatFloat(ms, 'f', 1, 64) + " ms"
	}
	return strconv.FormatFloat(ms, 'f', 0, 64) + " ms"
}

func mdRate(f float64) string { return strconv.FormatFloat(f*100, 'f', -1, 64) + "%" }

// Markdown renders a result for pasting into a ticket or an email: what was
// run, each finding with its explanation, and the answers. All content that
// came from DNS is escaped.
func Markdown(res *engine.Result) []byte {
	var b strings.Builder
	label := featureLabels[res.Feature]
	if label == "" {
		label = "Result"
	}
	fmt.Fprintf(&b, "# %s: %s\n\n", label, mdText(res.Target))
	fmt.Fprintf(&b, "Run by dnsview on %s, taking %d ms.\n\n", res.Started.UTC().Format("2 January 2006 at 15:04:05 UTC"), res.DurationMS)

	if res.Feature == "report" {
		markdownReport(&b, res)
		return []byte(b.String())
	}
	if len(res.Findings) > 0 {
		b.WriteString("## Findings\n\n")
		for _, f := range res.Findings {
			sev := severityLabels[f.Severity]
			if sev == "" {
				sev = "Note"
			}
			fmt.Fprintf(&b, "- **%s: %s**", sev, mdText(f.Title))
			if e := mdText(f.Explanation); e != "" {
				b.WriteString("  \n  " + e)
			}
			b.WriteByte('\n')
			mdSources(&b, f)
		}
		b.WriteByte('\n')
	}

	switch res.Feature {
	case "bulk":
		var rows [][]string
		for _, r := range BulkRows(res) {
			data := make([]string, len(r.Answers))
			for i, a := range r.Answers {
				data[i] = mdCode(a)
			}
			ttl := ""
			if len(r.Answers) > 0 {
				ttl = strconv.FormatUint(uint64(r.TTL), 10)
			}
			status := mdText(r.Status)
			if r.Error != "" {
				status += ": " + mdText(r.Error)
			}
			rows = append(rows, []string{mdCode(r.Name), mdText(r.Type), status, ttl, strings.Join(data, ", ")})
		}
		if len(rows) > 0 {
			b.WriteString("## Results\n\n")
			mdTable(&b, []string{"Name", "Type", "Status", "TTL", "Data"}, rows)
		}
		return []byte(b.String())
	case "bench":
		var rows [][]string
		for _, r := range BenchRowsOf(res) {
			rank := "-"
			if r.Rank > 0 {
				rank = strconv.Itoa(r.Rank)
			}
			rows = append(rows, []string{rank, mdText(r.Name), mdCode(r.Server),
				mdMS(r.Cached.Median), mdMS(r.Cached.P95), mdMS(r.Uncached.Median), mdMS(r.Uncached.P95),
				mdRate(r.Cached.TimeoutRate), mdRate(r.Cached.FailureRate), mdText(r.Problem)})
		}
		if len(rows) > 0 {
			b.WriteString("## Ranked results\n\n")
			mdTable(&b, []string{"Rank", "Resolver", "Server", "Cached median", "Cached 95th", "Uncached median", "Uncached 95th", "Timeouts", "Failures", "Problem"}, rows)
		}
		return []byte(b.String())
	}

	if len(res.Queries) > 0 {
		b.WriteString("## Queries\n\n")
		var rows [][]string
		for i, q := range res.Queries {
			if i == maxMarkdownQueries {
				break
			}
			asked := mdCode(q.Server)
			if q.Resolver != "" {
				asked = mdText(q.Resolver) + " " + asked
			}
			if q.Transport != "" {
				asked += " " + mdText(q.Transport)
			}
			status := mdText(q.Rcode)
			if !q.OK() {
				status = "No answer: " + mdText(q.Error)
			}
			answers := make([]string, len(q.Answers))
			for j, r := range q.Answers {
				answers[j] = mdCode(fmt.Sprintf("%d %s %s", r.TTL, r.Type, r.Data))
			}
			rows = append(rows, []string{mdCode(q.Question), strings.TrimSpace(asked), status, mdMS(q.RTTMS), strings.Join(answers, ", ")})
		}
		mdTable(&b, []string{"Question", "Asked", "Status", "Time", "Answers (TTL, type, data)"}, rows)
		if n := len(res.Queries) - maxMarkdownQueries; n > 0 {
			fmt.Fprintf(&b, "%s not shown; the JSON export has them all.\n\n", capital(plural(n, "more query is", "more queries are")))
		}
	}
	return []byte(b.String())
}

// maxMarkdownSources caps the sources written under one finding; the JSON
// export has them all.
const maxMarkdownSources = 25

// SourcesOf reads what a finding rests on. The list is typed in a fresh
// result and plain JSON values in one opened from history; reading it
// through JSON covers both.
func SourcesOf(f engine.Finding) []engine.Source {
	raw, ok := f.Evidence[EvSources]
	if !ok {
		return nil
	}
	if out, ok := raw.([]engine.Source); ok {
		return out
	}
	var out []engine.Source
	if data, err := json.Marshal(raw); err == nil {
		_ = json.Unmarshal(data, &out)
	}
	return out
}

// mdSources writes what a finding rests on under it: each question, who
// answered and the answer in full.
func mdSources(b *strings.Builder, f engine.Finding) {
	all := SourcesOf(f)
	for i, s := range all {
		if i == maxMarkdownSources {
			fmt.Fprintf(b, "  - %s not shown; the JSON export has them all.\n", capital(plural(len(all)-i, "more answer is", "more answers are")))
			break
		}
		what := ""
		if s.For != "" {
			what = mdText(s.For) + ": "
		}
		ans := make([]string, len(s.Answer))
		for j, a := range s.Answer {
			ans[j] = mdCode(a)
		}
		fmt.Fprintf(b, "  - %sasked %s of %s, answer: %s\n", what, mdCode(s.Asked), mdText(s.Of), strings.Join(ans, ", "))
	}
}

// markdownReport writes a discovery report: its findings under a heading
// for each section, and the CDN map as a table. The queries are left to
// the JSON export; a report can hold many hundreds.
func markdownReport(b *strings.Builder, res *engine.Result) {
	var rows []SubdomainRow
	var head *engine.Finding
	var body []engine.Finding
	bySection := map[string][]engine.Finding{}
	for i, f := range res.Findings {
		sec, _ := f.Evidence["section"].(string)
		if sec == "" {
			sec = "Other"
		}
		if sec == SecOverview && head == nil {
			head = &res.Findings[i]
			continue
		}
		bySection[sec] = append(bySection[sec], f)
		// The rows are typed in a fresh result and plain JSON values in one
		// opened from history; reading them through JSON covers both.
		if raw, ok := f.Evidence["rows"]; ok {
			if data, err := json.Marshal(raw); err == nil {
				var r []SubdomainRow
				if json.Unmarshal(data, &r) == nil {
					rows = r
				}
			}
		}
	}
	// Evidence is numbered in the order it is listed at the end.
	order := append(append([]string{}, ReportSections...), "Other")
	number := map[string]int{}
	for _, sec := range order {
		for _, f := range bySection[sec] {
			body = append(body, f)
			number[sec+"\x00"+f.Title] = len(body)
		}
	}
	plain := func(f engine.Finding) string {
		if f.Plain != "" {
			return f.Plain
		}
		return f.Title
	}
	line := func(f engine.Finding) {
		sev := severityLabels[f.Severity]
		if sev == "" {
			sev = "Note"
		}
		sec, _ := f.Evidence["section"].(string)
		if sec == "" {
			sec = "Other"
		}
		fmt.Fprintf(b, "- **%s:** %s (evidence %d)\n", sev, mdText(plain(f)), number[sec+"\x00"+f.Title])
	}

	if head != nil {
		fmt.Fprintf(b, "## In short\n\n%s\n\n", mdText(plain(*head)))
	}
	if head != nil {
		// The groups are typed in a fresh result and plain JSON values in
		// one opened from history; reading them through JSON covers both.
		var o Overview
		if data, err := json.Marshal(head.Evidence["overview"]); err == nil && json.Unmarshal(data, &o) == nil && len(o.Vendors) > 0 {
			b.WriteString("## Every vendor found\n\n")
			for _, g := range o.Vendors {
				fmt.Fprintf(b, "- **%s:** %s\n", mdText(g.Role), mdText(strings.Join(g.Names, ", ")))
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("## Needs attention\n\n")
	problems := 0
	for _, sev := range []string{SevError, SevWarn} {
		for _, f := range body {
			if f.Severity == sev {
				line(f)
				problems++
			}
		}
	}
	if problems == 0 {
		b.WriteString("Nothing found needs attention.\n")
	}
	for _, sec := range order {
		if len(bySection[sec]) == 0 {
			continue
		}
		fmt.Fprintf(b, "\n## %s\n\n", mdText(sec))
		for _, f := range bySection[sec] {
			line(f)
		}
	}
	b.WriteString("\n## Evidence\n\nEvery statement above in technical terms, with each question asked, who answered and the answer in full.\n")
	section := ""
	for i, f := range body {
		sec, _ := f.Evidence["section"].(string)
		if sec == "" {
			sec = "Other"
		}
		if sec != section {
			fmt.Fprintf(b, "\n### %s\n\n", mdText(sec))
			section = sec
		}
		sev := severityLabels[f.Severity]
		if sev == "" {
			sev = "Note"
		}
		fmt.Fprintf(b, "- **%d. %s: %s**", i+1, sev, mdText(f.Title))
		if e := mdText(f.Explanation); e != "" {
			b.WriteString("  \n  " + e)
		}
		b.WriteByte('\n')
		mdSources(b, f)
	}
	b.WriteByte('\n')
	var table [][]string
	for _, r := range rows {
		if r.State != SubResolves {
			continue
		}
		host := r.Service
		if host == "" {
			host = r.Network
		}
		to := append(append([]string{}, r.Alias...), r.Addresses...)
		for i := range to {
			to[i] = mdCode(to[i])
		}
		table = append(table, []string{mdCode(r.Name), mdText(host), strings.Join(to, ", ")})
	}
	if len(table) > 0 {
		b.WriteString("## Live names and where they are hosted\n\n")
		mdTable(b, []string{"Name", "Hosted by", "Points to"}, table)
	}
}
