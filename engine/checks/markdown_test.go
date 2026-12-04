package checks_test

import (
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
)

func TestMarkdownExport(t *testing.T) {
	res := &engine.Result{Feature: "health", Target: "example.com", Started: time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC), DurationMS: 412,
		Findings: []engine.Finding{
			{Severity: "ok", Title: "All 2 nameservers answer", Explanation: "Each one answered for the zone."},
			{Severity: "warn", Title: "www is an alias to a name that does not exist", Explanation: "www.example.com points at gone.example.net."},
		},
		Queries: []engine.Query{
			{Resolver: "Quad9", Server: "9.9.9.9:53", Transport: "udp", Question: "example.com A", Rcode: "NOERROR", RTTMS: 18.2,
				Answers: []engine.Record{{Name: "example.com.", TTL: 300, Type: "A", Data: "192.0.2.1"}, {Name: "example.com.", TTL: 300, Type: "A", Data: "192.0.2.2"}}},
			{Server: "192.0.2.53:53", Transport: "udp", Question: "example.com MX", Error: "no response within 3 seconds"},
		}}
	md := string(checks.Markdown(res))
	for _, want := range []string{
		"# Zone health: example.com\n",
		"Run by dnsview on 4 December 2026 at 03:00:00 UTC, taking 412 ms.",
		"## Findings\n",
		"- **OK: All 2 nameservers answer**  \n  Each one answered for the zone.\n",
		"- **Warning: www is an alias to a name that does not exist**",
		`www\.example.com points at gone.example.net.`,
		"## Queries\n",
		"| Question | Asked | Status | Time | Answers (TTL, type, data) |\n| --- | --- | --- | --- | --- |\n",
		"| `example.com A` | Quad9 `9.9.9.9:53` udp | NOERROR | 18 ms | `300 A 192.0.2.1`, `300 A 192.0.2.2` |\n",
		"| `example.com MX` | `192.0.2.53:53` udp | No answer: no response within 3 seconds |  |  |\n",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
}

// TestMarkdownEscapesRecordContent feeds hostile TXT content through every
// place record text can reach and checks none of it survives as Markdown.
func TestMarkdownEscapesRecordContent(t *testing.T) {
	hostile := []string{
		`<script>alert(1)</script>`,
		`<img src=x onerror=alert(1)>`,
		`[click me](http://evil.example/)`,
		`![x](http://evil.example/pixel.png)`,
		"ends the span ` then **bold** and <b>html</b>",
		"``` two fences ``` and `` more ``",
		"a | b | c |\n| --- | --- |\n| injected | row |",
		"line one\n\n# Injected heading\n\n- injected item",
		"\x1b[31mred\x00 new paragraph",
		`trailing backslash \`,
	}
	for _, h := range hostile {
		res := &engine.Result{Feature: "lookup", Target: "example.com", Started: time.Now(),
			Findings: []engine.Finding{{Severity: "warn", Title: "The record says " + h, Explanation: "Seen in TXT: " + h}},
			Queries: []engine.Query{{Server: "192.0.2.1:53", Transport: "udp", Question: "example.com TXT", Rcode: "NOERROR",
				Answers: []engine.Record{{Name: "example.com.", TTL: 60, Type: "TXT", Data: h}}}}}
		md := string(checks.Markdown(res))
		checkInert(t, h, md)

		bulk := &engine.Result{Feature: "bulk", Target: "1 name", Started: time.Now(), Findings: []engine.Finding{{Severity: "ok", Title: "1 lookup",
			Evidence: map[string]any{"rows": []checks.BulkRow{{Name: "example.com", Type: "TXT", Status: "NOERROR", TTL: 60, Answers: []string{h}, Error: h}}}}}}
		checkInert(t, h, string(checks.Markdown(bulk)))
	}
}

// checkInert strips code spans the way a Markdown parser would and then
// requires that what is left has no unescaped Markdown from the record.
func checkInert(t *testing.T, hostile, md string) {
	t.Helper()
	lines := strings.Split(md, "\n")
	headings, tableRows := 0, 0
	for _, line := range lines {
		if strings.HasPrefix(line, "#") {
			headings++
		}
		if strings.HasPrefix(line, "| ") && !strings.HasPrefix(line, "| ---") {
			tableRows++
			// Every row keeps the column count of its header: an unescaped
			// pipe would add a cell.
			if n := cells(line); n != 5 {
				t.Errorf("%q: table row has %d cells, want 5: %s", hostile, n, line)
			}
		}
		if strings.HasPrefix(strings.TrimSpace(line), "- ") && !strings.HasPrefix(line, "- **") {
			t.Errorf("%q: injected list item: %s", hostile, line)
		}
	}
	if headings != 3 {
		t.Errorf("%q: %d headings, want 3 (title and two sections):\n%s", hostile, headings, md)
	}
	if tableRows != 2 {
		t.Errorf("%q: %d table rows, want 2 (header and one result):\n%s", hostile, tableRows, md)
	}
	if strings.ContainsAny(md, "\x00\x1b ") {
		t.Errorf("%q: control characters survived", hostile)
	}

	// Outside code spans, every Markdown-significant character from the
	// record must be backslash-escaped.
	outside := stripSpans(md)
	for i := 0; i < len(outside); i++ {
		c := outside[i]
		if c == '\\' {
			i++ // skip the escaped character
			continue
		}
		if strings.ContainsRune("<>[]`", rune(c)) {
			t.Errorf("%q: unescaped %q outside a code span:\n%s", hostile, c, md)
			break
		}
	}
}

// cells counts the cells of a table row, ignoring escaped pipes.
func cells(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' {
			i++
			continue
		}
		if line[i] == '|' {
			n++
		}
	}
	return n - 1
}

// stripSpans removes code spans as CommonMark defines them: a run of N
// backticks opens a span that the next run of exactly N backticks closes.
func stripSpans(md string) string {
	var out strings.Builder
	for i := 0; i < len(md); {
		if md[i] == '\\' && i+1 < len(md) {
			out.WriteString(md[i : i+2])
			i += 2
			continue
		}
		if md[i] != '`' {
			out.WriteByte(md[i])
			i++
			continue
		}
		n := 0
		for i+n < len(md) && md[i+n] == '`' {
			n++
		}
		// Find the closing run of exactly n backticks on the same line.
		j := i + n
		closed := -1
		for j < len(md) && md[j] != '\n' {
			if md[j] == '`' {
				m := 0
				for j+m < len(md) && md[j+m] == '`' {
					m++
				}
				if m == n {
					closed = j + m
					break
				}
				j += m
				continue
			}
			j++
		}
		if closed < 0 {
			out.WriteString(md[i : i+n]) // an unclosed run is literal backticks
			i += n
			continue
		}
		i = closed
	}
	return out.String()
}

func TestMarkdownBenchAndBulkTables(t *testing.T) {
	bench := &engine.Result{Feature: "bench", Target: "2 resolvers", Started: time.Now(), Findings: []engine.Finding{{Severity: "ok", Title: "Quad9 is the fastest of 2 resolvers",
		Evidence: map[string]any{"resolvers": []checks.BenchRow{
			{Rank: 1, Name: "Quad9", Server: "9.9.9.9:53", Cached: checks.BenchStats{Median: 8.6, P95: 12}, Uncached: checks.BenchStats{Median: 11, P95: 144}},
			{Rank: 0, Name: "Dead", Server: "192.0.2.9:53", Cached: checks.BenchStats{TimeoutRate: 1}, Problem: "did not answer"},
		}}}}}
	md := string(checks.Markdown(bench))
	for _, want := range []string{
		"# Resolver benchmark: 2 resolvers",
		"| 1 | Quad9 | `9.9.9.9:53` | 8.6 ms | 12 ms | 11 ms | 144 ms | 0% | 0% |  |",
		"| - | Dead | `192.0.2.9:53` |  |  |  |  | 100% | 0% | did not answer |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	if strings.Contains(md, "## Queries") {
		t.Error("a benchmark export should not list queries")
	}
}
