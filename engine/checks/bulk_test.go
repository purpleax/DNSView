package checks_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

func TestBulkTable(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	srv := testdns.Start(t)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}})
	req := checks.BulkRequest{
		Names: []string{"example.test\n# a comment\n\nwww.example.test, nope.example.test\nEXAMPLE.test.\n192.0.2.10"},
		Types: []string{"A", "MX"},
	}
	var streamed int
	res, err := checks.Bulk(context.Background(), e, req, func(engine.Query) { streamed++ })
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	rows := checks.BulkRows(res)
	got := ""
	for _, r := range rows {
		got += fmt.Sprintf("%s %s %s %d %v %v|", r.Name, r.Type, r.Status, r.TTL, r.Answers, r.Alias)
	}
	want := "example.test A NOERROR 300 [192.0.2.10] []|example.test MX NOERROR 300 [10 mail.example.test.] []|" +
		"www.example.test A NOERROR 300 [192.0.2.10] [example.test]|www.example.test MX NOERROR 300 [10 mail.example.test.] [example.test]|" +
		"nope.example.test A NXDOMAIN 0 [] []|nope.example.test MX NXDOMAIN 0 [] []|" +
		"192.0.2.10 PTR NOERROR 300 [example.test.] []|"
	if got != want {
		t.Errorf("rows:\n got %s\nwant %s", got, want)
	}
	if res.Feature != "bulk" || res.Target != "4 names" || len(res.Queries) != 7 || streamed != 7 || len(srv.Seen()) != 7 {
		t.Errorf("target %q, %d queries, %d streamed, server saw %d", res.Target, len(res.Queries), streamed, len(srv.Seen()))
	}
	f := res.Findings[0]
	if f.Severity != checks.SevInfo || f.Title != "7 lookups for 4 names through System" ||
		!strings.Contains(f.Explanation, "5 answered with records, 2 were for names that do not exist") {
		t.Errorf("finding: %+v", f)
	}
	// Each lookup is a source under the finding: question, resolver, answer.
	var from []engine.Source
	viaJSON(t, f.Evidence["sources"], &from)
	if len(from) != 7 || from[0].Asked != "example.test A" || from[0].Answer[0] != "example.test. 300 A 192.0.2.10" ||
		from[4].Asked != "nope.example.test A" || from[4].Answer[0] != "NXDOMAIN" || from[0].Of == "" {
		t.Errorf("sources: %+v", from)
	}

	// The table survives the trip through JSON that the API gives it.
	data, _ := json.Marshal(res)
	var back engine.Result
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if again := checks.BulkRows(&back); len(again) != 7 || again[2].Alias[0] != "example.test" || again[6].Answers[0] != "example.test." || again[0].TTL != 300 {
		t.Errorf("after JSON: %+v", again)
	}
	if string(checks.BulkCSV(&back)) != string(checks.BulkCSV(res)) {
		t.Error("CSV differs after a trip through JSON")
	}
}

func TestBulkResolverAndFailures(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	srv := testdns.Start(t)
	system := testdns.Start(t)
	e := engine.New(engine.Options{SystemServers: []string{system.Addr}, Timeout: 80 * time.Millisecond, Retries: -1})

	// A chosen resolver gets every question; the system resolver gets none.
	res, err := checks.Bulk(context.Background(), e, checks.BulkRequest{Names: []string{"example.test", "big.example.test"}, Types: []string{"TXT"}, Server: srv.Addr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if len(system.Seen()) != 0 || len(srv.Seen()) != 3 { // the big answer is retried over TCP
		t.Errorf("system saw %v, server saw %v", system.Seen(), srv.Seen())
	}
	if rows := checks.BulkRows(res); len(rows[1].Answers) != testdns.BigCount || res.Findings[0].Severity != checks.SevOK {
		t.Errorf("rows: %d answers, finding %+v", len(rows[1].Answers), res.Findings[0])
	}

	// A resolver that does not answer: every row fails, clearly.
	res, err = checks.Bulk(context.Background(), e, checks.BulkRequest{Names: []string{"a.test", "b.test"}, Server: testdns.Silent(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	rows := checks.BulkRows(res)
	if len(rows) != 2 || rows[0].Status != "FAILED" || !strings.Contains(rows[0].Error, "no response") || res.Findings[0].Severity != checks.SevError {
		t.Errorf("failed rows: %+v, finding %+v", rows, res.Findings[0])
	}
	// A refusing name is a warning, not a failure of the run.
	res, _ = checks.Bulk(context.Background(), e, checks.BulkRequest{Names: []string{"example.test", "refused.example.test"}, Server: srv.Addr}, nil)
	if rows := checks.BulkRows(res); rows[1].Status != "REFUSED" || res.Findings[0].Severity != checks.SevWarn {
		t.Errorf("refused: %+v", rows)
	}

	// Stopping a run leaves the unsent rows marked, not missing.
	restore := checks.PaceForTest(nil, 0, 200*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res, _ = checks.Bulk(ctx, e, checks.BulkRequest{Names: []string{"example.test", "www.example.test", "mail.example.test"}, Server: srv.Addr}, nil)
	restore()
	rows = checks.BulkRows(res)
	if len(rows) != 3 || rows[0].Status != "NOERROR" || rows[2].Status != "FAILED" || !strings.Contains(rows[2].Error, "stopped") {
		t.Errorf("stopped run: %+v", rows)
	}
}

// Bulk sends no faster than its rate, however many names there are.
func TestBulkIsRateLimited(t *testing.T) {
	const gap = 25 * time.Millisecond
	defer checks.PaceForTest(nil, 0, gap)()
	srv := testdns.Start(t)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}})
	var names []string
	for i := 0; i < 9; i++ {
		names = append(names, fmt.Sprintf("host%d.example.test", i))
	}
	start := time.Now()
	res, err := checks.Bulk(context.Background(), e, checks.BulkRequest{Names: names}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if took := time.Since(start); took < 8*gap-5*time.Millisecond {
		t.Errorf("9 questions took %v; at one every %v they need at least %v", took, gap, 8*gap)
	}
	if srv.Peak() > 2 {
		t.Errorf("the server had %d questions at once", srv.Peak())
	}
	if len(res.Queries) != 9 {
		t.Errorf("%d queries", len(res.Queries))
	}
	if checks.BulkRate != 20 || checks.MaxBulkNames != 500 {
		t.Errorf("limits changed: %d a second, %d names", checks.BulkRate, checks.MaxBulkNames)
	}
}

func TestBulkValidation(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}})
	many := make([]string, 501)
	for i := range many {
		many[i] = fmt.Sprintf("h%d.example.test", i)
	}
	for want, req := range map[string]checks.BulkRequest{
		"at least one":            {Names: []string{"\n# only a comment\n"}},
		"too many names (501)":    {Names: many},
		"name 2:":                 {Names: []string{"example.test\nbad!name\nother.test"}},
		"too many record types":   {Names: []string{"example.test"}, Types: []string{"A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "PTR"}},
		"zone transfers":          {Names: []string{"example.test"}, Types: []string{"AXFR"}},
		"unknown resolver scheme": {Names: []string{"example.test"}, Server: "ftp://9.9.9.9"},
		"needs one resolver":      {Names: []string{"example.test"}, Profile: &engine.Profile{Name: "Authoritative", Kind: engine.KindAuthoritative}},
	} {
		_, err := checks.Bulk(context.Background(), e, req, nil)
		if err == nil || !strings.Contains(err.Error(), want) || checks.ValidateBulk(req) == nil {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
	if n := len(srv.Seen()); n != 0 {
		t.Errorf("invalid requests sent %d queries", n)
	}
	// Exactly at the limit is fine.
	if err := checks.ValidateBulk(checks.BulkRequest{Names: many[:500]}); err != nil {
		t.Error(err)
	}
}

// Record content cannot break out of its CSV cell or run as a formula.
func TestBulkCSVEscapesRecordContent(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	srv := testdns.Start(t)
	srv.Set("evil.example.test",
		`evil.example.test. 300 IN TXT "=HYPERLINK(\"http://x.test\",\"click\")"`,
		`evil.example.test. 300 IN TXT "a,b" "line\010two"`)
	srv.Set("alias.example.test", "alias.example.test. 300 IN CNAME =cmd.example.test.")
	srv.Set("=cmd.example.test", "=cmd.example.test. 300 IN A 192.0.2.66")
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}})
	res, err := checks.Bulk(context.Background(), e, checks.BulkRequest{Names: []string{"evil.example.test", "ctl.example.test", "alias.example.test"}, Types: []string{"TXT", "A"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	out := string(checks.BulkCSV(res))
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("the export is not valid CSV: %v\n%s", err, out)
	}
	if strings.Join(recs[0], ",") != "name,type,status,ttl,data,alias,error" {
		t.Errorf("header: %v", recs[0])
	}
	seen := map[string]bool{}
	for _, r := range recs[1:] {
		if len(r) != 7 {
			t.Fatalf("a record broke out of its cell: %q", r)
		}
		for _, cell := range r {
			if cell != "" && strings.ContainsAny(cell[:1], "=+-@") {
				t.Errorf("cell %q would run as a formula", cell)
			}
			if strings.ContainsAny(cell, "\n\r\t") {
				t.Errorf("cell %q has a line break or tab", cell)
			}
		}
		seen[r[4]+"|"+r[5]] = true
	}
	for _, want := range []string{
		`"=HYPERLINK(\"http://x.test\",\"click\")"|`, // a TXT record is shown in quotes, so it starts with one
		`"<script>alert(1)</script>"|`,
		"192.0.2.66|'=cmd.example.test",
	} {
		if !seen[want] {
			t.Errorf("missing row %q in:\n%s", want, out)
		}
	}
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@SUM(A1)": "'@SUM(A1)", "  =x": "'  =x",
		"plain": "plain", "a\r\nb\tc": "a  b c", "bell\x07": "bell", "": "", "10 mail.example.test.": "10 mail.example.test.",
	} {
		if got := checks.CSVCell(in); got != want {
			t.Errorf("CSVCell(%q) = %q, want %q", in, got, want)
		}
	}
	if checks.BulkCSV(nil) == nil || checks.BulkRows(&engine.Result{Feature: "lookup"}) != nil {
		t.Error("a result that is not a bulk run should export an empty table")
	}
}
