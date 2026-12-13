package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnsview/engine"
	"dnsview/internal/testdns"
	"dnsview/store"
)

// ownDB gives one test its own database.
func ownDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsview.db")
	t.Setenv(store.EnvPath, path)
	return path
}

func TestWatchCommand(t *testing.T) {
	ownDB(t)
	srv := testdns.Start(t)
	opts := engine.Options{SystemServers: []string{srv.Addr}, Timeout: 300 * time.Millisecond, Retries: -1}
	w := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := watchCmd(args, &out, &errb, opts)
		return code, out.String(), errb.String()
	}

	if code, out, _ := w(); code != 0 || !strings.Contains(out, "The watch list is empty") {
		t.Fatalf("empty list: %d %q", code, out)
	}
	if code, out, errb := w("add", "example.test"); code != 0 || out != "Watching example.test A via system (ID 1).\n" {
		t.Fatalf("add: %d %q %q", code, out, errb)
	}
	if code, out, errb := w("add", "example.test", "-t", "MX", "-r", "quad9"); code != 0 || !strings.Contains(out, "example.test MX via quad9 (ID 2)") {
		t.Fatalf("add with flags: %d %q %q", code, out, errb)
	}
	w("remove", "2") // keep the test on loopback: quad9 is a real resolver
	if got := srv.Seen(); len(got) != 0 {
		t.Errorf("adding and removing sent queries: %v", got)
	}
	for _, bad := range [][]string{
		{"add"}, {"add", "bad name!"}, {"add", "example.test", "-t", "NOPE"}, {"add", "example.test", "-r", "nobody"},
		{"add", "example.test"}, {"remove", "x"}, {"check", "0"}, {"explode"}, {"list", "extra"}, {"--nope"},
	} {
		if code, _, errb := w(bad...); code != 2 || errb == "" {
			t.Errorf("%v: code %d stderr %q", bad, code, errb)
		}
	}
	if code, _, errb := w("remove", "99"); code != 1 || !strings.Contains(errb, "no watched name with that ID") {
		t.Errorf("remove unknown: %d %q", code, errb)
	}

	code, out, _ := w("check")
	if code != 0 || !strings.Contains(out, "example.test A: 192.0.2.10") || !strings.Contains(out, "Checked 1 name; 0 changes.") {
		t.Fatalf("first check: %d\n%s", code, out)
	}
	srv.Set("example.test", "example.test. 300 IN A 203.0.113.7")
	code, out, _ = w("check", "1")
	for _, want := range []string{"example.test A: 203.0.113.7", "Checked 1 name; 1 change.", "example.test A via system", "before: 192.0.2.10", "after:  203.0.113.7"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("check after the change (code %d) lacks %q:\n%s", code, want, out)
		}
	}
	if code, out, _ := w("log"); code != 0 || !strings.Contains(out, "before: 192.0.2.10") {
		t.Errorf("log: %d\n%s", code, out)
	}
	if code, out, _ := w("list"); code != 0 || !strings.Contains(out, "203.0.113.7") || !strings.Contains(out, "only while the dnsview app is open") {
		t.Errorf("list: %d\n%s", code, out)
	}
	var js struct {
		Entries []store.Watch  `json:"entries"`
		Changes []store.Change `json:"changes"`
	}
	if code, out, _ := w("--json"); code != 0 || json.Unmarshal([]byte(out), &js) != nil || len(js.Entries) != 1 || len(js.Changes) != 1 {
		t.Errorf("list --json: %d\n%s", code, out)
	}
	// A check that gets no usable answer exits 1 and logs no change.
	srv.SetRcode(2)
	if code, out, _ := w("check"); code != 1 || !strings.Contains(out, "check failed") || !strings.Contains(out, "0 changes") {
		t.Errorf("failed check: %d\n%s", code, out)
	}
}

func TestHistoryCommand(t *testing.T) {
	path := ownDB(t)
	if code, out, _ := cli("history"); code != 0 || !strings.Contains(out, "History is empty") {
		t.Fatalf("empty: %d %q", code, out)
	}
	// Runs made in the terminal are not saved.
	srv := testdns.Start(t)
	if code, _, errb := cli("example.test", "--server", srv.Addr); code != 0 {
		t.Fatal(code, errb)
	}
	if code, out, _ := cli("history"); code != 0 || !strings.Contains(out, "History is empty") {
		t.Errorf("a terminal lookup was saved: %q", out)
	}

	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	db.AddHistory(&engine.Result{Feature: "lookup", Target: "example.com", Started: started, Findings: []engine.Finding{},
		Queries: []engine.Query{{Server: "192.0.2.1:53", Transport: "udp", Question: "example.com TXT", Rcode: "NOERROR",
			Answers: []engine.Record{{Name: "example.com.", TTL: 60, Type: "TXT", Data: "\"\x1b[2Jhello | <b>\""}}}}})
	db.AddHistory(&engine.Result{Feature: "health", Target: "example.org", Started: started,
		Findings: []engine.Finding{{Severity: "warn", Title: "Apex CNAME", Explanation: "The zone apex is an alias."}}, Queries: []engine.Query{}})
	db.Close()

	code, out, _ := cli("history")
	if code != 0 || !strings.Contains(out, "ID  WHEN") || strings.Index(out, "example.org") > strings.Index(out, "example.com") || !strings.Contains(out, "Apex CNAME") {
		t.Errorf("list: %d\n%s", code, out)
	}
	if code, out, _ := cli("history", "example.org"); code != 0 || strings.Contains(out, "example.com") || !strings.Contains(out, "example.org") {
		t.Errorf("search: %d\n%s", code, out)
	}
	if code, out, _ := cli("history", "--feature", "lookup", "--limit", "5"); code != 0 || strings.Contains(out, "example.org") || !strings.Contains(out, "example.com") {
		t.Errorf("feature filter: %d\n%s", code, out)
	}
	if code, out, _ := cli("history", "zzz"); code != 0 || !strings.Contains(out, "No saved runs match") {
		t.Errorf("no match: %d %q", code, out)
	}
	code, out, _ = cli("history", "show", "1")
	if code != 0 || !strings.Contains(out, "# Lookup: example.com") || strings.Contains(out, "\x1b") || !strings.Contains(out, `hello \| <b>`) {
		t.Errorf("show: %d\n%q", code, out)
	}
	var res engine.Result
	if code, out, _ := cli("history", "show", "2", "--json"); code != 0 || json.Unmarshal([]byte(out), &res) != nil || res.Findings[0].Title != "Apex CNAME" {
		t.Errorf("show --json: %d\n%s", code, out)
	}
	if code, _, errb := cli("history", "show", "99"); code != 1 || !strings.Contains(errb, "no saved run 99") {
		t.Errorf("show unknown: %d %q", code, errb)
	}
	for _, bad := range [][]string{{"history", "show"}, {"history", "show", "x"}, {"history", "--limit", "0"}, {"history", "--nope"}} {
		if code, _, errb := cli(bad...); code != 2 || errb == "" {
			t.Errorf("%v: code %d stderr %q", bad, code, errb)
		}
	}
	// Clearing needs --yes.
	if code, _, errb := cli("history", "clear"); code != 2 || !strings.Contains(errb, "all 2 saved runs") {
		t.Errorf("clear without --yes: %d %q", code, errb)
	}
	if code, out, _ := cli("history", "clear", "--yes"); code != 0 || out != "Removed 2 saved runs.\n" {
		t.Errorf("clear: %d %q", code, out)
	}
}

func TestMarkdownFlag(t *testing.T) {
	srv := testdns.Start(t)
	code, out, errb := cli("ctl.example.test", "-t", "TXT", "--server", srv.Addr, "--md")
	if code != 0 || errb != "" {
		t.Fatalf("code %d stderr %q", code, errb)
	}
	for _, want := range []string{"# Lookup: ctl.example.test", "| `ctl.example.test TXT` |", "`300 TXT \"<script>alert(1)</script>\"`"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if code, out, _ := cli("bulk", "example.test", "missing.example.test", "-s", srv.Addr, "--md"); code != 0 ||
		!strings.Contains(out, "# Bulk lookup: 2 names") || !strings.Contains(out, "| `example.test` | A | NOERROR | 300 | `192.0.2.10` |") {
		t.Errorf("bulk --md: %d\n%s", code, out)
	}
	// A failed lookup still exits 1 and still prints the Markdown.
	if code, out, _ := cli("example.test", "--server", testdns.Closed(t), "--md"); code != 1 || !strings.Contains(out, "No answer:") {
		t.Errorf("failed lookup: %d\n%s", code, out)
	}
	for _, bad := range [][]string{{"example.test", "--md", "--json"}, {"bulk", "example.test", "--md", "--csv"}, {"example.test", "--md", "--nope"}} {
		if code, out, errb := cli(bad...); code != 2 || errb == "" || out != "" {
			t.Errorf("%v: code %d stdout %q stderr %q", bad, code, out, errb)
		}
	}
	// Commands that print no result do not take it.
	if code, _, errb := cli("profiles", "--md"); code != 2 || !strings.Contains(errb, "unknown flag") {
		t.Errorf("profiles --md: %d %q", code, errb)
	}
}

func TestDomainsCommand(t *testing.T) {
	ownDB(t)
	call := func(code int, args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if got := run(append([]string{"domains"}, args...), nil, &out, &errb); got != code {
			t.Fatalf("%v: %d %s", args, got, errb.String())
		}
		return out.String()
	}
	call(0, "add", "Example.test.", "--group", "Customer", "--tags", "one,two", "--notes", "contact", "--favourite")
	call(1, "add", "example.test")
	call(0, "edit", "example.test", "--tags=", "--unfavourite")
	var rows []store.Domain
	if err := json.Unmarshal([]byte(call(0, "--json")), &rows); err != nil || len(rows) != 1 || rows[0].Name != "example.test" || rows[0].Favourite || len(rows[0].Tags) > 0 || rows[0].Group != "Customer" || rows[0].Notes != "contact" {
		t.Fatalf("list: %+v %v", rows, err)
	}
	call(2, "remove", "example.test", "--group", "unexpected")
	call(0, "remove", "example.test")
	if got := strings.TrimSpace(call(0, "list", "--json")); got != "[]" {
		t.Errorf("after remove %s", got)
	}
}
