package checks

import (
	"dnsview/engine"
	"testing"
)

func TestCompareReports(t *testing.T) {
	finding := func(subject, service, sev string) engine.Finding {
		return engine.Finding{Code: "hosting.provider", Subject: subject, Title: "Same title", Severity: sev, Evidence: map[string]any{"section": SecHosting, "service": service, "identified": true}}
	}
	a := finding("example.test", "One", SevOK)
	b := finding("www.example.test", "Two", SevWarn)
	c := finding("api.example.test", "Three", SevOK)
	old := finding("old.example.test", "Four", SevWarn)
	same := finding("static.example.test", "Five", SevOK)
	same.Evidence["also"] = []any{"B", "A"}
	copy := finding("static.example.test", "Five", SevOK)
	copy.Title = "New wording"
	copy.Evidence["also"] = []any{"A", "B"}
	copy.Evidence["sources"] = []any{"new wording"}
	copy.Evidence["days_left"] = 42
	result := CompareReports(&engine.Result{Findings: []engine.Finding{a, b, old, same}}, &engine.Result{Findings: []engine.Finding{copy, c, finding(b.Subject, "Two", SevOK), finding(a.Subject, "Other", SevOK)}})
	if result.Legacy || len(result.Entries) != 5 {
		t.Fatalf("%+v", result)
	}
	for i, want := range []string{"changed", "resolved", "unverified", "unchanged", "added"} {
		if got := result.Entries[i].Status; got != want {
			t.Errorf("entry %d: %s, want %s", i, got, want)
		}
	}
	if fields := result.Entries[0].Fields; len(fields) != 1 || fields[0] != "service" {
		t.Fatal(fields)
	}
}

func TestReportComparisonGaps(t *testing.T) {
	f := engine.Finding{Subject: "example.test", Code: "email.spf", Severity: SevWarn, Evidence: map[string]any{"section": SecEmail}}
	pass := f
	pass.Severity = SevOK
	partial := pass
	partial.Coverage = &engine.Coverage{Answered: 1, Requested: 2}
	failed := pass
	failed.Evidence = map[string]any{"section": SecEmail, "rows": []any{map[string]any{"state": "failed"}}}
	skipped := pass
	skipped.Evidence = map[string]any{"section": SecEmail, "skipped": true}
	for _, later := range [][]engine.Finding{nil, {partial}, {failed}, {skipped}, {pass, pass}} {
		got := CompareReports(&engine.Result{Findings: []engine.Finding{f}}, &engine.Result{Findings: later})
		if len(got.Entries) == 0 {
			t.Fatal("lost evidence")
		}
		for _, e := range got.Entries {
			if e.Status != "unverified" || e.Reason == "" {
				t.Fatalf("%+v", e)
			}
		}
	}
}

func TestLegacyReportComparison(t *testing.T) {
	f := engine.Finding{Title: "Previous", Severity: SevWarn, Evidence: map[string]any{"section": SecEmail, "found_at": "_dmarc.example.test", "record": "p=none"}}
	old := &engine.Result{Target: "Example.test.", Findings: []engine.Finding{f, {Title: "Unknown", Severity: SevWarn}}}
	now := &engine.Result{Target: "example.test", Findings: []engine.Finding{{Code: "email.dmarc", Subject: "example.test", Severity: SevWarn, Evidence: map[string]any{"section": SecEmail, "found_at": "_dmarc.example.test", "record": "p=reject"}}}}
	got := CompareReports(old, now)
	if !got.Legacy || len(got.Entries) != 2 || got.Entries[0].Status != "changed" || got.Entries[1].Status != "unverified" || old.Findings[0].Code != "" {
		t.Fatalf("%+v", got)
	}
	old.Queries = []engine.Query{{Error: "timeout"}}
	if CompareReports(old, now).Entries[0].Status != "changed" {
		t.Fatal("lost observed configuration change after unrelated legacy timeout")
	}
	now.Findings[0].Severity = SevOK
	if CompareReports(old, now).Entries[0].Status != "unverified" {
		t.Fatal("assumed legacy coverage")
	}
}
