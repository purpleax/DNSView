package api_test

import (
	"fmt"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/store"
)

func TestCompareSavedReports(t *testing.T) {
	h := start(t)
	now := time.Now()
	save := func(feature, name string) int64 {
		id, err := h.db.AddHistory(&engine.Result{Feature: feature, Target: name, Started: now, Findings: []engine.Finding{
			{Title: "Example", Severity: "ok", Code: "email.mx", Subject: "example.test", Evidence: map[string]any{"section": "Email", "mx": []string{"mail.example.test"}}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := save("report", "Example.test."), save("report", "example.test")
	other, lookup := save("report", "other.test"), save("lookup", "example.test")
	var list struct{ Runs []store.ReportRun }
	if h.get(t, "/api/reports", &list) != 200 || len(list.Runs) != 3 || list.Runs[1].ID != b || list.Runs[2].Target != "example.test" {
		t.Fatalf("list %+v", list)
	}
	for _, tc := range []struct {
		before, after int64
		status        int
	}{{a, b, 200}, {b, a, 400}, {a, a, 400}, {a, other, 400}, {a, lookup, 400}, {a, 99999, 404}, {0, b, 400}} {
		var data checks.ReportComparison
		path := fmt.Sprintf("/api/reports?before=%d&after=%d", tc.before, tc.after)
		if got := h.get(t, path, &data); got != tc.status {
			t.Fatalf("%s returned %d", path, got)
		}
		if tc.status == 200 && (len(data.Entries) != 1 || data.Entries[0].Status != "unchanged") {
			t.Fatalf("%+v", data)
		}
	}
	if len(h.dns.Seen()) != 0 || len(h.eng.Log().Entries()) != 0 {
		t.Fatal("comparison made an external request")
	}
}

func TestReportFindingIdentities(t *testing.T) {
	w := startWorld(t)
	_, res := w.start(t, "/api/report", `{"name":"example.test","web":true,"owner":true,"registration":true,"subdomains":true}`)
	for _, f := range res.Findings {
		if f.Evidence["overview"] != nil || f.Evidence["raw"] != nil || f.Evidence["section"] == checks.SecAbout {
			continue
		}
		if f.Subject == "" || f.Code == "" {
			t.Errorf("missing identity: %s %v", f.Title, f.Evidence["section"])
		}
	}
}
