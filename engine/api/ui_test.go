//go:build darwin && ui

package api_test

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"dnsview/engine"
)

// TestEmbeddedUI runs the delivered page against a disposable SQLite database
// and local DNS server. No installed application or user history is involved.
func TestEmbeddedUI(t *testing.T) {
	h := start(t)
	_, err := h.db.AddHistory(&engine.Result{Feature: "health", Target: "legacy.test", Started: time.Now(), Queries: []engine.Query{},
		Findings: []engine.Finding{
			{Title: "Legacy finding", Severity: "info", Explanation: "Legacy explanation", Plain: "Plain summary.", Evidence: map[string]any{"sources": []engine.Source{{Asked: "legacy.test A", Of: "Local fixture", Answer: []string{"192.0.2.20"}}}}},
			{Title: "Earlier finding", Severity: "info", Explanation: "No plain text available"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	for _, seed := range []engine.Result{
		{Feature: "lookup", Target: "example.test", Started: time.Now().Add(-time.Hour), Findings: []engine.Finding{}, Queries: []engine.Query{
			{Question: "example.test NS", Rcode: "NOERROR", Answers: []engine.Record{{Name: "example.test.", Type: "NS", Data: "alice.ns.cloudflare.com."}}},
			{Question: "example.test MX", Rcode: "NOERROR", Answers: []engine.Record{{Name: "example.test.", Type: "MX", Data: "10 mail.example.test."}}, Additional: []engine.Record{{Name: "mail.example.test.", Type: "A", Data: "192.0.2.24"}}},
			{Question: "www.example.test A", Rcode: "NOERROR", Answers: []engine.Record{{Name: "www.example.test.", Type: "CNAME", Data: "edge.example.net."}, {Name: "edge.example.net.", Type: "A", Data: "192.0.2.24"}}},
			{Question: "loop.example.test A", Rcode: "NOERROR", Answers: []engine.Record{{Name: "loop.example.test.", Type: "CNAME", Data: "alias.example.net."}, {Name: "alias.example.net.", Type: "CNAME", Data: "loop.example.test."}}},
		}},
		{Feature: "lookup", Target: "retired.example.test", Started: time.Now().Add(-4 * time.Hour), Queries: []engine.Query{
			{Question: "retired.example.test A", Rcode: "NOERROR", Answers: []engine.Record{{Name: "retired.example.test.", Type: "A", Data: "192.0.2.99"}}},
		}},
		{Feature: "report", Target: "example.test", Started: time.Now().Add(-3 * time.Hour), Findings: []engine.Finding{}, Queries: []engine.Query{}},
		{Feature: "subdomains", Target: "example.test", Started: time.Now().Add(-2 * time.Hour), Findings: []engine.Finding{
			{Evidence: map[string]any{"rows": []map[string]string{
				{"name": "isolated.example.test", "state": "skipped"},
				{"name": "failed.example.test", "state": "failed"},
			}}},
		}, Queries: []engine.Query{{Question: "failed.example.test A", Error: "timeout"}}},
		{Feature: "email", Target: "example.test", Started: time.Now().Add(-25 * time.Hour), Findings: []engine.Finding{{Title: "Mail check failed", Severity: "error"}}},
		{Feature: "web", Target: "https://example.test/path", Started: time.Now().Add(-6 * 24 * time.Hour), Findings: []engine.Finding{{Title: "Test certificate", Evidence: map[string]any{"host": "example.test", "cert": map[string]any{"issuer": "Test CA", "not_after": time.Now().Add(24 * time.Hour)}}}}},
		{Feature: "registration", Target: "example.test", Started: time.Now().Add(-8 * 24 * time.Hour), Findings: []engine.Finding{{Title: "Test registration", Evidence: map[string]any{"registration": map[string]any{"domain": "example.test", "expires": time.Now().Add(time.Hour)}}}}},
	} {
		if _, err := h.db.AddHistory(&seed); err != nil {
			t.Fatal(err)
		}
	}
	for i, provider := range []string{"First", "Middle", "Latest"} {
		if _, err := h.db.AddHistory(&engine.Result{Feature: "report", Target: "compare.test", Started: time.Now().Add(time.Duration(i-5) * time.Minute), Findings: []engine.Finding{
			{Code: "hosting.provider", Subject: "compare.test", Title: provider, Severity: "ok", Evidence: map[string]any{"section": "Hosting", "service": provider}},
			{Code: "email.mx", Subject: "compare.test", Title: "Mail", Severity: "ok", Evidence: map[string]any{"section": "Email", "mx": []string{"mail.compare.test"}}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "xcrun", "swift", "../../scripts/ui-smoke.swift", h.base+"/#token="+token, h.dns.Addr)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("WebKit smoke test: %v\n%s", err, out)
	} else {
		t.Logf("%s", out)
	}
}
