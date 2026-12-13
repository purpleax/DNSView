package api_test

import (
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/store"
)

type dashboardResponse struct {
	Name     string `json:"name"`
	Sections map[string]struct {
		ID                        int64
		Headline, Detail, Feature string
		Incomplete                bool
	}
	Watch *store.Change
}

func TestDashboardLocalEvidence(t *testing.T) {
	h := start(t)
	now := time.Now().UTC()
	save := func(feature, target string, age time.Duration, fs ...engine.Finding) int64 {
		t.Helper()
		id, err := h.db.AddHistory(&engine.Result{Feature: feature, Target: target, Started: now.Add(-age), Findings: fs})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	path := "/api/dashboard?name=EXAMPLE.com."
	load := func() dashboardResponse {
		t.Helper()
		var v dashboardResponse
		if h.get(t, path, &v) != 200 || v.Name != "example.com" {
			t.Fatal(v)
		}
		return v
	}
	if h.get(t, "/api/dashboard?name=127.0.0.1", nil) != 400 || len(load().Sections) != 0 {
		t.Fatal("invalid or empty dashboard")
	}
	// The new report omits registration and the website. Preserve the
	// timestamp and ID of the last actual observation in each section.
	reg := save("registration", "example.com", 5*time.Hour, engine.Finding{Evidence: map[string]any{"registration": map[string]any{"registrar": "Test registrar", "domain": "example.com", "expires": now}}})
	web := save("web", "https://example.com/path", 3*time.Hour,
		engine.Finding{Title: "wrong host", Evidence: map[string]any{"host": "other.test", "cert": map[string]any{"issuer": "Other CA", "not_after": now}}},
		engine.Finding{Title: "right host", Evidence: map[string]any{"host": "example.com", "cert": map[string]any{"issuer": "Right CA", "not_after": now}}})
	report := save("report", "example.com", time.Hour,
		engine.Finding{Title: "Email failure", Coverage: &engine.Coverage{Requested: 2, Answered: 1}, Evidence: map[string]any{"section": checks.SecEmail, "about": "example.com"}},
		engine.Finding{Title: "DNS details", Evidence: map[string]any{"section": checks.SecDNS, "about": "example.com"}},
		engine.Finding{Title: "Providers", Evidence: map[string]any{"section": checks.SecVendors, "about": "example.com", "vendors": []map[string]string{{"service": "Test DNS"}}}})
	save("email", "example.com", 4*time.Hour)
	save("email", "other.example.com", 0)
	snap := save("snapshot", "example.com", time.Hour, engine.Finding{Code: "snapshot.comparison.partial", Title: "Nothing changed", Coverage: &engine.Coverage{Requested: 8, Answered: 5}})
	save("snapshot", "example.com", 0, engine.Finding{Code: "snapshot.capture.complete"})
	w, err := h.db.AddWatch("EXAMPLE.COM.", "A", "system")
	if err != nil {
		t.Fatal(err)
	}
	for i, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if _, err := h.db.RecordCheck(w.ID, store.State{Status: "NOERROR", Values: []string{ip}}, now.Add(time.Duration(i-1)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	v := load()
	for key, id := range map[string]int64{"dns": report, "email": report, "providers": report, "snapshot": snap, "registration": reg, "certificate": web} {
		if v.Sections[key].ID != id {
			t.Errorf("%s: %+v", key, v.Sections[key])
		}
	}
	if !v.Sections["email"].Incomplete || v.Sections["dns"].Incomplete || !v.Sections["snapshot"].Incomplete || strings.Contains(v.Sections["snapshot"].Headline, "Nothing") || v.Sections["providers"].Detail != "Test DNS" || !strings.Contains(v.Sections["certificate"].Detail, "Right CA") || !strings.Contains(v.Sections["registration"].Detail, "Test registrar") {
		t.Fatalf("summaries: %+v", v.Sections)
	}
	if v.Watch == nil || v.Watch.Seen || v.Watch.After[0] != "192.0.2.2" {
		t.Fatalf("watch: %+v", v.Watch)
	}
	newID := save("web", "https://example.com", 0, engine.Finding{Title: "Redirect", Evidence: map[string]any{"host": "redirect.test", "cert": map[string]any{"issuer": "Other CA"}}})
	if c := load().Sections["certificate"]; c.ID != newID || !c.Incomplete || strings.Contains(c.Detail, "Other CA") {
		t.Fatal(c)
	}
	if _, err := h.db.ClearHistory(); err != nil {
		t.Fatal(err)
	}
	if cleared := load(); len(cleared.Sections) != 0 || cleared.Watch == nil || cleared.Watch.Seen {
		t.Fatal(cleared)
	}
	if len(h.dns.Seen()) > 0 || len(h.eng.Log().Entries()) > 0 {
		t.Fatal("dashboard issued network requests")
	}
}
