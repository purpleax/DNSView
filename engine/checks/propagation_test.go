package checks_test

import (
	"context"
	"strings"
	"testing"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

const soaLine = "example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. %s 7200 3600 1209600 300"

func propagation(t *testing.T, e *engine.Engine, name, typ string) *engine.Result {
	t.Helper()
	res, err := checks.Propagation(context.Background(), e, checks.PropagationRequest{Name: name, Type: typ}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if res.Feature != "propagation" || len(res.Findings) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	return res
}

// servers returns the per-nameserver rows from the overview finding.
func servers(t *testing.T, res *engine.Result) map[string]map[string]any {
	t.Helper()
	rows, ok := res.Findings[0].Evidence["servers"].([]map[string]any)
	if !ok {
		t.Fatalf("the first finding has no servers: %+v", res.Findings[0])
	}
	out := map[string]map[string]any{}
	for _, r := range rows {
		out[r["nameserver"].(string)] = r
	}
	return out
}

func TestPropagationInSync(t *testing.T) {
	h := testdns.NewHierarchy(t)
	res := propagation(t, treeEngine(h, h.Resolver), "www.example.test", "A")

	if f := res.Findings[0]; f.Severity != checks.SevInfo || f.Title != "www.example.test is in the zone example.test, served by 2 nameservers" {
		t.Errorf("overview: %+v", f)
	}
	rows := servers(t, res)
	for _, ns := range []string{"ns1.example.test", "ns2.example.test"} {
		r := rows[ns]
		if r == nil || r["status"] != "ok" || r["serial"] != "2026120401" || r["in_parent"] != true || r["in_child"] != true ||
			r["answer"] != "A 192.0.2.10" {
			t.Errorf("%s: %v", ns, r)
		}
	}
	for _, want := range []string{
		"All 2 nameservers have the same SOA serial (2026120401)",
		"All 2 nameservers give the same answer for www.example.test A",
		"The parent zone and the zone itself list the same nameservers",
	} {
		if finding(res, checks.SevOK, want) == nil {
			t.Errorf("missing %q in %+v", want, res.Findings)
		}
	}
	for _, f := range res.Findings {
		if f.Severity == checks.SevWarn || f.Severity == checks.SevError {
			t.Errorf("unexpected problem: %+v", f)
		}
	}
	// Each nameserver was asked the three questions, with recursion off.
	for _, s := range []*testdns.Server{h.NS1, h.NS2} {
		got := strings.Join(s.Seen(), "; ")
		for _, q := range []string{"example.test. SOA udp", "example.test. NS udp", "www.example.test. A udp"} {
			if !strings.Contains(got, q) {
				t.Errorf("nameserver was not asked %q: %s", q, got)
			}
		}
	}
	for _, q := range append(tagged(res, checks.TagSOA), tagged(res, checks.TagAnswer)...) {
		for _, f := range q.Flags {
			if f == "rd" {
				t.Errorf("%s was asked with recursion on", q.Resolver)
			}
		}
	}
}

func TestPropagationFlagsDifferentSerials(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.NS2.Set("example.test", strings.Replace(soaLine, "%s", "2026120302", 1))
	res := propagation(t, treeEngine(h, h.Resolver), "example.test", "A")

	f := finding(res, checks.SevWarn, "The nameservers have different SOA serials")
	if f == nil {
		t.Fatalf("no serial finding: %+v", res.Findings)
	}
	if !strings.Contains(f.Explanation, "2026120302 on ns2.example.test") || !strings.Contains(f.Explanation, "2026120401 on ns1.example.test") {
		t.Errorf("explanation: %s", f.Explanation)
	}
	serials := f.Evidence["serials"].(map[string][]string)
	if len(serials) != 2 || serials["2026120302"][0] != "ns2.example.test" {
		t.Errorf("evidence: %v", serials)
	}
	// The sources are each nameserver's own SOA record, as it answered.
	var from []engine.Source
	viaJSON(t, f.Evidence["sources"], &from)
	if len(from) != 2 || from[0].For != "ns1.example.test" || from[0].Asked != "example.test SOA" || !strings.Contains(from[0].Answer[0], " SOA ") ||
		!strings.Contains(from[0].Answer[0], "2026120401") || !strings.Contains(from[1].Answer[0], "2026120302") || !strings.Contains(from[1].Of, "ns2.example.test") {
		t.Errorf("sources: %+v", from)
	}
	// The first finding says where the list of nameservers came from.
	viaJSON(t, res.Findings[0].Evidence["sources"], &from)
	if len(from) != 3 || !strings.Contains(from[0].For, "delegation of example.test") || !strings.Contains(strings.Join(from[0].Answer, "\n"), " NS ns1.example.test.") {
		t.Errorf("zone sources: %+v", from)
	}
	if rows := servers(t, res); rows["ns1.example.test"]["serial"] != "2026120401" || rows["ns2.example.test"]["serial"] != "2026120302" {
		t.Errorf("rows: %v", rows)
	}
	// The record itself is still the same on both.
	if finding(res, checks.SevOK, "give the same answer for example.test A") == nil {
		t.Errorf("findings: %+v", res.Findings)
	}
}

func TestPropagationFlagsDifferentAnswers(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.NS2.Set("example.test", "example.test. 300 IN A 192.0.2.99")
	res := propagation(t, treeEngine(h, h.Resolver), "example.test", "A")
	f := finding(res, checks.SevWarn, "The nameservers give different answers for example.test A")
	if f == nil {
		t.Fatalf("findings: %+v", res.Findings)
	}
	answers := f.Evidence["answers"].(map[string]any)
	if len(answers) != 2 || answers["A 192.0.2.99"].([]string)[0] != "ns2.example.test" {
		t.Errorf("evidence: %v", answers)
	}
	// Different TTLs alone are not a difference.
	h.NS2.Set("example.test", "example.test. 60 IN A 192.0.2.10")
	res = propagation(t, treeEngine(h, h.Resolver), "example.test", "A")
	if finding(res, checks.SevOK, "give the same answer") == nil {
		t.Errorf("ttl only: %+v", res.Findings)
	}
}

func TestPropagationFlagsParentChildMismatch(t *testing.T) {
	h := testdns.NewHierarchy(t)
	// The zone names ns1 and ns3; the parent still delegates to ns1 and ns2.
	ns3 := testdns.Start(t)
	h.Map("198.51.100.13", ns3)
	h.Resolver.Set("ns3.example.test", "ns3.example.test. 300 IN A 198.51.100.13")
	for _, s := range []*testdns.Server{h.NS1, h.NS2, ns3} {
		s.Set("example.test", "example.test. 300 IN NS ns1.example.test.", "example.test. 300 IN NS ns3.example.test.")
	}
	res := propagation(t, treeEngine(h, h.Resolver), "example.test", "A")

	f := finding(res, checks.SevWarn, "The parent zone and the zone itself list different nameservers")
	if f == nil {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if got := f.Evidence["only_in_parent"].([]string); len(got) != 1 || got[0] != "ns2.example.test" {
		t.Errorf("only_in_parent: %v", got)
	}
	if got := f.Evidence["only_in_zone"].([]string); len(got) != 1 || got[0] != "ns3.example.test" {
		t.Errorf("only_in_zone: %v", got)
	}
	if !strings.Contains(f.Explanation, "ns2.example.test is listed only at the parent") || !strings.Contains(f.Explanation, "ns3.example.test is listed only in the zone") {
		t.Errorf("explanation: %s", f.Explanation)
	}
	// The nameserver only the zone lists was found and asked too.
	rows := servers(t, res)
	if r := rows["ns3.example.test"]; r == nil || r["in_parent"] != false || r["in_child"] != true || r["status"] != "ok" {
		t.Errorf("ns3: %v", r)
	}
	if r := rows["ns2.example.test"]; r["in_parent"] != true || r["in_child"] != false {
		t.Errorf("ns2: %v", r)
	}
	if len(ns3.Seen()) != 3 {
		t.Errorf("ns3 saw %v", ns3.Seen())
	}
}

func TestPropagationUnreachableNameservers(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.Map(testdns.NS2IP, &testdns.Server{Addr: testdns.Silent(t)})
	e := treeEngine(h, h.Resolver)
	res := propagation(t, e, "example.test", "A")
	f := finding(res, checks.SevWarn, "1 of 2 nameservers did not answer for the zone")
	if f == nil || !strings.Contains(f.Evidence["errors"].(map[string]any)["ns2.example.test"].(string), "no response from 198.51.100.12:53") {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if finding(res, checks.SevInfo, "Only one nameserver answered") == nil {
		t.Errorf("findings: %+v", res.Findings)
	}
	if r := servers(t, res)["ns2.example.test"]; r["status"] != "failed" || r["why"] == "" {
		t.Errorf("ns2 row: %v", r)
	}

	// A server that answers without holding the zone is no better.
	h.Map(testdns.NS2IP, h.TLD)
	res = propagation(t, e, "example.test", "A")
	if f := finding(res, checks.SevWarn, "1 of 2 nameservers did not answer for the zone"); f == nil ||
		!strings.Contains(f.Evidence["errors"].(map[string]any)["ns2.example.test"].(string), "authoritative flag") {
		t.Errorf("lame: %+v", res.Findings)
	}

	h.NS1.SetRcode(5)
	h.Map(testdns.NS2IP, h.NS2)
	h.NS2.SetRcode(5)
	res = propagation(t, e, "example.test", "A")
	if finding(res, checks.SevError, "Could not find the nameservers for example.test") == nil {
		t.Errorf("all refusing: %+v", res.Findings)
	}
}

func TestPropagationOfZoneRecordsAndValidation(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	// Asking for the SOA itself does not send the same question twice.
	res := propagation(t, e, "example.test", "SOA")
	if n := len(tagged(res, checks.TagSOA)); n != 2 || len(tagged(res, checks.TagAnswer)) != 2 {
		t.Errorf("SOA: %v", tags(res))
	}
	count := 0
	for _, s := range h.NS1.Seen() {
		if s == "example.test. SOA udp" {
			count++
		}
	}
	if count != 2 { // one on the way down, one for the comparison
		t.Errorf("ns1 saw the SOA question %d times: %v", count, h.NS1.Seen())
	}
	if finding(res, checks.SevOK, "give the same answer for example.test SOA") == nil {
		t.Errorf("findings: %+v", res.Findings)
	}

	var seen int
	if _, err := checks.Propagation(context.Background(), e, checks.PropagationRequest{Name: "example.test"}, func(engine.Query) { seen++ }); err != nil || seen == 0 {
		t.Errorf("emit: %d, %v", seen, err)
	}
	before := len(h.Resolver.Seen())
	for _, bad := range []checks.PropagationRequest{{Name: "bad name"}, {Name: ""}, {Name: "example.test", Type: "AXFR"}} {
		if _, err := checks.Propagation(context.Background(), e, bad, nil); err == nil {
			t.Errorf("%+v: expected an error", bad)
		}
	}
	if len(h.Resolver.Seen()) != before {
		t.Error("an invalid request sent a query")
	}
}
