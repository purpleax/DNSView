package checks_test

import (
	"context"
	"strings"
	"testing"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

func health(t *testing.T, e *engine.Engine, name string) *engine.Result {
	t.Helper()
	res, err := checks.Health(context.Background(), e, checks.HealthRequest{Name: name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "health" || len(res.Findings) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	requireSourced(t, res)
	return res
}

func both(h *testdns.Hierarchy, name string, lines ...string) {
	h.NS1.Set(name, lines...)
	h.NS2.Set(name, lines...)
}

func problems(res *engine.Result) []string {
	var out []string
	for _, f := range res.Findings {
		if f.Severity == checks.SevWarn || f.Severity == checks.SevError {
			out = append(out, f.Severity+": "+f.Title)
		}
	}
	return out
}

func TestHealthOfAHealthyZone(t *testing.T) {
	h := testdns.NewHierarchy(t)
	res := health(t, treeEngine(h, h.Resolver), "example.test")
	if p := problems(res); len(p) != 0 {
		t.Fatalf("a healthy zone has problems: %v", p)
	}
	for _, want := range []string{
		"example.test has 2 nameservers",
		"Every nameserver answers over UDP",
		"Every nameserver that answers also answers over TCP",
		"The nameservers agree on the SOA serial (2026120401)",
		"The SOA values are in the usual ranges",
		"No dangling aliases found",
		"CAA records limit who may issue certificates",
	} {
		if finding(res, checks.SevOK, want) == nil {
			t.Errorf("missing %q in %+v", want, res.Findings)
		}
	}
	rows := res.Findings[0].Evidence["servers"].([]map[string]any)
	if len(rows) != 2 || rows[0]["udp"] != "ok" || rows[0]["tcp"] != "ok" || rows[0]["serial"] != "2026120401" {
		t.Errorf("rows: %v", rows)
	}
	// Both transports were really used against each nameserver.
	for _, s := range []*testdns.Server{h.NS1, h.NS2} {
		seen := strings.Join(s.Seen(), "; ")
		if !strings.Contains(seen, "example.test. SOA udp") || !strings.Contains(seen, "example.test. SOA tcp") {
			t.Errorf("nameserver saw: %s", seen)
		}
	}
	if f := finding(res, checks.SevOK, "No dangling aliases"); !strings.Contains(f.Explanation, "example.test and www.example.test") {
		t.Errorf("checked: %s", f.Explanation)
	}
}

func TestHealthFlagsDanglingCNAME(t *testing.T) {
	h := testdns.NewHierarchy(t)
	both(h, "www.example.test", "www.example.test. 300 IN CNAME old-site.hosting.test.")
	both(h, "shop.example.test", "shop.example.test. 300 IN CNAME gone.cloud.test.")
	e := treeEngine(h, h.Resolver)

	// www is checked whatever name was entered.
	res := health(t, e, "example.test")
	f := finding(res, checks.SevError, "www.example.test is a dangling alias: it points at old-site.hosting.test, which does not exist")
	if f == nil {
		t.Fatalf("no dangling finding: %v", problems(res))
	}
	if !strings.Contains(f.Explanation, "takeover") || f.Evidence["cname"] != "old-site.hosting.test" {
		t.Errorf("finding: %+v", f)
	}
	// The finding shows the alias as the zone's nameserver gave it, and
	// the system resolver saying its target does not exist.
	requireSourced(t, res)
	src := findingSources(t, *f)
	if len(src) != 2 || src[0].Asked != "www.example.test CNAME" || src[0].Answer[0] != "www.example.test. 300 CNAME old-site.hosting.test." ||
		src[1].For != "old-site.hosting.test" || !strings.HasPrefix(src[1].Of, "System resolver") || src[1].Answer[0] != "NXDOMAIN" {
		t.Errorf("sources: %+v", src)
	}
	// So is the name entered.
	res = health(t, e, "shop.example.test")
	if finding(res, checks.SevError, "shop.example.test is a dangling alias: it points at gone.cloud.test") == nil ||
		finding(res, checks.SevError, "www.example.test is a dangling alias") == nil {
		t.Errorf("entered name: %v", problems(res))
	}
	// An alias whose target exists is not flagged.
	h.Resolver.Set("old-site.hosting.test", "old-site.hosting.test. 300 IN A 192.0.2.80")
	h.Resolver.Set("gone.cloud.test", "gone.cloud.test. 300 IN AAAA 2001:db8::80")
	res = health(t, e, "shop.example.test")
	if p := problems(res); len(p) != 0 {
		t.Errorf("live targets flagged: %v", p)
	}
}

func TestHealthFlagsApexCNAME(t *testing.T) {
	h := testdns.NewHierarchy(t)
	both(h, "example.test", "example.test. 300 IN CNAME site.hosting.test.")
	res := health(t, treeEngine(h, h.Resolver), "example.test")
	f := finding(res, checks.SevError, "example.test has a CNAME record at the top of the zone")
	if f == nil || f.Evidence["cname"] != "site.hosting.test" || !strings.Contains(f.Explanation, "alias for site.hosting.test") {
		t.Fatalf("findings: %v\n%+v", problems(res), f)
	}
}

func TestHealthFlagsBadTargets(t *testing.T) {
	h := testdns.NewHierarchy(t)
	both(h, "example.test", "example.test. 300 IN MX 10 mx1.example.test.", "example.test. 300 IN MX 20 backup.gone.test.")
	h.Resolver.Set("mx1.example.test", "mx1.example.test. 300 IN CNAME mx.provider.test.")
	h.Resolver.Set("mx.provider.test", "mx.provider.test. 300 IN A 192.0.2.26")
	both(h, "_sip._tcp.example.test", "_sip._tcp.example.test. 300 IN SRV 10 5 5060 sip.gone.test.")
	e := treeEngine(h, h.Resolver)
	res := health(t, e, "example.test")
	if finding(res, checks.SevWarn, "The MX record points at mx1.example.test, which is an alias (CNAME)") == nil {
		t.Errorf("MX at CNAME: %v", problems(res))
	}
	if finding(res, checks.SevError, "The MX record points at backup.gone.test, which does not exist") == nil {
		t.Errorf("MX nowhere: %v", problems(res))
	}
	res = health(t, e, "_sip._tcp.example.test")
	if finding(res, checks.SevError, "The SRV record at _sip._tcp.example.test points at sip.gone.test, which does not exist") == nil {
		t.Errorf("SRV: %v", problems(res))
	}
}

func TestHealthNameserverProblems(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.NS2.SetRefuseTCP(true)
	h.NS2.Set("example.test", "example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 2026120302 7200 3600 1209600 300")
	e := treeEngine(h, h.Resolver)
	res := health(t, e, "example.test")
	if f := finding(res, checks.SevWarn, "ns2.example.test does not answer over TCP"); f == nil || !strings.Contains(f.Explanation, "53/TCP") {
		t.Errorf("tcp: %v", problems(res))
	}
	if finding(res, checks.SevWarn, "The nameservers have different SOA serials") == nil {
		t.Errorf("serials: %v", problems(res))
	}
	rows := res.Findings[0].Evidence["servers"].([]map[string]any)
	if rows[1]["tcp"] != "failed" || rows[1]["udp"] != "ok" || rows[0]["tcp"] != "ok" {
		t.Errorf("rows: %v", rows)
	}

	// One that does not answer at all.
	h.Map(testdns.NS2IP, &testdns.Server{Addr: testdns.Silent(t)})
	res = health(t, e, "example.test")
	if finding(res, checks.SevWarn, "1 of 2 nameservers did not answer for the zone") == nil {
		t.Errorf("udp: %v", problems(res))
	}
	if finding(res, checks.SevWarn, "does not answer over TCP") != nil {
		t.Errorf("a silent server should be reported once, not also for TCP: %v", problems(res))
	}

	// A zone delegated to a single nameserver.
	one := testdns.NewHierarchy(t)
	one.TLD.Delegate("example.test.", "example.test. 300 IN NS ns1.example.test.", "ns1.example.test. 300 IN A "+testdns.NS1IP)
	both(one, "example.test", "example.test. 300 IN NS ns1.example.test.")
	res = health(t, treeEngine(one, one.Resolver), "example.test")
	if f := finding(res, checks.SevWarn, "example.test has only one nameserver"); f == nil {
		t.Errorf("single: %v", problems(res))
	}

	// None answering: an error, and the record checks are skipped.
	h.NS1.SetRcode(5)
	res = health(t, e, "example.test")
	if finding(res, checks.SevError, "Could not find the nameservers for example.test") == nil {
		t.Errorf("none: %+v", res.Findings)
	}
}

func TestHealthSOAValues(t *testing.T) {
	h := testdns.NewHierarchy(t)
	both(h, "example.test", "example.test. 300 IN SOA ns1.example.test. hostmaster. 0 3600 7200 86400 604800")
	res := health(t, treeEngine(h, h.Resolver), "example.test")
	f := finding(res, checks.SevWarn, "5 values in the SOA record need attention")
	if f == nil {
		t.Fatalf("soa: %v", problems(res))
	}
	for _, want := range []string{"Retry (7200 s) is not shorter than refresh (3600 s)", "Expire is 1 day", "negative-answer TTL is 7 days", "contact field", "serial is 0"} {
		if !strings.Contains(f.Explanation, want) {
			t.Errorf("missing %q in: %s", want, f.Explanation)
		}
	}
	if f.Evidence["expire_s"] != int64(86400) || f.Evidence["primary"] != "ns1.example.test" {
		t.Errorf("evidence: %v", f.Evidence)
	}
}

func TestHealthWildcardAndCAA(t *testing.T) {
	h := testdns.NewHierarchy(t)
	both(h, "*.example.test", "*.example.test. 300 IN A 192.0.2.50")
	res := health(t, treeEngine(h, h.Resolver), "example.test")
	f := finding(res, checks.SevInfo, "example.test has a wildcard record")
	if f == nil || !strings.Contains(f.Explanation, "A 192.0.2.50") || !strings.HasPrefix(f.Evidence["asked"].(string), "dnsview-probe-") {
		t.Errorf("wildcard: %+v", res.Findings)
	}
	// Without a wildcard nothing is said.
	plain := testdns.NewHierarchy(t)
	if finding(health(t, treeEngine(plain, plain.Resolver), "example.test"), checks.SevInfo, "wildcard") != nil {
		t.Error("wildcard reported on a zone without one")
	}
}

func TestHealthMissingCAAAndValidation(t *testing.T) {
	h := testdns.NewHierarchy(t)
	// A subdomain with no CAA of its own is judged by the zone's.
	h.NS1.Set("example.test", "example.test. 300 IN CAA 0 issue \"letsencrypt.org\"")
	e := treeEngine(h, h.Resolver)
	if finding(health(t, e, "www.example.test"), checks.SevOK, "CAA records limit") == nil {
		t.Error("zone CAA not found from a subdomain")
	}
	none := testdns.StartZone(t,
		"nocaa.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 5 7200 3600 1209600 300",
		"nocaa.test. 300 IN NS ns1.example.test.",
		"nocaa.test. 300 IN A 192.0.2.60",
	)
	h.Map("198.51.100.20", none)
	h.TLD.Delegate("nocaa.test.", "nocaa.test. 300 IN NS ns9.nocaa.test.", "ns9.nocaa.test. 300 IN A 198.51.100.20")
	h.Resolver.Set("ns9.nocaa.test", "ns9.nocaa.test. 300 IN A 198.51.100.20")
	h.Resolver.Set("ns1.example.test", "ns1.example.test. 300 IN A "+testdns.NS1IP)
	res := health(t, e, "nocaa.test")
	if f := finding(res, checks.SevInfo, "There is no CAA record"); f == nil || !strings.Contains(f.Explanation, "any certificate authority") {
		t.Errorf("caa: %+v", res.Findings)
	}

	before := len(h.Resolver.Seen())
	for _, bad := range []string{"bad name", ""} {
		if _, err := checks.Health(context.Background(), e, checks.HealthRequest{Name: bad}, nil); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
	if len(h.Resolver.Seen()) != before {
		t.Error("an invalid request sent a query")
	}
}
