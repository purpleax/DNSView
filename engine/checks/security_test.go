package checks

import (
	"testing"

	"dnsview/engine"
	"dnsview/external"
)

// The security section names what the other checks saw and never calls a
// protection missing.
func TestSecurityFindings(t *testing.T) {
	hop := external.WebHop{URL: "https://www.example.test/", Host: "www.example.test", Addr: "192.0.2.10:443", Status: 200, StatusText: "200 OK", Proto: "HTTP/2.0",
		Headers: map[string][]string{"x-datadome": {"protected"}, "set-cookie": {"aws-waf-token=abc; Path=/"},
			"strict-transport-security": {"max-age=31536000"}, "content-security-policy": {"default-src 'self'; frame-ancestors 'none'"}}}
	web := &engine.Result{Findings: []engine.Finding{{Evidence: map[string]any{"hops": []external.WebHop{hop}}}}}
	edge := &engine.Result{Target: "www.example.test", Findings: []engine.Finding{{Title: "www.example.test is served through Fastly",
		Evidence: map[string]any{"identified": true, "service": "Fastly", "kind": "cdn",
			EvSources: []engine.Source{{Asked: "www.example.test CNAME", Of: "System", Answer: []string{"www.example.test. 300 CNAME x.fastly.net."}}}}}}}
	vend := &engine.Result{Findings: []engine.Finding{{Evidence: map[string]any{"vendors": []Vendor{
		{Service: "Proofpoint", Role: "mail", Records: []string{"example.test. 300 MX 10 mx1.pphosted.com."}},
		{Service: "Wiz", Role: "verified", Records: []string{`example.test. 300 TXT "wiz-domain-verification=abc"`}},
		{Service: "Google", Role: "verified", Records: []string{`example.test. 300 TXT "google-site-verification=abc"`}}}}}}}
	caa := engine.Query{Question: "example.test CAA", Resolver: "System", Rcode: "NOERROR", Answers: []engine.Record{
		{Name: "example.test.", TTL: 300, Class: "IN", Type: "CAA", Data: `0 issue "letsencrypt.org"`},
		{Name: "example.test.", TTL: 300, Class: "IN", Type: "CAA", Data: `0 issuewild "pki.goog; cansignhttpexchanges=yes"`}}}

	rows := map[string]SecurityRow{}
	for _, f := range securityFindings("example.test", true, []*engine.Result{web}, []*engine.Result{edge}, []*engine.Result{vend}, caa, true) {
		if f.Plain == "" || f.Plain == f.Title {
			t.Errorf("%q has no plain wording", f.Title)
		}
		if len(sourcesIn(f)) == 0 {
			t.Errorf("%q has no sources", f.Title)
		}
		row := f.Evidence["security"].(SecurityRow)
		rows[row.Key] = row
	}
	want := map[string][2]string{"bots": {"found", "DataDome"}, "firewall": {"found", "AWS WAF"}, "shield": {"found", "Fastly"}, "mail": {"found", "Proofpoint"},
		"certificates": {"found", "letsencrypt.org"}, "browser": {"partial", "strict-transport-security"}, "other": {"found", "Wiz"}}
	for key, w := range want {
		got := rows[key]
		if got.State != w[0] || len(got.Products) == 0 || got.Products[0] != w[1] {
			t.Errorf("%s = %+v, want %v", key, got, w)
		}
	}
	// frame-ancestors stands in for the older framing header.
	if n := len(rows["browser"].Products); n != 3 {
		t.Errorf("browser protections set = %v", rows["browser"].Products)
	}
	if len(rows["other"].Products) != 1 {
		t.Errorf("a service that is not a security product was listed: %v", rows["other"].Products)
	}

	// With a CDN and nothing else showing, the firewall is "none visible",
	// not missing, and the wording says the CDN's would not show.
	bare := external.WebHop{URL: "https://example.test/", Host: "example.test", Addr: "192.0.2.10:443", Status: 200, StatusText: "200 OK", Proto: "HTTP/2.0", Headers: map[string][]string{}}
	quiet := &engine.Result{Findings: []engine.Finding{{Evidence: map[string]any{"hops": []external.WebHop{bare}}}}}
	for _, f := range securityFindings("example.test", true, []*engine.Result{quiet}, []*engine.Result{edge}, nil, engine.Query{}, false) {
		row := f.Evidence["security"].(SecurityRow)
		switch row.Key {
		case "firewall":
			if row.State != "none" || f.Severity != SevInfo || !contains(f.Plain, "Fastly offers one") {
				t.Errorf("firewall: %+v %q", row, f.Plain)
			}
		case "browser":
			if row.State != "none" || f.Severity != SevWarn {
				t.Errorf("browser: %+v", row)
			}
		case "certificates", "mail":
			t.Errorf("%s was reported without being asked", row.Key)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Every vendor found anywhere in a report is listed, not only the first.
func TestAllVendors(t *testing.T) {
	o := Overview{Website: "Fastly", WebsiteKind: "cdn", Also: []EstateGroup{{Service: "Cloudflare", Kind: "cdn", Names: 11}, {Service: "Google Cloud", Kind: "cloud", Names: 5}}}
	body := []engine.Finding{
		{Evidence: map[string]any{"also": []string{"Amazon Web Services"}}},
		{Evidence: map[string]any{"vendors": []Vendor{{Service: "Amazon Route 53", Role: "dns"}, {Service: "Google Workspace", Role: "mail"}, {Service: "SendGrid", Role: "sender"},
			{Service: "Mailgun", Role: "sender"}, {Service: "Wiz", Role: "verified"}, {Service: "Stripe", Role: "verified"}}}},
		{Evidence: map[string]any{"security": SecurityRow{Key: "bots", State: "found", Products: []string{"DataDome"}}}},
		{Evidence: map[string]any{"seen": []WebSeen{{Name: "Amazon CloudFront", Kind: "cdn"}, {Name: "nginx", Kind: "server"}}}},
	}
	got := map[string]string{}
	for _, g := range allVendors(o, body) {
		got[g.Role] = join(g.Names)
	}
	want := map[string]string{"Content delivery (CDN)": "Fastly, Cloudflare and Amazon CloudFront", "Hosting": "Google Cloud and Amazon Web Services", "DNS": "Amazon Route 53",
		"Receives email": "Google Workspace", "Sends email": "SendGrid and Mailgun", "Security": "Wiz and DataDome", "Website software": "nginx", "Other services": "Stripe"}
	for role, names := range want {
		if got[role] != names {
			t.Errorf("%s = %q, want %q", role, got[role], names)
		}
	}
}
