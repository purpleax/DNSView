package checks

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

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
	for _, f := range securityFindings(securityInput{domain: "example.test", webRan: true, webs: []*engine.Result{web}, edges: []*engine.Result{edge}, vendors: []*engine.Result{vend}, caa: caa, caaAsked: true}) {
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
	for _, f := range securityFindings(securityInput{domain: "example.test", webRan: true, webs: []*engine.Result{quiet}, edges: []*engine.Result{edge}}) {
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

// The rows read from the security section's own lookups: forged-mail
// policy and who its reports go to, cookies, the content policy, the
// sign-in provider and security.txt.
func TestMoreSecurityRows(t *testing.T) {
	hop := external.WebHop{URL: "https://example.test/", Host: "example.test", Addr: "192.0.2.10:443", Status: 200, StatusText: "200 OK", Proto: "HTTP/2.0", TLS: "TLS 1.3",
		Cert: &external.WebCert{Issuer: "Example CA", Key: "ECDSA P-256", NotAfter: time.Now().Add(40 * 24 * time.Hour)},
		Headers: map[string][]string{
			"set-cookie":              {"sid=abc; Path=/; Secure; HttpOnly", "lang=en; Path=/"},
			"content-security-policy": {"script-src 'self' https://js.hcaptcha.com https://js.datadome.co https://nothcaptcha.com.example; report-uri https://example.report-uri.com/r/d/csp/enforce"},
		}}
	web := &engine.Result{Findings: []engine.Finding{{Evidence: map[string]any{"hops": []external.WebHop{hop}}}}}
	txt := hop
	txt.URL, txt.Text = "https://example.test/.well-known/security.txt", "# hello\nContact: mailto:security@example.test\nExpires: 2099-01-01T00:00:00Z\n"
	in := securityInput{domain: "example.test", webRan: true, webs: []*engine.Result{web}, dmarcAsked: true, contact: &txt,
		dmarc: engine.Query{Question: "_dmarc.example.test TXT", Rcode: "NOERROR", Answers: []engine.Record{{Name: "_dmarc.example.test.", TTL: 300, Class: "IN", Type: "TXT",
			Data: `"v=DMARC1; p=reject; rua=mailto:abc@ag.dmarcian.com,mailto:dmarc@example.test"`}}},
		signin: []engine.Query{
			{Question: "login.example.test A", Rcode: "NOERROR", Answers: []engine.Record{{Name: "login.example.test.", Type: "CNAME", Data: "example.customdomains.okta.com."}, {Name: "example.customdomains.okta.com.", Type: "A", Data: "192.0.2.9"}}},
			{Question: "sso.example.test A", Rcode: "NXDOMAIN"}}}
	want := map[string]struct{ state, products string }{
		"forgery":    {"found", "p=reject, dmarcian"},
		"encryption": {"found", "TLS 1.3, Example CA"},
		"cookies":    {"partial", ""},
		"captcha":    {"found", "hCaptcha"},
		"botscripts": {"found", "DataDome"},
		"reporting":  {"found", "Report URI"},
		"signin":     {"found", "Okta"},
		"contact":    {"found", "mailto:security@example.test"},
	}
	got := map[string]bool{}
	for _, f := range securityFindings(in) {
		row := f.Evidence["security"].(SecurityRow)
		w, ok := want[row.Key]
		if !ok {
			continue
		}
		got[row.Key] = true
		if row.State != w.state || strings.Join(row.Products, ", ") != w.products {
			t.Errorf("%s: %s %v, want %s %q (%s)", row.Key, row.State, row.Products, w.state, w.products, f.Title)
		}
		if f.Plain == "" || len(sourcesIn(f)) == 0 {
			t.Errorf("%s lacks plain wording or sources", row.Key)
		}
	}
	for k := range want {
		if !got[k] {
			t.Errorf("no %s row", k)
		}
	}
}

// Sign-in pages are found from the home page's links, and what they give
// away counts towards bot management even when the front page is silent.
func TestLoginPagesFeedBotManagement(t *testing.T) {
	base, _ := url.Parse("https://www.example.test/")
	own, elsewhere := loginLinks(base, "example.test", `<html><body><a href="/pricing">Pricing</a>
		<a class="b" href="/account/login?next=%2F"><span>Log in</span></a> <a href="https://example.eu.auth0.com/authorize">Sign in</a>
		<a href="/blog/how-to-login-faster-with-keys">How we made login faster for everyone using the product</a>
		<a href="https://app.example.test/start">Sign in to the app</a></body></html>`)
	if strings.Join(own, " ") != "https://www.example.test/account/login?next=%2F https://app.example.test/start" || strings.Join(elsewhere, " ") != "example.eu.auth0.com" {
		t.Errorf("loginLinks: %v, %v", own, elsewhere)
	}

	page := func(u string, status int, headers map[string][]string) external.WebHop {
		p, _ := url.Parse(u)
		return external.WebHop{URL: u, Host: p.Hostname(), Addr: "192.0.2.10:443", Status: status, StatusText: fmt.Sprint(status), Proto: "HTTP/2.0", Headers: headers}
	}
	front := page("https://www.example.test/", 200, map[string][]string{})
	probes := []loginProbe{
		{URL: "https://www.example.test/account/login", From: "a sign-in link on the home page", Hops: []external.WebHop{page("https://www.example.test/account/login", 200, map[string][]string{"set-cookie": {"_abck=SECRET; Path=/"}})}},
		{URL: "https://www.example.test/signin", From: "a usual sign-in address", Hops: []external.WebHop{page("https://www.example.test/signin", 302, nil), front}},
		{URL: "https://www.example.test/login", From: "a usual sign-in address", Hops: []external.WebHop{page("https://www.example.test/login", 404, nil)}},
	}
	if got := loginPages(probes, front.URL); len(got) != 1 || got[0].URL != probes[0].URL {
		t.Errorf("loginPages kept %v", got)
	}
	web := &engine.Result{Findings: []engine.Finding{{Evidence: map[string]any{"hops": []external.WebHop{front}}}}}
	in := securityInput{domain: "example.test", webRan: true, webs: []*engine.Result{web}, logins: probes, loginElsewhere: elsewhere,
		signin: []engine.Query{{Question: "login.example.test A", Rcode: "NXDOMAIN"}}}
	rows := map[string]engine.Finding{}
	for _, f := range securityFindings(in) {
		rows[f.Evidence["security"].(SecurityRow).Key] = f
	}
	bots := rows["bots"]
	if r := bots.Evidence["security"].(SecurityRow); r.State != "found" || strings.Join(r.Products, ",") != "Akamai Bot Manager" || !strings.Contains(bots.Plain, "sign-in page, not on the front page") {
		t.Errorf("bots: %+v %q", r, bots.Plain)
	}
	for _, src := range sourcesIn(bots) {
		if strings.Contains(strings.Join(src.Answer, " "), "SECRET") {
			t.Errorf("a cookie's value was kept: %v", src.Answer)
		}
	}
	if r := rows["loginpages"].Evidence["security"].(SecurityRow); r.State != "found" || strings.Join(r.Products, ",") != "www.example.test/account/login" {
		t.Errorf("loginpages: %+v", r)
	}
	if r := rows["signin"].Evidence["security"].(SecurityRow); strings.Join(r.Products, ",") != "Auth0" {
		t.Errorf("signin: %+v", r)
	}
	// A site that refuses a plain request is said to be refusing, with no
	// product named.
	refusal := page("https://www.example.test/dnsview-no-such-page", 403, map[string][]string{})
	in.logins, in.loginRefused = nil, &refusal
	for _, f := range securityFindings(in) {
		if r := f.Evidence["security"].(SecurityRow); r.Key == "bots" && (r.State != "partial" || len(r.Products) != 0) {
			t.Errorf("bots when refused: %+v", r)
		}
	}
	in.loginRefused = nil
	in.logins = probes[1:]
	for _, f := range securityFindings(in) {
		if r := f.Evidence["security"].(SecurityRow); (r.Key == "bots" || r.Key == "loginpages") && r.State != "none" {
			t.Errorf("%s with no sign-in page: %s", r.Key, r.State)
		}
	}
}
