package checks_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

// mailZone is what the system resolver knows in the email tests. The SPF
// record of example.test needs exactly eight lookups:
//
//	a                         1
//	mx                        1
//	include:_spf.a.test       1
//	    include:_spf.c.test   1
//	        mx                1
//	    exists:%{i}.x.test    1
//	include:_spf.b.test       1
//	    a:mail.b.test         1
var mailZone = []string{
	"example.test. 300 IN MX 10 mail.example.test.",
	`example.test. 300 IN TXT "v=spf1 a mx include:_spf.a.test include:_spf.b.test ip4:192.0.2.0/24 -all"`,
	`example.test. 300 IN TXT "some-site-verification=abc123"`,
	`_spf.a.test. 300 IN TXT "v=spf1 include:_spf.c.test exists:%{i}.x.test ~all"`,
	`_spf.b.test. 300 IN TXT "v=spf1 a:mail.b.test ip6:2001:db8::/32 ?all"`,
	`_spf.c.test. 300 IN TXT "v=spf1 ip4:198.51.100.0/24 mx -all"`,
	`_dmarc.example.test. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.test; adkim=s"`,
}

func mailEngine(t *testing.T, extra ...string) (*testdns.Server, *engine.Engine) {
	t.Helper()
	srv := testdns.StartZone(t, append(append([]string{}, mailZone...), extra...)...)
	return srv, engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1, SystemServers: []string{srv.Addr}})
}

func email(t *testing.T, e *engine.Engine, name string, selectors ...string) *engine.Result {
	t.Helper()
	res, err := checks.Email(context.Background(), e, checks.EmailRequest{Name: name, Selectors: selectors}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "email" || len(res.Findings) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	mailPlain(t, res)
	return res
}

// mailPlain fails when a finding has no plain wording, or wording that
// leans on DNS and mail terms.
func mailPlain(t *testing.T, res *engine.Result) {
	t.Helper()
	for _, f := range res.Findings {
		if strings.TrimSpace(f.Plain) == "" || f.Plain == f.Explanation || f.Plain == f.Title || !strings.HasSuffix(f.Plain, ".") {
			t.Errorf("finding %q has no usable plain wording: %q", f.Title, f.Plain)
		}
		for _, w := range []string{"CNAME", "NXDOMAIN", "SERVFAIL", "TTL", "TXT record", "MX record", "A record", "AAAA", "resolver", "apex", "selector", "p=", "include", "lookup"} {
			if strings.Contains(f.Plain, w) {
				t.Errorf("plain wording of %q uses %q: %q", f.Title, w, f.Plain)
			}
		}
	}
}

// emailExact checks the name exactly as entered.
func emailExact(t *testing.T, e *engine.Engine, name string) *engine.Result {
	t.Helper()
	res, err := checks.Email(context.Background(), e, checks.EmailRequest{Name: name, Exact: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mailPlain(t, res)
	return res
}

func spfEvidence(t *testing.T, res *engine.Result) map[string]any {
	t.Helper()
	for _, f := range res.Findings {
		if f.Evidence["tree"] != nil {
			return f.Evidence
		}
	}
	t.Fatalf("no SPF tree in %+v", res.Findings)
	return nil
}

func TestSPFCountsNestedIncludes(t *testing.T) {
	srv, e := mailEngine(t)
	res := email(t, e, "example.test")
	f := finding(res, checks.SevOK, "SPF is valid and uses 8 of 10 DNS lookups")
	if f == nil {
		t.Fatalf("findings: %v", titles(res))
	}
	if !strings.Contains(f.Explanation, "ends in -all") {
		t.Errorf("policy: %s", f.Explanation)
	}
	ev := spfEvidence(t, res)
	if ev["lookups"] != 8 || ev["limit"] != 10 {
		t.Errorf("lookups %v of %v", ev["lookups"], ev["limit"])
	}
	tree := ev["tree"].([]*checks.SPFNode)
	if len(tree) != 6 {
		t.Fatalf("top level has %d terms", len(tree))
	}
	a, inc := tree[0], tree[2]
	if a.Kind != "a" || a.Lookups != 1 || a.Total != 1 || !strings.Contains(a.Meaning, "addresses of example.test") {
		t.Errorf("a: %+v", a)
	}
	if inc.Kind != "include" || inc.Domain != "_spf.a.test" || inc.Lookups != 1 || inc.Total != 4 || len(inc.Children) != 3 ||
		inc.Record != "v=spf1 include:_spf.c.test exists:%{i}.x.test ~all" {
		t.Errorf("include: %+v", inc)
	}
	if c := inc.Children[0]; c.Domain != "_spf.c.test" || c.Total != 2 || len(c.Children) != 3 {
		t.Errorf("nested include: %+v", c)
	}
	if b := tree[3]; b.Total != 2 || tree[4].Total != 0 || tree[5].Kind != "all" || tree[5].Qualifier != "-" {
		t.Errorf("rest: %+v %+v %+v", b, tree[4], tree[5])
	}
	text := strings.Join(ev["tree_text"].([]string), "\n")
	for _, want := range []string{"include:_spf.a.test   [1 lookup, 4 with what it includes]", "        mx   [1 lookup]", "ip4:192.0.2.0/24\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("tree text is missing %q:\n%s", want, text)
		}
	}
	// Each included record was fetched once, through the system resolver.
	count := map[string]int{}
	for _, s := range srv.Seen() {
		count[s]++
	}
	for _, name := range []string{"example.test.", "_spf.a.test.", "_spf.b.test.", "_spf.c.test."} {
		if count[name+" TXT udp"] != 1 {
			t.Errorf("%s fetched %d times", name, count[name+" TXT udp"])
		}
	}
}

func titles(res *engine.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.Severity+": "+f.Title)
	}
	return out
}

func TestSPFProblems(t *testing.T) {
	for name, tc := range map[string]struct {
		records []string
		sev     string
		title   string
	}{
		"over the limit": {
			[]string{`big.test. 300 IN TXT "v=spf1 a mx include:_spf.a.test include:_spf.b.test include:_spf.c.test a:one.test mx:two.test exists:three.test -all"`},
			checks.SevError, "SPF needs 13 DNS lookups; the limit is 10",
		},
		"exactly at the limit": {
			[]string{`big.test. 300 IN TXT "v=spf1 a mx include:_spf.a.test include:_spf.b.test include:_spf.c.test -all"`},
			checks.SevOK, "SPF is valid and uses 10 of 10 DNS lookups",
		},
		"redirect counts and is followed": {
			[]string{`big.test. 300 IN TXT "v=spf1 mx redirect=_spf.a.test"`},
			checks.SevOK, "SPF is valid and uses 5 of 10 DNS lookups",
		},
		"terms after all are not counted": {
			[]string{`big.test. 300 IN TXT "v=spf1 mx -all include:_spf.a.test a"`},
			checks.SevOK, "SPF is valid and uses 1 of 10 DNS lookups",
		},
		"loop": {
			[]string{`big.test. 300 IN TXT "v=spf1 include:loop.test -all"`, `loop.test. 300 IN TXT "v=spf1 include:big.test -all"`},
			checks.SevError, "SPF includes itself in a loop",
		},
		"include with no record": {
			[]string{`big.test. 300 IN TXT "v=spf1 include:nothing.test -all"`},
			checks.SevError, "SPF includes nothing.test, which has no SPF record",
		},
		"two records": {
			[]string{`big.test. 300 IN TXT "v=spf1 mx -all"`, `big.test. 300 IN TXT "v=spf1 a -all"`},
			checks.SevError, "big.test has 2 SPF records",
		},
		"no record": {
			[]string{`big.test. 300 IN TXT "v=spf10 not spf"`},
			checks.SevWarn, "big.test has no SPF record",
		},
		"plus all": {
			[]string{`big.test. 300 IN TXT "v=spf1 +all"`},
			checks.SevError, "SPF ends in +all, which allows anyone to send as this domain",
		},
		"neutral all": {
			[]string{`big.test. 300 IN TXT "v=spf1 mx ?all"`},
			checks.SevWarn, "SPF ends in ?all, which gives receivers no guidance",
		},
		"no all": {
			[]string{`big.test. 300 IN TXT "v=spf1 mx"`},
			checks.SevWarn, `SPF does not end in "all"`,
		},
		"ptr": {
			[]string{`big.test. 300 IN TXT "v=spf1 ptr -all"`},
			checks.SevWarn, "SPF uses the ptr mechanism, which should not be used",
		},
		"unknown term": {
			[]string{`big.test. 300 IN TXT "v=spf1 inlcude:_spf.a.test -all"`},
			checks.SevError, "SPF has a term receivers do not understand: inlcude:_spf.a.test",
		},
		"record split into several strings": {
			[]string{`big.test. 300 IN TXT "v=spf1 include:_spf.a.te" "st mx -all"`},
			checks.SevOK, "SPF is valid and uses 5 of 10 DNS lookups",
		},
		"upper case": {
			[]string{`big.test. 300 IN TXT "V=SPF1 MX Include:_SPF.A.TEST -ALL"`},
			checks.SevOK, "SPF is valid and uses 5 of 10 DNS lookups",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, e := mailEngine(t, tc.records...)
			res := email(t, e, "big.test")
			if finding(res, tc.sev, tc.title) == nil {
				t.Errorf("want %s %q, got %v", tc.sev, tc.title, titles(res))
			}
		})
	}
}

func dkimRecord(t *testing.T, name string, bits int) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	p := base64.StdEncoding.EncodeToString(der)
	// Long keys are split across strings, as DNS hosts store them.
	return fmt.Sprintf(`%s 300 IN TXT "v=DKIM1; k=rsa; p=%s" "%s"`, name, p[:len(p)/2], p[len(p)/2:])
}

func TestDKIM(t *testing.T) {
	_, e := mailEngine(t,
		dkimRecord(t, "selector1._domainkey.example.test.", 2048),
		dkimRecord(t, "old._domainkey.example.test.", 1024),
		`gone._domainkey.example.test. 300 IN TXT "v=DKIM1; k=rsa; p="`,
		`bad._domainkey.example.test. 300 IN TXT "v=DKIM1; k=rsa; p=not!base64"`,
		`ed._domainkey.example.test. 300 IN TXT "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="`,
	)
	// With no selector the common ones are tried, and selector1 is among them.
	res := email(t, e, "example.test")
	f := finding(res, checks.SevOK, "DKIM key found for selector selector1")
	if f == nil {
		t.Fatalf("findings: %v", titles(res))
	}
	rows := f.Evidence["selectors"].([]map[string]any)
	if len(rows) != len(checks.CommonSelectors) || !strings.Contains(f.Explanation, "common selector names") {
		t.Errorf("tried %d selectors: %s", len(rows), f.Explanation)
	}
	for _, r := range rows {
		want := "none"
		if r["selector"] == "selector1" {
			want = "found"
			if r["key"] != "RSA 2048 bits" || r["name"] != "selector1._domainkey.example.test" {
				t.Errorf("selector1 row: %v", r)
			}
		}
		if r["status"] != want {
			t.Errorf("%v: status %v, want %s", r["selector"], r["status"], want)
		}
	}
	if n := len(tagged(res, checks.TagDKIM)); n != len(checks.CommonSelectors) {
		t.Errorf("%d DKIM lookups", n)
	}

	// Typed selectors replace the common list.
	res = email(t, e, "example.test", "old, gone", "bad", "ed", "nothere")
	if n := len(tagged(res, checks.TagDKIM)); n != 5 {
		t.Errorf("%d DKIM lookups for 5 typed selectors", n)
	}
	for sev, title := range map[string]string{
		checks.SevOK:    "DKIM key found for selectors old, gone, bad and ed",
		checks.SevInfo:  "The DKIM key for selector old is 1024 bits",
		checks.SevWarn:  "The DKIM key for selector gone is revoked",
		checks.SevError: "The DKIM key for selector bad cannot be read",
	} {
		if finding(res, sev, title) == nil {
			t.Errorf("missing %s %q in %v", sev, title, titles(res))
		}
	}
	if f := finding(res, checks.SevOK, "DKIM key found"); !strings.Contains(f.Explanation, "No record was found for nothere") {
		t.Errorf("explanation: %s", f.Explanation)
	}
	res = email(t, e, "example.test", "nothere")
	if finding(res, checks.SevWarn, "No DKIM key found for selector nothere") == nil {
		t.Errorf("typed and missing: %v", titles(res))
	}
	_, bare := mailEngine(t)
	if finding(email(t, bare, "example.test"), checks.SevInfo, "No DKIM key found at the common selectors") == nil {
		t.Error("no keys at all should be a note")
	}
}

func TestDMARC(t *testing.T) {
	for name, tc := range map[string]struct {
		domain string
		record string
		sev    string
		title  string
		say    string
	}{
		"reject":           {"d.test", "v=DMARC1; p=reject; rua=mailto:r@d.test", checks.SevOK, "DMARC tells receivers to reject mail that fails", "strongest"},
		"quarantine":       {"d.test", "v=DMARC1; p=quarantine; pct=25; rua=mailto:r@d.test", checks.SevOK, "DMARC tells receivers to quarantine mail that fails", "25% of failing mail"},
		"none":             {"d.test", "v=DMARC1; p=none; rua=mailto:r@d.test", checks.SevWarn, "DMARC is in monitoring mode only (p=none)", "forged mail is not stopped"},
		"no reports":       {"d.test", "v=DMARC1; p=reject", checks.SevInfo, "DMARC has no address for reports", "rua="},
		"bad policy":       {"d.test", "v=DMARC1; p=block", checks.SevError, "The DMARC record has no valid policy", `p="block"`},
		"subdomain policy": {"d.test", "v=DMARC1; p=reject; sp=none; rua=mailto:r@d.test", checks.SevOK, "DMARC tells receivers to reject mail that fails", "Subdomains get a different policy: none"},
		"inherited":        {"mail.sub.d.test", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:r@d.test", checks.SevOK, "DMARC tells receivers to quarantine mail that fails", "mail.sub.d.test has no record of its own, so the one at d.test applies"},
	} {
		t.Run(name, func(t *testing.T) {
			// A subdomain is checked as entered only when asked.
			_, e := mailEngine(t, fmt.Sprintf(`_dmarc.d.test. 300 IN TXT "%s"`, tc.record))
			res := emailExact(t, e, tc.domain)
			f := finding(res, tc.sev, tc.title)
			if f == nil {
				t.Fatalf("want %s %q, got %v", tc.sev, tc.title, titles(res))
			}
			if !strings.Contains(f.Explanation, tc.say) {
				t.Errorf("explanation lacks %q: %s", tc.say, f.Explanation)
			}
		})
	}
	_, e := mailEngine(t, `_dmarc.two.test. 300 IN TXT "v=DMARC1; p=none"`, `_dmarc.two.test. 300 IN TXT "v=DMARC1; p=reject"`)
	if finding(email(t, e, "two.test"), checks.SevError, "two.test has 2 DMARC records") == nil {
		t.Error("two DMARC records not flagged")
	}
	res := emailExact(t, e, "a.b.none.test")
	f := finding(res, checks.SevWarn, "a.b.none.test has no DMARC record")
	if f == nil {
		t.Fatalf("findings: %v", titles(res))
	}
	// Parent domains are tried, but never the top-level domain alone.
	if got := fmt.Sprint(f.Evidence["looked_at"]); got != "[_dmarc.a.b.none.test _dmarc.b.none.test _dmarc.none.test]" {
		t.Errorf("looked at %s", got)
	}
}

func TestMTASTSBIMIAndMX(t *testing.T) {
	_, e := mailEngine(t,
		`_mta-sts.example.test. 300 IN TXT "v=STSv1; id=20261204T000000"`,
		`default._bimi.example.test. 300 IN TXT "v=BIMI1; l=https://example.test/logo.svg; a=https://example.test/vmc.pem"`,
		`default._bimi.weak.test. 300 IN TXT "v=BIMI1; l=https://weak.test/logo.svg"`,
		`_dmarc.weak.test. 300 IN TXT "v=DMARC1; p=none; rua=mailto:r@weak.test"`,
		"nomail.test. 300 IN MX 0 .",
		`nomail.test. 300 IN TXT "v=spf1 -all"`,
	)
	res := email(t, e, "example.test")
	if f := finding(res, checks.SevOK, "MTA-STS record is present"); f == nil || !strings.Contains(f.Explanation, `"20261204T000000"`) || !strings.Contains(f.Explanation, "is not fetched") {
		t.Errorf("mta-sts: %v", titles(res))
	}
	if f := finding(res, checks.SevOK, "BIMI record is present"); f == nil || f.Evidence["logo"] != "https://example.test/logo.svg" {
		t.Errorf("bimi: %v", titles(res))
	}
	if finding(res, checks.SevOK, "Mail for example.test goes to 1 server") == nil {
		t.Errorf("mx: %v", titles(res))
	}
	res = email(t, e, "weak.test")
	for sev, title := range map[string]string{checks.SevWarn: "BIMI record is present, but DMARC is not enforcing", checks.SevInfo: "No MTA-STS record"} {
		if finding(res, sev, title) == nil {
			t.Errorf("missing %q in %v", title, titles(res))
		}
	}
	if finding(res, checks.SevInfo, "weak.test has no MX records") == nil || finding(res, checks.SevInfo, "No BIMI record") != nil {
		t.Errorf("weak.test: %v", titles(res))
	}
	if finding(email(t, e, "nomail.test"), checks.SevInfo, "nomail.test says it accepts no mail") == nil {
		t.Error("null MX not recognised")
	}
}

// A name below a registered domain is checked at the registered domain,
// whether or not it has mail records of its own, unless the request asks
// for the name exactly as entered.
func TestEmailUsesTheRegisteredDomain(t *testing.T) {
	_, e := mailEngine(t, "www.example.test. 300 IN A 192.0.2.10",
		"news.example.test. 300 IN MX 10 mx.news.example.test.",
		"shop.co.uk. 300 IN MX 10 mx.shop.co.uk.", "www.shop.co.uk. 300 IN A 192.0.2.11")

	res := email(t, e, "www.example.test")
	f := finding(res, checks.SevInfo, "Showing the email records of example.test")
	if f == nil || res.Findings[0].Title != f.Title || f.Evidence["entered"] != "www.example.test" || f.Evidence["checked"] != "example.test" {
		t.Fatalf("findings: %v", titles(res))
	}
	if !strings.Contains(f.Explanation, "the checks below read example.test and not www.example.test") {
		t.Errorf("explanation: %s", f.Explanation)
	}
	// The checks below are the registered domain's.
	if finding(res, checks.SevOK, "Mail for example.test goes to 1 server") == nil || finding(res, checks.SevOK, "DMARC tells receivers to reject mail that fails") == nil {
		t.Errorf("findings: %v", titles(res))
	}
	if res.Target != "www.example.test" {
		t.Errorf("target %q", res.Target)
	}

	// A subdomain with its own MX is still checked at the registered
	// domain, and the note says it has records of its own.
	res = email(t, e, "news.example.test")
	f = finding(res, checks.SevInfo, "Showing the email records of example.test")
	if f == nil || !strings.Contains(f.Explanation, "news.example.test also has its own MX record") || finding(res, checks.SevOK, "Mail for example.test goes to 1 server") == nil {
		t.Fatalf("findings: %v", titles(res))
	}

	// Asked for exactly: the subdomain itself.
	res = emailExact(t, e, "news.example.test")
	f = finding(res, checks.SevInfo, "Showing the email records of news.example.test itself")
	if f == nil || f.Evidence["checked"] != "news.example.test" || f.Evidence["registered_domain"] != "example.test" || finding(res, checks.SevOK, "Mail for news.example.test goes to 1 server") == nil {
		t.Fatalf("findings: %v", titles(res))
	}
	res = emailExact(t, e, "www.example.test")
	if f = finding(res, checks.SevInfo, "Showing the email records of www.example.test itself"); f == nil || !strings.Contains(f.Explanation, "has no MX or SPF record of its own") {
		t.Fatalf("findings: %v", titles(res))
	}

	// The registered domain itself gets no note, and a public suffix such
	// as co.uk is never taken for one.
	if res = email(t, e, "example.test"); finding(res, checks.SevInfo, "Showing the email records") != nil {
		t.Errorf("findings: %v", titles(res))
	}
	if res = email(t, e, "www.shop.co.uk"); finding(res, checks.SevInfo, "Showing the email records of shop.co.uk") == nil {
		t.Fatalf("findings: %v", titles(res))
	}
}

func TestEmailValidationAndFailure(t *testing.T) {
	srv, e := mailEngine(t)
	var many []string
	for i := 0; i < 21; i++ {
		many = append(many, fmt.Sprintf("s%d", i))
	}
	for _, bad := range []checks.EmailRequest{
		{Name: "bad name"}, {Name: ""}, {Name: "192.0.2.1"},
		{Name: "example.test", Selectors: []string{"bad selector!"}},
		{Name: "example.test", Selectors: many},
	} {
		if _, err := checks.Email(context.Background(), e, bad, nil); err == nil {
			t.Errorf("%+v: expected an error", bad)
		}
		if checks.ValidateEmail(bad) == nil {
			t.Errorf("%+v: ValidateEmail accepted it", bad)
		}
	}
	if len(srv.Seen()) != 0 {
		t.Error("an invalid request sent a query")
	}
	// A resolver that does not answer is reported, not hung on or guessed at.
	dead := engine.New(engine.Options{Timeout: 150 * time.Millisecond, Retries: -1, SystemServers: []string{testdns.Silent(t)}})
	res := email(t, dead, "example.test", "s1")
	if finding(res, checks.SevWarn, "Could not look up the SPF record") == nil || finding(res, checks.SevWarn, "Could not look up the DMARC record") == nil {
		t.Errorf("findings: %v", titles(res))
	}
	if finding(res, checks.SevWarn, "has no SPF record") != nil {
		t.Error("a failed lookup was reported as a missing record")
	}
}

// Every email finding says which lookups it rests on: the question, who
// answered and the records in full.
func TestEmailFindingsNameTheirSources(t *testing.T) {
	_, e := mailEngine(t, "www.example.test. 300 IN A 192.0.2.10")
	res := email(t, e, "www.example.test")
	sources := func(f engine.Finding) []engine.Source {
		t.Helper()
		var out []engine.Source
		viaJSON(t, f.Evidence["sources"], &out)
		return out
	}
	show := func(in []engine.Source) string {
		got := ""
		for _, s := range in {
			got += s.For + " <- " + s.Asked + ": " + strings.Join(s.Answer, " + ") + "; "
		}
		return got
	}
	for _, f := range res.Findings {
		got := sources(f)
		if len(got) == 0 {
			t.Errorf("%q has no sources", f.Title)
		}
		for _, s := range got {
			if s.Asked == "" || s.Of == "" || len(s.Answer) == 0 {
				t.Errorf("%q has an incomplete source: %+v", f.Title, s)
			}
		}
	}
	if got, want := show(sources(titled(t, res, "Mail for example.test goes to"))), "<- example.test MX: example.test. 300 MX 10 mail.example.test.; "; !strings.HasSuffix(got, want) {
		t.Errorf("MX sources: %s", got)
	}
	// The SPF finding lists the record and each one it includes, then the
	// count made from them.
	spf := show(sources(titled(t, res, "uses 8 of 10")))
	for _, want := range []string{
		`SPF record of example.test <- example.test TXT: example.test. 300 TXT "v=spf1 a mx include:_spf.a.test include:_spf.b.test ip4:192.0.2.0/24 -all"; `,
		`SPF record of _spf.c.test (include:_spf.c.test) <- _spf.c.test TXT: _spf.c.test. 300 TXT "v=spf1 ip4:198.51.100.0/24 mx -all"; `,
		"Lookup count <- ", "8, against a limit of 10",
	} {
		if !strings.Contains(spf, want) {
			t.Errorf("SPF sources lack %q:\n%s", want, spf)
		}
	}
	if strings.Contains(spf, "some-site-verification") {
		t.Errorf("SPF sources hold a record that is not SPF:\n%s", spf)
	}
	if got := show(sources(titled(t, res, "DMARC tells receivers to reject"))); !strings.Contains(got, `_dmarc.example.test TXT: _dmarc.example.test. 300 TXT "v=DMARC1; p=reject;`) {
		t.Errorf("DMARC sources: %s", got)
	}
	// An absent record is shown as what the lookup came back with.
	if got := sources(titled(t, res, "No MTA-STS record")); len(got) != 1 || got[0].Asked != "_mta-sts.example.test TXT" || got[0].Answer[0] != "NXDOMAIN" {
		t.Errorf("MTA-STS sources: %+v", got)
	}
	if got := sources(titled(t, res, "No DKIM key found")); len(got) != len(checks.CommonSelectors) || !strings.HasPrefix(got[0].For, "Selector ") {
		t.Errorf("DKIM sources: %+v", got)
	}
	// The note on which domain was read rests on the built-in list and on
	// the lookups of the name entered.
	if got := show(sources(titled(t, res, "Showing the email records of example.test"))); !strings.Contains(got, "Registered domain <- Registered domain of www.example.test: example.test; ") || !strings.Contains(got, "<- www.example.test MX: ") {
		t.Errorf("moved sources: %s", got)
	}
}
