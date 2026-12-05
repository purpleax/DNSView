package checks_test

import (
	"context"
	"strings"
	"testing"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

// published sets records at the zone's nameservers and at the stand-in for
// the system resolver, as a published record is seen from both.
func published(h *testdns.Hierarchy, name string, lines ...string) {
	both(h, name, lines...)
	h.Resolver.Set(name, lines...)
}

func cutover(t *testing.T, e *engine.Engine, req checks.CutoverRequest) *engine.Result {
	t.Helper()
	res, err := checks.Cutover(context.Background(), e, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "cutover" || len(res.Findings) < 5 {
		t.Fatalf("unexpected result: %+v", res)
	}
	requireSourced(t, res)
	return res
}

func TestCutoverFlagsWhatStandsInTheWay(t *testing.T) {
	h := testdns.NewHierarchy(t)
	published(h, "www.example.test", "www.example.test. 3600 IN A 192.0.2.10")
	h.Resolver.Set("example.test", `example.test. 300 IN CAA 0 issue "digicert.com"`)
	res := cutover(t, treeEngine(h, h.Resolver), checks.CutoverRequest{Name: "www.example.test", Provider: "fastly"})

	if f := res.Findings[0]; f.Severity != checks.SevError || !strings.Contains(f.Title, "www.example.test is not ready to move to Fastly: 2 things to fix first") {
		t.Errorf("headline: %+v", f)
	}
	var list []checks.CutoverCheck
	viaJSON(t, res.Findings[0].Evidence["checklist"], &list)
	got := ""
	for _, c := range list {
		got += c.Key + "=" + c.State + " "
	}
	if got != "now=info ttl=warn alias=ok caa=error acme=info " {
		t.Errorf("checklist: %s", got)
	}

	ttl := titled(t, res, "takes up to 1 hour to reach everyone")
	if src := findingSources(t, ttl); ttl.Severity != checks.SevWarn || len(src) != 1 || src[0].Answer[0] != "www.example.test. 3600 A 192.0.2.10" || !strings.HasPrefix(src[0].Of, "ns1.example.test") {
		t.Errorf("TTL: %+v", ttl)
	}
	if f := titled(t, res, "www.example.test can be made a CNAME"); f.Severity != checks.SevOK {
		t.Errorf("alias: %+v", f)
	}
	// The CAA finding shows the climb: nothing at the name, then the
	// record at the domain, then the authorities the provider uses.
	caa := titled(t, res, "The CAA records would stop Fastly getting a certificate")
	src := findingSources(t, caa)
	if len(src) != 3 || src[0].Asked != "www.example.test CAA" || src[1].Answer[0] != `example.test. 300 CAA 0 issue "digicert.com"` ||
		src[2].For != "Fastly" || !strings.Contains(strings.Join(src[2].Answer, " "), "letsencrypt.org") {
		t.Errorf("CAA sources: %+v", src)
	}
	if !strings.Contains(caa.Explanation, "allow only digicert.com") {
		t.Errorf("CAA: %s", caa.Explanation)
	}
	if f := titled(t, res, "Nothing is set up to issue a certificate before the cutover"); f.Severity != checks.SevInfo {
		t.Errorf("challenge: %+v", f)
	}

	// With the authority allowed and a short TTL, nothing is in the way.
	published(h, "www.example.test", "www.example.test. 300 IN A 192.0.2.10")
	h.Resolver.Set("example.test", `example.test. 300 IN CAA 0 issue "letsencrypt.org; validationmethods=dns-01"`, `example.test. 300 IN CAA 0 iodef "mailto:sec@example.test"`)
	res = cutover(t, treeEngine(h, h.Resolver), checks.CutoverRequest{Name: "www.example.test", Provider: "Fastly"})
	if f := res.Findings[0]; f.Severity != checks.SevOK || f.Title != "www.example.test looks ready to move to Fastly" {
		t.Errorf("headline: %+v", f)
	}
	titled(t, res, "The CAA records allow letsencrypt.org, which Fastly uses")
	titled(t, res, "reaches everyone within 5 minutes")
}

func TestCutoverReadsTheTargetAndTheChallenge(t *testing.T) {
	h := testdns.NewHierarchy(t)
	published(h, "shop.example.test", "shop.example.test. 60 IN CNAME shop.map.fastly.net.")
	h.Resolver.Set("shop.map.fastly.net", "shop.map.fastly.net. 60 IN A 192.0.2.80")
	h.Resolver.Set("_acme-challenge.shop.example.test", "_acme-challenge.shop.example.test. 300 IN CNAME shop.example.test.abc.dcv.cloudflare.com.")
	e := treeEngine(h, h.Resolver)
	req := checks.CutoverRequest{Name: "shop.example.test", Target: "shop.example.test.cdn.cloudflare.net"}

	// The target does not exist yet.
	res := cutover(t, e, req)
	if f := titled(t, res, "The target shop.example.test.cdn.cloudflare.net does not lead to an address"); f.Severity != checks.SevError {
		t.Errorf("target: %+v", f)
	}
	if res.Findings[0].Severity != checks.SevError {
		t.Errorf("headline: %+v", res.Findings[0])
	}

	h.Resolver.Set("shop.example.test.cdn.cloudflare.net", "shop.example.test.cdn.cloudflare.net. 300 IN A 192.0.2.90")
	res = cutover(t, e, req)
	// The provider is worked out from the target.
	if f := res.Findings[0]; f.Severity != checks.SevOK || f.Title != "shop.example.test looks ready to move to Cloudflare" || f.Evidence["current"] != "Fastly" {
		t.Errorf("headline: %+v", f)
	}
	titled(t, res, "shop.example.test is served through Fastly today")
	titled(t, res, "The target shop.example.test.cdn.cloudflare.net answers with 1 address")
	titled(t, res, "shop.example.test is already a CNAME")
	titled(t, res, "No CAA records: any certificate authority may issue")
	if f := titled(t, res, "Cloudflare can issue a certificate before the cutover"); f.Severity != checks.SevOK {
		t.Errorf("challenge: %+v", f)
	}

	// A challenge left pointing at the current provider is flagged.
	h.Resolver.Set("_acme-challenge.shop.example.test", "_acme-challenge.shop.example.test. 300 IN CNAME abc123.fastly-validations.com.")
	res = cutover(t, e, req)
	if f := titled(t, res, "The certificate challenge is handed to Fastly, not Cloudflare"); f.Severity != checks.SevWarn {
		t.Errorf("challenge: %+v", f)
	}
	// A target that belongs to another provider than the one chosen.
	req.Provider = "Akamai"
	res = cutover(t, e, req)
	titled(t, res, "belongs to Cloudflare, not Akamai")
}

func TestCutoverAtTheTopOfAZone(t *testing.T) {
	h := testdns.NewHierarchy(t)
	published(h, "example.test", "example.test. 300 IN A 192.0.2.10")
	res := cutover(t, treeEngine(h, h.Resolver), checks.CutoverRequest{Name: "example.test"})
	f := titled(t, res, "example.test is the top of its zone, so it cannot be a CNAME")
	if f.Severity != checks.SevInfo || f.Evidence["apex"] != true || !strings.Contains(f.Explanation, "does not recognise the company") {
		t.Errorf("apex: %+v", f)
	}
	if !strings.Contains(res.Findings[0].Explanation, "No provider or target was given") {
		t.Errorf("headline: %+v", res.Findings[0])
	}
	// Records beside the name stand in the way of a CNAME below the top.
	published(h, "mail.example.test", "mail.example.test. 300 IN A 192.0.2.10")
	both(h, "mail.example.test", "mail.example.test. 300 IN MX 10 mx.example.test.")
	res = cutover(t, treeEngine(h, h.Resolver), checks.CutoverRequest{Name: "mail.example.test"})
	if f := titled(t, res, "mail.example.test has 1 MX record that a CNAME would displace"); f.Severity != checks.SevWarn {
		t.Errorf("beside: %+v", f)
	}
	// A name with no record yet is a new record, not a move.
	res = cutover(t, treeEngine(h, h.Resolver), checks.CutoverRequest{Name: "new.example.test"})
	titled(t, res, "new.example.test does not exist yet")
}

func TestCutoverValidation(t *testing.T) {
	for _, req := range []checks.CutoverRequest{
		{Name: "192.0.2.1"},
		{Name: "www.example.test", Provider: "Nobody Inc"},
		{Name: "www.example.test", Target: "192.0.2.1"},
		{Name: "www.example.test", Target: "bad name"},
	} {
		if err := checks.ValidateCutover(req); err == nil {
			t.Errorf("%+v was accepted", req)
		}
	}
	if err := checks.ValidateCutover(checks.CutoverRequest{Name: "www.example.test", Provider: " fastly ", Target: "x.fastly.net."}); err != nil {
		t.Error(err)
	}
	if n := len(checks.Services()); n < 20 {
		t.Errorf("only %d services listed", n)
	}
}
