package checks_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

// signedTree is the test hierarchy with every zone signed, and an engine
// that trusts the test root's key.
func signedTree(t *testing.T) (*testdns.Hierarchy, *engine.Engine) {
	t.Helper()
	h := testdns.NewHierarchy(t)
	anchors := h.SignAll(t)
	e := engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1,
		SystemServers: []string{h.Resolver.Addr}, AddrMap: h.AddrMap, TrustAnchors: anchors})
	return h, e
}

func dnssec(t *testing.T, e *engine.Engine, name, typ string) *engine.Result {
	t.Helper()
	res, err := checks.DNSSEC(context.Background(), e, checks.DNSSECRequest{Name: name, Type: typ}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "dnssec" || len(res.Findings) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	requireSourced(t, res)
	return res
}

// chain returns "zone:status" for each link, from the headline's evidence.
func chain(t *testing.T, res *engine.Result) string {
	t.Helper()
	links, ok := res.Findings[0].Evidence["chain"].([]map[string]any)
	if !ok {
		t.Fatalf("the first finding has no chain: %+v", res.Findings[0])
	}
	var out []string
	for _, l := range links {
		name := l["zone"]
		if l["answer"] != nil {
			name = "answer"
		}
		out = append(out, name.(string)+":"+l["status"].(string))
	}
	return strings.Join(out, " ")
}

func TestDNSSECValidChain(t *testing.T) {
	_, e := signedTree(t)
	res := dnssec(t, e, "example.test", "A")
	f := res.Findings[0]
	if f.Severity != checks.SevOK || f.Title != "example.test A is signed and validates from the root" {
		t.Fatalf("headline: %+v", f)
	}
	if !strings.Contains(f.Explanation, "the root zone → test → example.test") || !strings.Contains(f.Explanation, "the answer is signed by example.test with key") {
		t.Errorf("explanation: %s", f.Explanation)
	}
	if got := chain(t, res); got != ".:secure test:secure example.test:secure answer:secure" {
		t.Errorf("chain: %s", got)
	}
	// Each link shows its DS, its keys with algorithm and tag, and when its
	// signatures expire.
	links := f.Evidence["chain"].([]map[string]any)
	l := links[2]
	ds, keys, sigs := l["ds"].([]map[string]any), l["keys"].([]map[string]any), l["signatures"].([]map[string]any)
	if len(ds) != 1 || ds[0]["matches_key"] != true || ds[0]["digest"] != "SHA256 (2)" {
		t.Errorf("ds: %v", ds)
	}
	if len(keys) != 1 || keys[0]["algorithm"] != "ECDSAP256SHA256 (13)" || keys[0]["key_tag"] != ds[0]["key_tag"] || keys[0]["matches_ds"] != true {
		t.Errorf("keys: %v", keys)
	}
	if len(sigs) != 2 || sigs[0]["covers"] != "example.test DS" || sigs[0]["signer"] != "test" || sigs[1]["covers"] != "example.test DNSKEY" ||
		sigs[1]["valid"] != true || !strings.HasSuffix(sigs[1]["expires"].(string), "UTC") {
		t.Errorf("signatures: %v", sigs)
	}
	if l["vouched_for_by"] != "test" || links[0]["vouched_for_by"] != "the trust anchors built into dnsview" {
		t.Errorf("parents: %v, %v", l["vouched_for_by"], links[0]["vouched_for_by"])
	}
	for _, f := range res.Findings {
		if f.Severity == checks.SevWarn || f.Severity == checks.SevError {
			t.Errorf("unexpected problem: %+v", f)
		}
	}
	// The headline rests on the built-in trust anchors and on every DS,
	// DNSKEY and answer response that was validated, signatures included.
	requireSourced(t, res)
	src := findingSources(t, res.Findings[0])
	var asked []string
	for _, s := range src {
		asked = append(asked, s.Asked)
	}
	if got := strings.Join(asked, ", "); got != ". DS, . DNSKEY, test DS, test DNSKEY, example.test DS, example.test DNSKEY, example.test A" {
		t.Errorf("sources asked: %s", got)
	}
	if !strings.Contains(src[0].Of, "built into dnsview") || !strings.Contains(strings.Join(src[4].Answer, "\n"), " RRSIG DS ") ||
		!strings.Contains(strings.Join(src[6].Answer, "\n"), "example.test. 300 A 192.0.2.10") {
		t.Errorf("sources: %+v", src)
	}
	// The DNSSEC questions asked for signatures.
	for _, q := range tagged(res, checks.TagDNSSEC) {
		if !strings.Contains(q.Raw, "do") {
			t.Errorf("%s was asked without the DNSSEC flag", q.Question)
			break
		}
	}
}

func TestDNSSECNamesTheBrokenLink(t *testing.T) {
	for name, tc := range map[string]struct {
		breakIt func(h *testdns.Hierarchy)
		title   string
		detail  string
		chain   string
	}{
		"wrong DS at the parent": {
			func(h *testdns.Hierarchy) {
				h.TLD.Set("example.test", "example.test. 300 IN DS 4242 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")
			},
			"the DS for example.test matches no DNSKEY in the zone", "points at key 4242",
			".:secure test:secure example.test:broken",
		},
		"expired signature on the keys": {
			func(h *testdns.Hierarchy) {
				h.NS1.Break(testdns.BreakExpired, false)
				h.NS2.Break(testdns.BreakExpired, false)
			},
			"the DNSKEY set of example.test is not validly signed", "expired on",
			".:secure test:secure example.test:broken",
		},
		"expired signature on the answer": {
			func(h *testdns.Hierarchy) {
				h.NS1.Break(testdns.BreakExpired, true)
				h.NS2.Break(testdns.BreakExpired, true)
			},
			"the A record set of example.test is not validly signed by example.test", "expired on",
			".:secure test:secure example.test:secure answer:broken",
		},
		"answer not signed": {
			func(h *testdns.Hierarchy) {
				h.NS1.Break(testdns.BreakNoSigs, true)
				h.NS2.Break(testdns.BreakNoSigs, true)
			},
			"the A record set of example.test has no signature", "came back without one",
			".:secure test:secure example.test:secure answer:broken",
		},
		"signature does not match the records": {
			func(h *testdns.Hierarchy) {
				h.NS1.Break(testdns.BreakBadSigs, true)
				h.NS2.Break(testdns.BreakBadSigs, true)
			},
			"the A record set of example.test is not validly signed by example.test", "does not match the records",
			".:secure test:secure example.test:secure answer:broken",
		},
		"zone returns no keys": {
			func(h *testdns.Hierarchy) {
				h.NS1.Break(testdns.BreakNoKeys, false)
				h.NS2.Break(testdns.BreakNoKeys, false)
			},
			"example.test publishes no DNSKEY records", "promises that example.test is signed",
			".:secure test:secure example.test:broken",
		},
		"parent's signature over the DS is bad": {
			func(h *testdns.Hierarchy) { h.TLD.Break(testdns.BreakBadSigs, true) },
			"the DS record for example.test is not validly signed by test", "does not match the records",
			".:secure test:secure example.test:broken",
		},
		"broken higher up": {
			func(h *testdns.Hierarchy) { h.TLD.Break(testdns.BreakExpired, false) },
			"the DNSKEY set of test is not validly signed", "expired on",
			".:secure test:broken",
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, e := signedTree(t)
			tc.breakIt(h)
			res := dnssec(t, e, "example.test", "A")
			f := res.Findings[0]
			if f.Severity != checks.SevError || f.Title != "DNSSEC validation fails: "+tc.title {
				t.Fatalf("headline: %s | %s\n%s", f.Severity, f.Title, f.Explanation)
			}
			if !strings.Contains(f.Explanation, tc.detail) || !strings.Contains(f.Explanation, "SERVFAIL") {
				t.Errorf("explanation: %s", f.Explanation)
			}
			if f.Evidence["broken_link"] != tc.title {
				t.Errorf("broken_link: %v", f.Evidence["broken_link"])
			}
			if got := chain(t, res); got != tc.chain {
				t.Errorf("chain:\n got %s\nwant %s", got, tc.chain)
			}
		})
	}
}

func TestDNSSECRejectsWrongTrustAnchor(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.SignAll(t)
	// The built-in anchors are the real root's, which the test root is not.
	e := treeEngine(h, h.Resolver)
	res := dnssec(t, e, "example.test", "A")
	if f := res.Findings[0]; f.Severity != checks.SevError || !strings.Contains(f.Title, "the DS for the root zone matches no DNSKEY") {
		t.Errorf("headline: %+v", f)
	}
}

func TestDNSSECUnsigned(t *testing.T) {
	// Signed down to "test", with example.test left unsigned.
	h := testdns.NewHierarchy(t)
	h.Root.Sign(t, ".")
	h.TLD.Sign(t, "test.")
	h.Root.Set("test", h.TLD.DS())
	e := engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1,
		SystemServers: []string{h.Resolver.Addr}, AddrMap: h.AddrMap, TrustAnchors: []string{h.Root.DS()}})
	res := dnssec(t, e, "example.test", "A")
	f := res.Findings[0]
	if f.Severity != checks.SevInfo || f.Title != "example.test is not signed with DNSSEC" || f.Evidence["unsigned_at"] != "example.test" {
		t.Fatalf("headline: %+v", f)
	}
	if got := chain(t, res); got != ".:secure test:secure example.test:unsigned" {
		t.Errorf("chain: %s", got)
	}
	links := f.Evidence["chain"].([]map[string]any)
	if proof := links[2]["no_ds_proof"]; proof != "a signed NSEC record shows there is no DS" {
		t.Errorf("proof: %v", proof)
	}

	// Keys in the zone that the parent does not point at get a note.
	h.NS1.Sign(t, "example.test.")
	h.NS2.SignLike(h.NS1)
	res = dnssec(t, e, "example.test", "A")
	if res.Findings[0].Severity != checks.SevInfo || finding(res, checks.SevInfo, "DNSSEC keys are published for example.test, but nothing points at them") == nil {
		t.Errorf("findings: %+v", res.Findings)
	}

	// Nothing signed at all: unsigned from the root down is still "unsigned"
	// only when the trust anchor matches; a wholly unsigned test root is broken.
	plain := testdns.NewHierarchy(t)
	res = dnssec(t, treeEngine(plain, plain.Resolver), "example.test", "A")
	if res.Findings[0].Severity != checks.SevError || !strings.Contains(res.Findings[0].Title, "the root zone publishes no DNSKEY records") {
		t.Errorf("unsigned root: %+v", res.Findings[0])
	}
}

func TestDNSSECOtherAnswers(t *testing.T) {
	h, e := signedTree(t)
	// A name that does not exist: the denial is signed.
	res := dnssec(t, e, "missing.example.test", "A")
	if res.Findings[0].Severity != checks.SevOK || finding(res, checks.SevInfo, "missing.example.test does not exist, and that answer is signed") == nil {
		t.Errorf("nxdomain: %+v", res.Findings)
	}
	res = dnssec(t, e, "example.test", "SRV")
	if res.Findings[0].Severity != checks.SevOK || finding(res, checks.SevInfo, "example.test has no records of that type, and that answer is signed") == nil {
		t.Errorf("nodata: %+v", res.Findings)
	}
	// An alias validates and points on to its target.
	res = dnssec(t, e, "alias.example.test", "A")
	if res.Findings[0].Severity != checks.SevOK || finding(res, checks.SevInfo, "alias.example.test is an alias for target.elsewhere.test") == nil {
		t.Errorf("cname: %+v", res.Findings)
	}
	// An unsigned denial from a signed zone is a broken link.
	h.NS1.Break(testdns.BreakNoSigs, true)
	h.NS2.Break(testdns.BreakNoSigs, true)
	res = dnssec(t, e, "missing.example.test", "A")
	if f := res.Findings[0]; f.Severity != checks.SevError || !strings.Contains(f.Title, "does not exist") {
		t.Errorf("unsigned denial: %+v", f)
	}
}

func TestDNSSECFailuresAndValidation(t *testing.T) {
	h, e := signedTree(t)
	var seen int
	if _, err := checks.DNSSEC(context.Background(), e, checks.DNSSECRequest{Name: "example.test"}, func(engine.Query) { seen++ }); err != nil || seen == 0 {
		t.Errorf("emit: %d, %v", seen, err)
	}
	before := len(h.Resolver.Seen())
	for _, bad := range []checks.DNSSECRequest{{Name: "bad name"}, {Name: ""}, {Name: "example.test", Type: "AXFR"}} {
		if _, err := checks.DNSSEC(context.Background(), e, bad, nil); err == nil {
			t.Errorf("%+v: expected an error", bad)
		}
	}
	if len(h.Resolver.Seen()) != before {
		t.Error("an invalid request sent a query")
	}
	h.NS1.SetRcode(5)
	h.NS2.SetRcode(5)
	res := dnssec(t, e, "example.test", "A")
	if finding(res, checks.SevError, "Could not reach the nameservers for example.test") == nil {
		t.Errorf("unreachable: %+v", res.Findings)
	}
}
