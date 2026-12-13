package checks_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

// treeEngine uses the hierarchy's stand-in as the system resolver and sends
// every made-up address to its local server.
func treeEngine(h *testdns.Hierarchy, system *testdns.Server) *engine.Engine {
	return engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1,
		SystemServers: []string{system.Addr}, AddrMap: h.AddrMap})
}

func trace(t *testing.T, e *engine.Engine, name, typ string) *engine.Result {
	t.Helper()
	res, err := checks.Trace(context.Background(), e, checks.TraceRequest{Name: name, Type: typ}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "trace" || len(res.Findings) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	requireSourced(t, res)
	return res
}

func tagged(res *engine.Result, tag string) []engine.Query {
	var out []engine.Query
	for _, q := range res.Queries {
		for _, tg := range q.Tags {
			if tg == tag {
				out = append(out, q)
			}
		}
	}
	return out
}

// route is the walk as "asked@zone:result" steps, from the outcome's evidence.
func route(t *testing.T, res *engine.Result) string {
	t.Helper()
	path, ok := res.Findings[0].Evidence["path"].([]map[string]any)
	if !ok {
		t.Fatalf("the first finding has no path: %+v", res.Findings[0])
	}
	var steps []string
	for _, s := range path {
		steps = append(steps, fmt.Sprintf("%v@%v:%v", s["asked"], s["zone"], s["result"]))
	}
	return strings.Join(steps, " ")
}

func TestTraceWalksFromRootToAnswer(t *testing.T) {
	h := testdns.NewHierarchy(t)
	// Ensure a measurable RTT even when loopback rounds to 0.0 ms.
	for _, server := range []*testdns.Server{h.Root, h.TLD, h.NS1, h.NS2} {
		server.SetLatency(time.Millisecond)
	}
	res := trace(t, treeEngine(h, h.Resolver), "example.test", "A")

	want := "System resolver@.:roots a.root@.:referral a.nic.test@test:referral ns1.example.test@example.test:answer"
	if got := route(t, res); got != want {
		t.Errorf("route:\n got %s\nwant %s", got, want)
	}
	hops := tagged(res, checks.TagHop)
	if len(hops) != 3 {
		t.Fatalf("want 3 hops, got %d", len(hops))
	}
	// Each hop shows the address asked for, not the local one it was sent to.
	for i, addr := range []string{testdns.RootIP, testdns.TLDIP, testdns.NS1IP} {
		if hops[i].Server != addr+":53" {
			t.Errorf("hop %d server = %s, want %s:53", i, hops[i].Server, addr)
		}
		if hops[i].RTTMS <= 0 {
			t.Errorf("hop %d has no response time", i)
		}
	}
	// A referral carries the next zone's nameservers and their glue.
	if ns, glue := hops[1].Authority, hops[1].Additional; len(ns) != 2 || len(glue) != 2 || ns[0].Data != "ns1.example.test." || glue[0].Data != testdns.NS1IP {
		t.Errorf("referral from test: authority %v additional %v", ns, glue)
	}
	// Recursion is off on the way down: every server only speaks for itself.
	for _, q := range hops {
		for _, f := range q.Flags {
			if f == "rd" {
				t.Errorf("%s was asked with recursion on", q.Resolver)
			}
		}
	}
	if f := finding(res, checks.SevOK, "example.test A was answered by ns1.example.test"); f == nil || !strings.Contains(f.Explanation, "the root → test → example.test") || !strings.Contains(f.Explanation, "A 192.0.2.10") {
		t.Errorf("outcome: %+v", res.Findings[0])
	}
	if len(tagged(res, checks.TagCheck)) != 2 || len(tagged(res, checks.TagLame)) != 0 {
		t.Errorf("nameserver check: %v", tags(res))
	}
	if finding(res, checks.SevOK, "All 2 nameservers for example.test answer for the zone") == nil {
		t.Errorf("findings: %+v", res.Findings)
	}
	// Only the nameservers on the path heard the question.
	if n := len(h.NS2.Seen()); n != 1 {
		t.Errorf("ns2 should only get the SOA check, saw %v", h.NS2.Seen())
	}
	// The outcome rests on each step of the walk: who was asked and what
	// came back, the referrals included.
	requireSourced(t, res)
	src := findingSources(t, res.Findings[0])
	if len(src) != 4 {
		t.Fatalf("outcome sources: %+v", src)
	}
	if got := src[2]; got.For != "test" || got.Asked != "example.test A" || !strings.Contains(got.Of, "a.nic.test "+testdns.TLDIP+":53 (udp)") ||
		len(got.Answer) < 2 || got.Answer[0] != "example.test. 300 NS ns1.example.test." {
		t.Errorf("referral source: %+v", got)
	}
	if got := src[3]; got.For != "example.test" || len(got.Answer) != 1 || got.Answer[0] != "example.test. 300 A 192.0.2.10" {
		t.Errorf("answer source: %+v", got)
	}
	// The nameserver check rests on each nameserver's own SOA reply.
	src = findingSources(t, *finding(res, checks.SevOK, "All 2 nameservers"))
	if len(src) != 2 || src[0].For != "ns1.example.test" || src[0].Asked != "example.test SOA" || !strings.Contains(src[0].Answer[0], " SOA ") {
		t.Errorf("nameserver sources: %+v", src)
	}
}

// findingSources reads the sources a finding rests on.
func findingSources(t *testing.T, f engine.Finding) []engine.Source {
	t.Helper()
	src, _ := f.Evidence[checks.EvSources].([]engine.Source)
	return src
}

// plainJargon are terms the plain wording of a finding must not use.
var plainJargon = []string{"CNAME", "NXDOMAIN", "SERVFAIL", "NOERROR", "TTL", "RRSIG", "DNSKEY", "NSEC", "SOA", "EDNS", "TXT record", "MX record", "A record", "AAAA", "rcode", "glue", "delegation", "authoritative", "resolver", "apex", "ASN", "PTR"}

// requirePlainFinding fails when a finding has no plain wording, or wording
// that leans on DNS terms.
func requirePlainFinding(t *testing.T, f engine.Finding) {
	t.Helper()
	if strings.TrimSpace(f.Plain) == "" {
		t.Errorf("finding %q has no plain wording", f.Title)
		return
	}
	if f.Plain == f.Explanation || f.Plain == f.Title {
		t.Errorf("finding %q repeats itself as its plain wording", f.Title)
	}
	if !strings.HasSuffix(f.Plain, ".") {
		t.Errorf("plain wording of %q does not end a sentence: %q", f.Title, f.Plain)
	}
	for _, w := range plainJargon {
		if strings.Contains(f.Plain, w) {
			t.Errorf("plain wording of %q uses %q: %q", f.Title, w, f.Plain)
		}
	}
}

// requireSourced fails when a finding does not say what it rests on.
func requireSourced(t *testing.T, res *engine.Result) {
	t.Helper()
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
		src := findingSources(t, f)
		if len(src) == 0 {
			t.Errorf("finding %q has no sources", f.Title)
		}
		for _, s := range src {
			if s.Asked == "" || s.Of == "" || len(s.Answer) == 0 {
				t.Errorf("finding %q has an incomplete source: %+v", f.Title, s)
			}
		}
	}
}

func TestTraceFlagsLameNameserver(t *testing.T) {
	for name, breakIt := range map[string]func(h *testdns.Hierarchy, t *testing.T){
		"refuses": func(h *testdns.Hierarchy, t *testing.T) { h.NS2.SetRcode(5) },
		"silent": func(h *testdns.Hierarchy, t *testing.T) {
			h.Map(testdns.NS2IP, &testdns.Server{Addr: testdns.Silent(t)})
		},
		"not the zone": func(h *testdns.Hierarchy, t *testing.T) { h.Map(testdns.NS2IP, h.TLD) },
	} {
		t.Run(name, func(t *testing.T) {
			h := testdns.NewHierarchy(t)
			breakIt(h, t)
			res := trace(t, treeEngine(h, h.Resolver), "example.test", "A")
			f := finding(res, checks.SevWarn, "ns2.example.test is lame for example.test")
			if f == nil {
				t.Fatalf("no lame finding: %+v", res.Findings)
			}
			rows := f.Evidence["nameservers"].([]map[string]any)
			if rows[0]["status"] != "ok" || rows[1]["status"] != "lame" || rows[1]["why"] == "" {
				t.Errorf("evidence: %v", rows)
			}
			lame := tagged(res, checks.TagLame)
			if len(lame) != 1 || lame[0].Resolver != "ns2.example.test" {
				t.Errorf("lame queries: %+v", lame)
			}
			// The answer itself still came from the working server.
			if finding(res, checks.SevOK, "was answered by ns1.example.test") == nil {
				t.Errorf("findings: %+v", res.Findings)
			}
		})
	}
}

func TestTraceTriesNextServerAndReportsAllLame(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.NS1.SetRcode(5)
	res := trace(t, treeEngine(h, h.Resolver), "example.test", "A")
	if finding(res, checks.SevOK, "was answered by ns2.example.test") == nil {
		t.Fatalf("should have moved on to ns2: %+v", res.Findings)
	}
	if finding(res, checks.SevWarn, "1 nameserver on the way gave no usable response") == nil ||
		finding(res, checks.SevWarn, "ns1.example.test is lame") == nil {
		t.Errorf("findings: %+v", res.Findings)
	}

	h.NS2.SetRcode(5)
	res = trace(t, treeEngine(h, h.Resolver), "example.test", "A")
	f := finding(res, checks.SevError, "The trace stopped at example.test")
	if f == nil || !strings.Contains(f.Explanation, "ns1.example.test answered REFUSED") {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if got := route(t, res); !strings.HasSuffix(got, "<nil>@example.test:failed") {
		t.Errorf("route: %s", got)
	}
}

func TestTraceEndings(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)

	// An alias out of the zone ends the trace and names what to trace next.
	res := trace(t, e, "alias.example.test", "A")
	f := finding(res, checks.SevInfo, "alias.example.test is an alias for target.elsewhere.test")
	if f == nil || f.Evidence["cname"] != "target.elsewhere.test" || !strings.Contains(f.Explanation, "trace target.elsewhere.test") {
		t.Errorf("cname: %+v", res.Findings)
	}
	if !strings.HasSuffix(route(t, res), "@example.test:cname") {
		t.Errorf("route: %s", route(t, res))
	}
	// An alias the server can follow is an answer, shown with the alias.
	res = trace(t, e, "www.example.test", "A")
	if f := finding(res, checks.SevOK, "www.example.test A was answered"); f == nil || !strings.Contains(f.Explanation, "CNAME example.test., A 192.0.2.10") {
		t.Errorf("followed cname: %+v", res.Findings)
	}

	res = trace(t, e, "missing.example.test", "A")
	if finding(res, checks.SevWarn, "missing.example.test does not exist") == nil {
		t.Errorf("nxdomain: %+v", res.Findings)
	}
	res = trace(t, e, "example.test", "SRV")
	if finding(res, checks.SevInfo, "example.test exists but has no SRV records") == nil {
		t.Errorf("nodata: %+v", res.Findings)
	}
	// A name that ends at the root has no delegation to check.
	res = trace(t, e, "nothere", "A")
	if finding(res, checks.SevWarn, "nothere does not exist") == nil || len(tagged(res, checks.TagCheck)) != 0 {
		t.Errorf("root nxdomain: %+v", res.Findings)
	}
	// An IP address is traced as its reverse name.
	res = trace(t, e, "192.0.2.10", "")
	if len(res.Queries) == 0 || res.Queries[0].Question != ". NS" || tagged(res, checks.TagHop)[0].Question != "10.2.0.192.in-addr.arpa PTR" {
		t.Errorf("reverse: %+v", res.Queries)
	}
}

func TestTraceFallsBackToRootHints(t *testing.T) {
	for name, system := range map[string]func(t *testing.T) *testdns.Server{
		"refused":    func(t *testing.T) *testdns.Server { s := testdns.Start(t); s.SetRcode(5); return s },
		"no records": func(t *testing.T) *testdns.Server { return testdns.StartZone(t, "other. 300 IN A 192.0.2.1") },
		"silent":     func(t *testing.T) *testdns.Server { return &testdns.Server{Addr: testdns.Silent(t)} },
	} {
		t.Run(name, func(t *testing.T) {
			h := testdns.NewHierarchy(t)
			// The first server in the built-in list leads to the test root.
			h.Map(engine.RootHints[0].IPv4, h.Root)
			res := trace(t, treeEngine(h, system(t)), "example.test", "A")
			f := finding(res, checks.SevInfo, "Started from the built-in list of root servers")
			if f == nil || f.Evidence["why"] == "" {
				t.Fatalf("no hints finding: %+v", res.Findings)
			}
			want := "Built-in root hints@.:hints a.root-servers.net@.:referral a.nic.test@test:referral ns1.example.test@example.test:answer"
			if got := route(t, res); got != want {
				t.Errorf("route:\n got %s\nwant %s", got, want)
			}
			if hop := tagged(res, checks.TagHop)[0]; hop.Server != engine.RootHints[0].IPv4+":53" {
				t.Errorf("first hop went to %s", hop.Server)
			}
		})
	}
}

func TestRootHintsAreComplete(t *testing.T) {
	if len(engine.RootHints) != 13 {
		t.Fatalf("want 13 root servers, got %d", len(engine.RootHints))
	}
	for i, r := range engine.RootHints {
		if r.Host != string(rune('a'+i))+".root-servers.net" || !strings.Contains(r.IPv4, ".") || !strings.Contains(r.IPv6, ":") {
			t.Errorf("bad entry %+v", r)
		}
	}
}

func TestTraceLooksUpNameserversWithoutGlue(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.TLD.Delegate("elsewhere.test.", "elsewhere.test. 300 IN NS ns1.example.test.")
	h.NS1.Set("elsewhere.test", "elsewhere.test. 300 IN A 192.0.2.77")
	h.NS1.Set("elsewhere.test", "elsewhere.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 7 7200 3600 1209600 300")
	res := trace(t, treeEngine(h, h.Resolver), "elsewhere.test", "A")
	if finding(res, checks.SevOK, "elsewhere.test A was answered by ns1.example.test") == nil {
		t.Fatalf("findings: %+v", res.Findings)
	}
	// The address came from the system resolver, and the log shows that.
	asked := false
	for _, s := range h.Resolver.Seen() {
		asked = asked || s == "ns1.example.test. A udp"
	}
	if !asked {
		t.Errorf("resolver saw %v", h.Resolver.Seen())
	}
}

func TestTraceStreamsValidatesAndLogs(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	var seen []string
	res, err := checks.Trace(context.Background(), e, checks.TraceRequest{Name: "example.test"}, func(q engine.Query) { seen = append(seen, q.Resolver) })
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(res.Queries) || seen[0] != "System resolver" || seen[1] != "a.root" {
		t.Errorf("emitted %v for %d queries", seen, len(res.Queries))
	}
	// Everything sent is in the request log, under the address asked for.
	if n := len(e.Log().Entries()); n != len(res.Queries)+1 { // +1: a.root's address lookup
		t.Errorf("log has %d entries for %d queries", n, len(res.Queries))
	}
	before := len(h.Resolver.Seen())
	for _, bad := range []checks.TraceRequest{{Name: "bad name"}, {Name: ""}, {Name: "example.test", Type: "AXFR"}, {Name: "example.test", Type: "NOPE"}} {
		if _, err := checks.Trace(context.Background(), e, bad, nil); err == nil {
			t.Errorf("%+v: expected an error", bad)
		}
	}
	if len(h.Resolver.Seen()) != before {
		t.Error("an invalid request sent a query")
	}
}
