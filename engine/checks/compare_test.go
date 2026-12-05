package checks_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

// resolver makes a profile for a test server.
func resolver(name string, s *testdns.Server) engine.Profile {
	return engine.Profile{Name: name, Kind: engine.KindServer, Transport: "udp", Addresses: []string{s.Addr}}
}

// newEngine uses system as the system resolver, and its port for the
// authoritative servers it names.
func newEngine(system *testdns.Server) *engine.Engine {
	_, port, _ := net.SplitHostPort(system.Addr)
	return engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1, SystemServers: []string{system.Addr}, DNSPort: port})
}

func compare(t *testing.T, e *engine.Engine, name, typ string, profiles ...engine.Profile) *engine.Result {
	t.Helper()
	res, err := checks.Compare(context.Background(), e, checks.CompareRequest{Name: name, Type: typ, Profiles: profiles}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	return res
}

func tags(res *engine.Result) map[string]string {
	m := map[string]string{}
	for _, q := range res.Queries {
		m[q.Resolver] = strings.Join(q.Tags, ",")
	}
	return m
}

func finding(res *engine.Result, severity, titlePart string) *engine.Finding {
	for i, f := range res.Findings {
		if f.Severity == severity && strings.Contains(f.Title, titlePart) {
			return &res.Findings[i]
		}
	}
	return nil
}

func TestCompareAllAgree(t *testing.T) {
	a, b, c := testdns.Start(t), testdns.Start(t), testdns.Start(t)
	// Same records in a different order with different TTLs still agree.
	b.Set("example.test", "example.test. 60 IN NS ns2.example.test.", "example.test. 60 IN NS NS1.example.test.")
	res := compare(t, newEngine(a), "example.test", "NS", resolver("A", a), resolver("B", b), resolver("C", c))
	if res.Feature != "compare" || res.Target != "example.test" || len(res.Queries) != 3 {
		t.Fatalf("%+v", res)
	}
	for r, tg := range tags(res) {
		if tg != "" {
			t.Errorf("%s tagged %q", r, tg)
		}
	}
	if len(res.Findings) != 1 || finding(res, "ok", "All 3 resolvers that answered agree") == nil {
		t.Errorf("findings %+v", res.Findings)
	}
	for i, want := range []string{"A", "B", "C"} {
		if res.Queries[i].Resolver != want || res.Queries[i].Question != "example.test NS" {
			t.Errorf("query %d: %s %s", i, res.Queries[i].Resolver, res.Queries[i].Question)
		}
	}
}

// One resolver pointed at a filtering DNS server is highlighted and named.
func TestCompareFlagsBlackholeAnswer(t *testing.T) {
	a, b, filter := testdns.Start(t), testdns.Start(t), testdns.Start(t)
	filter.SetBlackhole(true)
	res := compare(t, newEngine(a), "example.test", "", resolver("One", a), resolver("Two", b), resolver("Filter", filter))
	got := tags(res)
	if got["One"] != "" || got["Two"] != "" || got["Filter"] != "differs,filtered" {
		t.Errorf("tags %v", got)
	}
	f := finding(res, "warn", "Filter looks filtered")
	if f == nil {
		t.Fatalf("no filtering finding: %+v", res.Findings)
	}
	why, _ := f.Evidence["why"].(map[string]any)
	if s, _ := why["Filter"].(string); !strings.Contains(s, "0.0.0.0") {
		t.Errorf("evidence %v", f.Evidence)
	}
	// The sources are the filtered resolver's own answer and the answers it
	// is held against, each in full.
	var from []engine.Source
	viaJSON(t, f.Evidence["sources"], &from)
	list := ""
	for _, s := range from {
		list += s.For + " <- " + s.Asked + ": " + strings.Join(s.Answer, " + ") + "; "
	}
	if want := "One <- example.test A: example.test. 300 A 192.0.2.10; Two <- example.test A: example.test. 300 A 192.0.2.10; Filter <- example.test A: example.test. 60 A 0.0.0.0; "; list != want {
		t.Errorf("sources:\n got %s\nwant %s", list, want)
	}
	if len(from) != 3 || !strings.Contains(from[2].Of, "(udp)") || !strings.HasPrefix(from[2].Of, "Filter ") {
		t.Errorf("who answered: %+v", from)
	}
	// The filtering finding explains the difference; it is not reported twice.
	if f.Explanation == "" || len(res.Findings) != 1 {
		t.Errorf("findings %+v", res.Findings)
	}
}

// A refusal or NXDOMAIN from one resolver only, while the rest return
// records, also looks filtered.
func TestCompareFlagsLoneRefusal(t *testing.T) {
	a, b := testdns.Start(t), testdns.Start(t)
	refuser, denier := testdns.Start(t), testdns.Start(t)
	refuser.SetRcode(dns.RcodeRefused)
	denier.SetRcode(dns.RcodeNameError)
	e := newEngine(a)
	res := compare(t, e, "example.test", "A", resolver("One", a), resolver("Two", b), resolver("Refuser", refuser))
	if got := tags(res); got["Refuser"] != "differs,filtered" || got["One"] != "" {
		t.Errorf("tags %v", got)
	}
	if f := finding(res, "warn", "Refuser looks filtered"); f == nil || !strings.Contains(f.Evidence["why"].(map[string]any)["Refuser"].(string), "REFUSED") {
		t.Errorf("findings %+v", res.Findings)
	}
	res = compare(t, e, "example.test", "A", resolver("One", a), resolver("Two", b), resolver("Denier", denier))
	if got := tags(res); got["Denier"] != "differs,filtered" {
		t.Errorf("tags %v", got)
	}
	// When every resolver says the name does not exist, nothing is filtered.
	res = compare(t, e, "missing.example.test", "A", resolver("One", a), resolver("Two", b))
	if finding(res, "warn", "filtered") != nil || finding(res, "ok", "agree") == nil {
		t.Errorf("NXDOMAIN everywhere: %+v", res.Findings)
	}
}

// A different real answer is a difference, not filtering.
func TestCompareDifferentAnswerIsNotFiltering(t *testing.T) {
	a, b, stale := testdns.Start(t), testdns.Start(t), testdns.Start(t)
	stale.Set("example.test", "example.test. 300 IN A 192.0.2.99")
	res := compare(t, newEngine(a), "example.test", "A", resolver("One", a), resolver("Two", b), resolver("Stale", stale))
	if got := tags(res); got["Stale"] != "differs" || got["One"] != "" {
		t.Errorf("tags %v", got)
	}
	f := finding(res, "info", "Stale gives a different answer from most resolvers")
	if f == nil || finding(res, "warn", "filtered") != nil {
		t.Fatalf("findings %+v", res.Findings)
	}
	groups, _ := f.Evidence["answers"].([]map[string]any)
	if len(groups) != 2 || groups[0]["answer"] != "A 192.0.2.10" || groups[1]["answer"] != "A 192.0.2.99" || groups[0]["reference"] != true {
		t.Errorf("evidence %+v", f.Evidence)
	}
}

// The authoritative servers are found from the zone's NS records, asked
// directly without recursion, and used as the reference when they agree.
func TestCompareUsesAuthoritativeAsReference(t *testing.T) {
	auth := testdns.Start(t)
	staleA, staleB := testdns.Start(t), testdns.Start(t)
	for _, s := range []*testdns.Server{staleA, staleB} {
		s.Set("www.example.test", "www.example.test. 300 IN A 192.0.2.99")
	}
	auth.Set("www.example.test", "www.example.test. 300 IN A 192.0.2.10")
	e := newEngine(auth)
	res := compare(t, e, "www.example.test", "A",
		engine.Profile{Name: "Authoritative", Kind: engine.KindAuthoritative}, resolver("Old1", staleA), resolver("Old2", staleB))
	if len(res.Queries) != 4 {
		t.Fatalf("%d queries: %+v", len(res.Queries), res.Queries)
	}
	if res.Queries[0].Resolver != "Authoritative: ns1.example.test" || res.Queries[1].Resolver != "Authoritative: ns2.example.test" {
		t.Errorf("authoritative rows %q %q", res.Queries[0].Resolver, res.Queries[1].Resolver)
	}
	for _, q := range res.Queries[:2] {
		if !q.OK() || strings.Contains(strings.Join(q.Flags, " "), "rd") {
			t.Errorf("authoritative query should be sent without recursion: %+v", q)
		}
	}
	// Two stale resolvers outnumber nothing: the authoritative answer is the reference.
	got := tags(res)
	if got["Old1"] != "differs" || got["Old2"] != "differs" || got["Authoritative: ns1.example.test"] != "" {
		t.Errorf("tags %v", got)
	}
	if finding(res, "info", "Old1 and Old2 give a different answer from the authoritative servers") == nil {
		t.Errorf("findings %+v", res.Findings)
	}
	// Discovery walked up from www.example.test to the zone, and all of it is logged.
	var log []string
	for _, l := range e.Log().Entries() {
		log = append(log, l.Question)
	}
	joined := strings.Join(log, "|")
	for _, want := range []string{"www.example.test NS", "example.test NS", "ns1.example.test A", "ns2.example.test A"} {
		if !strings.Contains(joined, want) {
			t.Errorf("request log is missing %q: %v", want, log)
		}
	}
}

func TestAuthoritative(t *testing.T) {
	srv := testdns.Start(t)
	e := newEngine(srv)
	zone, servers, err := checks.Authoritative(context.Background(), e, "_sip._tcp.example.test.")
	if err != nil || zone != "example.test." || len(servers) != 2 || servers[0].Host != "ns1.example.test" || servers[0].Addr != srv.Addr {
		t.Errorf("zone %q servers %+v err %v", zone, servers, err)
	}
	if _, _, err := checks.Authoritative(context.Background(), e, "nozone.invalid."); err == nil || !strings.Contains(err.Error(), "no zone above nozone.invalid") {
		t.Errorf("no zone: %v", err)
	}
	// When the authoritative servers cannot be found, Compare still runs
	// and reports that row as failed.
	res := compare(t, e, "nozone.invalid", "A", engine.Profile{Name: "Authoritative", Kind: engine.KindAuthoritative}, resolver("One", srv))
	if got := tags(res); got["Authoritative"] != "failed" {
		t.Errorf("tags %v", got)
	}
}

func TestCompareFailuresAndSkips(t *testing.T) {
	a, b := testdns.Start(t), testdns.Start(t)
	dead := engine.Profile{Name: "Dead", Kind: engine.KindServer, Transport: "udp", Addresses: []string{testdns.Silent(t)}}
	home := engine.Builtins()[1]
	e := newEngine(a)
	res := compare(t, e, "example.test", "A", resolver("One", a), home, dead, resolver("Two", b))
	if len(res.Queries) != 3 {
		t.Fatalf("an unset Home should be left out: %d queries", len(res.Queries))
	}
	if got := tags(res); got["Dead"] != "failed" || got["One"] != "" {
		t.Errorf("tags %v", got)
	}
	f := finding(res, "warn", "1 of 3 resolvers did not answer")
	if f == nil || !strings.Contains(f.Evidence["errors"].(map[string]any)["Dead"].(string), "no response from") {
		t.Errorf("findings %+v", res.Findings)
	}
	if finding(res, "ok", "All 2 resolvers that answered agree") == nil || finding(res, "info", "Home was left out") == nil {
		t.Errorf("findings %+v", res.Findings)
	}
	res = compare(t, e, "example.test", "A", dead)
	if finding(res, "error", "No resolver answered") == nil || len(res.Findings) != 1 {
		t.Errorf("all failed: %+v", res.Findings)
	}
}

func TestCompareStreamsAndValidates(t *testing.T) {
	a, b := testdns.Start(t), testdns.Start(t)
	e := newEngine(a)
	n := 0
	_, err := checks.Compare(context.Background(), e, checks.CompareRequest{Name: "192.0.2.10", Profiles: []engine.Profile{resolver("One", a), resolver("Two", b)}},
		func(q engine.Query) {
			n++
			if q.Question != "10.2.0.192.in-addr.arpa PTR" {
				t.Errorf("an IP address should be compared in reverse: %q", q.Question)
			}
		})
	if err != nil || n != 2 {
		t.Errorf("emitted %d, err %v", n, err)
	}
	before := len(a.Seen()) + len(b.Seen())
	for _, req := range []checks.CompareRequest{
		{Name: "bad name", Profiles: []engine.Profile{resolver("One", a)}},
		{Name: "example.test", Type: "NOPE", Profiles: []engine.Profile{resolver("One", a)}},
		{Name: "example.test"},
		{Name: "example.test", Profiles: []engine.Profile{engine.Builtins()[1]}},
		{Name: "example.test", Profiles: make([]engine.Profile, 41)},
	} {
		if _, err := checks.Compare(context.Background(), e, req, nil); err == nil {
			t.Errorf("accepted %+v", req)
		}
	}
	if after := len(a.Seen()) + len(b.Seen()); after != before {
		t.Errorf("invalid requests sent %d queries", after-before)
	}
}

// An alias is compared on its own. A nameserver that returns only the alias
// agrees with resolvers that follow it, and a resolver that reaches other
// addresses through the same alias is noted without being called different.
func TestCompareAliasIsComparedSeparatelyFromItsAddresses(t *testing.T) {
	alias := "cdn.example.test. 300 IN CNAME edge.other.test."
	auth := testdns.Start(t)
	auth.Set("cdn.example.test", alias) // the target is in another zone: alias only
	follows := func(addrs ...string) *testdns.Server {
		s := testdns.Start(t)
		s.Set("cdn.example.test", alias)
		var lines []string
		for _, a := range addrs {
			lines = append(lines, "edge.other.test. 30 IN A "+a)
		}
		s.Set("edge.other.test", lines...)
		return s
	}
	near1, near2 := follows("192.0.2.50", "192.0.2.51"), follows("192.0.2.51", "192.0.2.50")
	authoritative := engine.Profile{Name: "Authoritative", Kind: engine.KindAuthoritative}

	res := compare(t, newEngine(auth), "cdn.example.test", "A", authoritative, resolver("Near1", near1), resolver("Near2", near2))
	for r, tg := range tags(res) {
		if tg != "" {
			t.Errorf("%s tagged %q", r, tg)
		}
	}
	f := finding(res, "ok", "All 4 resolvers that answered agree")
	if f == nil || !strings.Contains(f.Explanation, "return only the alias") || len(res.Findings) != 1 {
		t.Fatalf("findings %+v", res.Findings)
	}

	far := follows("192.0.2.60")
	res = compare(t, newEngine(auth), "cdn.example.test", "A", authoritative, resolver("Near1", near1), resolver("Near2", near2), resolver("Far", far))
	got := tags(res)
	if got["Far"] != "other-addresses" || got["Near1"] != "" || got["Near2"] != "" || got["Authoritative: ns1.example.test"] != "" {
		t.Errorf("tags %v", got)
	}
	f = finding(res, "ok", "All 5 resolvers that answered return the same alias; Far reaches other addresses through it")
	if f == nil || f.Evidence["alias"] != "edge.other.test." || len(res.Findings) != 1 {
		t.Fatalf("findings %+v", res.Findings)
	}

	// A different alias is a real difference.
	moved := testdns.Start(t)
	moved.Set("cdn.example.test", "cdn.example.test. 300 IN CNAME old.other.test.")
	moved.Set("old.other.test", "old.other.test. 30 IN A 192.0.2.50")
	res = compare(t, newEngine(auth), "cdn.example.test", "A", authoritative, resolver("Near1", near1), resolver("Moved", moved))
	if got := tags(res); got["Moved"] != "differs" || got["Near1"] != "" {
		t.Errorf("tags %v", got)
	}
	if finding(res, "info", "Moved gives a different answer from the authoritative servers") == nil {
		t.Errorf("findings %+v", res.Findings)
	}
}
