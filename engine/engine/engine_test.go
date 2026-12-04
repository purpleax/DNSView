package engine_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"dnsview/engine"
	"dnsview/internal/testdns"
)

func lookup(t *testing.T, e *engine.Engine, req engine.LookupRequest) *engine.Result {
	t.Helper()
	res, err := e.Lookup(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("Lookup(%+v): %v", req, err)
	}
	return res
}

// Every record type the spec lists returns the right answer from a known zone.
func TestLookupEveryListedType(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	cases := []struct {
		name, typ, wantType, wantData string
	}{
		{"example.test", "A", "A", "192.0.2.10"},
		{"example.test", "AAAA", "AAAA", "2001:db8::10"},
		{"www.example.test", "CNAME", "CNAME", "example.test."},
		{"example.test", "MX", "MX", "10 mail.example.test."},
		{"example.test", "TXT", "TXT", `"v=spf1 -all"`},
		{"example.test", "NS", "NS", "ns1.example.test."},
		{"example.test", "SOA", "SOA", "ns1.example.test. hostmaster.example.test. 2026120401"},
		{"example.test", "CAA", "CAA", `0 issue "letsencrypt.org"`},
		{"_sip._tcp.example.test", "SRV", "SRV", "10 5 5060 sip.example.test."},
		{"10.2.0.192.in-addr.arpa", "PTR", "PTR", "example.test."},
		{"example.test", "HTTPS", "HTTPS", "alpn="},
		{"_dns.example.test", "SVCB", "SVCB", "dns.example.test."},
		{"example.test", "DS", "DS", "12345 13 2"},
		{"example.test", "DNSKEY", "DNSKEY", "257 3 13"},
		{"_443._tcp.example.test", "TLSA", "TLSA", "3 1 1"},
	}
	if len(cases) != len(engine.ListedTypes) {
		t.Fatalf("test covers %d types, engine lists %d", len(cases), len(engine.ListedTypes))
	}
	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			res := lookup(t, e, engine.LookupRequest{Name: c.name, Types: []string{c.typ}, Server: srv.Addr})
			q := res.Queries[0]
			if !q.OK() || q.Rcode != "NOERROR" {
				t.Fatalf("rcode %q error %q", q.Rcode, q.Error)
			}
			if len(q.Answers) == 0 {
				t.Fatal("no answers")
			}
			a := q.Answers[0]
			if a.Type != c.wantType || !strings.Contains(a.Data, c.wantData) {
				t.Errorf("got %s %q, want %s containing %q", a.Type, a.Data, c.wantType, c.wantData)
			}
			if a.TTL != 300 || a.Class != "IN" {
				t.Errorf("ttl %d class %s", a.TTL, a.Class)
			}
			if q.Question != c.name+" "+c.typ {
				t.Errorf("question %q", q.Question)
			}
		})
	}
}

func TestResponseDetail(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	res := lookup(t, e, engine.LookupRequest{Name: "example.test", Types: []string{"NS"}, Server: srv.Addr})
	if res.Feature != "lookup" || res.Target != "example.test" || res.Started.IsZero() || res.Findings == nil {
		t.Errorf("result header wrong: %+v", res)
	}
	q := res.Queries[0]
	if q.Server != srv.Addr || q.Transport != "udp" {
		t.Errorf("server %q transport %q", q.Server, q.Transport)
	}
	if strings.Join(q.Flags, " ") != "qr aa rd" {
		t.Errorf("flags %v, want qr aa rd", q.Flags)
	}
	if q.Size < 40 || q.Size > 512 {
		t.Errorf("size %d is not a plausible wire size", q.Size)
	}
	if q.RTTMS <= 0 || q.RTTMS > 1000 {
		t.Errorf("rtt %v", q.RTTMS)
	}
	if q.Truncated || q.Attempts != 1 || len(q.Answers) != 2 {
		t.Errorf("truncated %v attempts %d answers %d", q.Truncated, q.Attempts, len(q.Answers))
	}
	host, port, _ := strings.Cut(srv.Addr, ":")
	for _, want := range []string{"rcode: NOERROR", "ANSWER SECTION", "ns1.example.test.", ";; Query time:", ";; SERVER: " + host + "#" + port + " (UDP)", ";; MSG SIZE  rcvd:"} {
		if !strings.Contains(q.Raw, want) {
			t.Errorf("raw text is missing %q:\n%s", want, q.Raw)
		}
	}
}

func TestTypeByNumber(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	for _, typ := range []string{"65400", "TYPE65400", "type65400"} {
		res := lookup(t, e, engine.LookupRequest{Name: "example.test", Types: []string{typ}, Server: srv.Addr})
		q := res.Queries[0]
		if !q.OK() || len(q.Answers) != 1 || q.Answers[0].Type != "TYPE65400" || !strings.Contains(strings.ToLower(q.Answers[0].Data), "0a000001") {
			t.Errorf("%s: %+v", typ, q)
		}
	}
	// A number for a known type is the same as its name.
	res := lookup(t, e, engine.LookupRequest{Name: "example.test", Types: []string{"15"}, Server: srv.Addr})
	if q := res.Queries[0]; q.Question != "example.test MX" || len(q.Answers) != 1 {
		t.Errorf("type 15: %+v", q)
	}
}

func TestReverseLookup(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	for ip, wantQ := range map[string]string{
		"192.0.2.10":   "10.2.0.192.in-addr.arpa PTR",
		"2001:db8::10": "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa PTR",
	} {
		// The type is ignored for an IP address: it is always a reverse lookup.
		res := lookup(t, e, engine.LookupRequest{Name: ip, Types: []string{"A"}, Server: srv.Addr})
		q := res.Queries[0]
		if q.Question != wantQ {
			t.Errorf("%s: question %q, want %q", ip, q.Question, wantQ)
		}
		if len(q.Answers) != 1 || q.Answers[0].Data != "example.test." {
			t.Errorf("%s: answers %+v", ip, q.Answers)
		}
	}
}

func TestCNAMEIsFollowedInAnswer(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	q := lookup(t, e, engine.LookupRequest{Name: "www.example.test", Server: srv.Addr}).Queries[0]
	if len(q.Answers) != 2 || q.Answers[0].Type != "CNAME" || q.Answers[1].Type != "A" {
		t.Errorf("answers %+v", q.Answers)
	}
}

func TestNXDOMAINAndNoData(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	q := lookup(t, e, engine.LookupRequest{Name: "missing.example.test", Server: srv.Addr}).Queries[0]
	if q.Rcode != "NXDOMAIN" || !q.OK() || len(q.Answers) != 0 || len(q.Authority) != 1 || q.Authority[0].Type != "SOA" {
		t.Errorf("nxdomain: %+v", q)
	}
	q = lookup(t, e, engine.LookupRequest{Name: "example.test", Types: []string{"SRV"}, Server: srv.Addr}).Queries[0]
	if q.Rcode != "NOERROR" || len(q.Answers) != 0 || len(q.Authority) != 1 {
		t.Errorf("nodata: %+v", q)
	}
	q = lookup(t, e, engine.LookupRequest{Name: "refused.example.test", Server: srv.Addr}).Queries[0]
	if q.Rcode != "REFUSED" || !q.OK() {
		t.Errorf("refused: %+v", q)
	}
}

func TestTCPTransport(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	q := lookup(t, e, engine.LookupRequest{Name: "example.test", Server: srv.Addr, Transport: "tcp"}).Queries[0]
	if !q.OK() || q.Transport != "tcp" || len(q.Answers) != 1 || q.Truncated {
		t.Errorf("%+v", q)
	}
	if seen := srv.Seen(); len(seen) != 1 || seen[0] != "example.test. A tcp" {
		t.Errorf("server saw %v", seen)
	}
	if !strings.Contains(q.Raw, "(TCP)") {
		t.Errorf("raw footer should name TCP:\n%s", q.Raw)
	}
}

// A truncated UDP answer is retried over TCP, and the result says so.
func TestTruncationRetriesOverTCP(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	q := lookup(t, e, engine.LookupRequest{Name: "big.example.test", Types: []string{"TXT"}, Server: srv.Addr}).Queries[0]
	if !q.OK() {
		t.Fatal(q.Error)
	}
	if !q.Truncated || q.Transport != "tcp" || q.Attempts != 2 || len(q.Answers) != testdns.BigCount {
		t.Errorf("truncated %v transport %s attempts %d answers %d", q.Truncated, q.Transport, q.Attempts, len(q.Answers))
	}
	if q.Size < 1232 {
		t.Errorf("size %d should exceed the UDP buffer", q.Size)
	}
	want := []string{"big.example.test. TXT udp", "big.example.test. TXT tcp"}
	if seen := srv.Seen(); strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Errorf("server saw %v, want %v", seen, want)
	}
	log := e.Log().Entries()
	if len(log) != 2 || log[0].Transport != "udp" || log[1].Transport != "tcp" {
		t.Errorf("log %+v", log)
	}
}

// A server that never answers gives a clear message after the timeout and one
// retry, rather than hanging.
func TestTimeoutIsClearAndBounded(t *testing.T) {
	silent := testdns.Silent(t)
	e := engine.New(engine.Options{Timeout: 150 * time.Millisecond})
	start := time.Now()
	q := lookup(t, e, engine.LookupRequest{Name: "example.test", Server: silent}).Queries[0]
	took := time.Since(start)
	if q.OK() {
		t.Fatal("expected a failure")
	}
	if want := "no response from " + silent + " over UDP within 150ms (2 attempts)"; q.Error != want {
		t.Errorf("error %q, want %q", q.Error, want)
	}
	if q.Attempts != 2 || took < 280*time.Millisecond || took > 900*time.Millisecond {
		t.Errorf("attempts %d, took %v; want 2 attempts in about 300ms", q.Attempts, took)
	}
	if n := len(e.Log().Entries()); n != 2 {
		t.Errorf("log has %d entries, want one per attempt", n)
	}
}

func TestNoRetryWhenRetriesDisabled(t *testing.T) {
	e := engine.New(engine.Options{Timeout: 100 * time.Millisecond, Retries: -1})
	q := lookup(t, e, engine.LookupRequest{Name: "example.test", Server: testdns.Silent(t)}).Queries[0]
	if q.Attempts != 1 || strings.Contains(q.Error, "attempts") {
		t.Errorf("attempts %d error %q", q.Attempts, q.Error)
	}
}

func TestConnectionRefusedIsClear(t *testing.T) {
	closed := testdns.Closed(t)
	e := engine.New(engine.Options{Timeout: time.Second})
	q := lookup(t, e, engine.LookupRequest{Name: "example.test", Server: closed, Transport: "tcp"}).Queries[0]
	if !strings.Contains(q.Error, "refused the connection") || !strings.Contains(q.Error, closed) {
		t.Errorf("error %q", q.Error)
	}
}

func TestCancelledContext(t *testing.T) {
	e := engine.New(engine.Options{Timeout: 2 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := e.Lookup(ctx, engine.LookupRequest{Name: "example.test", Server: testdns.Silent(t)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Queries[0].OK() || time.Since(start) > time.Second {
		t.Errorf("should stop when the context ends: %+v after %v", res.Queries[0], time.Since(start))
	}
}

// Invalid input is rejected before any query is built or sent.
func TestInvalidInputSendsNothing(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	bad := []engine.LookupRequest{
		{Name: "", Server: srv.Addr},
		{Name: "   ", Server: srv.Addr},
		{Name: "exa mple.test", Server: srv.Addr},
		{Name: "example..test", Server: srv.Addr},
		{Name: "example.test; rm -rf /", Server: srv.Addr},
		{Name: "http://example.test/", Server: srv.Addr},
		{Name: "bü cher.example", Server: srv.Addr},
		{Name: "xn--a.example\u00e9\u0000", Server: srv.Addr},
		{Name: "\u202eevil.example", Server: srv.Addr},
		{Name: strings.Repeat("a", 64) + ".test", Server: srv.Addr},
		{Name: strings.Repeat("a.", 130) + "test", Server: srv.Addr},
		{Name: "example.test\nevil", Server: srv.Addr},
		{Name: "fe80::1%en0", Server: srv.Addr},
		{Name: "example.test", Types: []string{"NOPE"}, Server: srv.Addr},
		{Name: "example.test", Types: []string{"0"}, Server: srv.Addr},
		{Name: "example.test", Types: []string{"70000"}, Server: srv.Addr},
		{Name: "example.test", Types: []string{"AXFR"}, Server: srv.Addr},
		{Name: "example.test", Server: "ns1.example.test"},
		{Name: "example.test", Server: "9.9.9.9:0"},
		{Name: "example.test", Server: srv.Addr, Transport: "carrier-pigeon"},
	}
	for _, req := range bad {
		if res, err := e.Lookup(context.Background(), req, nil); err == nil {
			t.Errorf("Lookup(%q, types %v, server %q, transport %q) was accepted: %+v", req.Name, req.Types, req.Server, req.Transport, res)
		}
	}
	if n := len(srv.Seen()); n != 0 {
		t.Errorf("server received %d queries for invalid input", n)
	}
	if n := len(e.Log().Entries()); n != 0 {
		t.Errorf("request log has %d entries for invalid input", n)
	}
}

func TestValidNames(t *testing.T) {
	for in, want := range map[string]string{
		"Example.TEST":           "example.test.",
		"example.test.":          "example.test.",
		" example.test ":         "example.test.",
		"_dmarc.example.test":    "_dmarc.example.test.",
		"*.example.test":         "*.example.test.",
		"xn--bcher-kva.example":  "xn--bcher-kva.example.",
		"bücher.example":         "xn--bcher-kva.example.",
		"BÜCHER.example.":        "xn--bcher-kva.example.",
		"例え.テスト":                 "xn--r8jz45g.xn--zckzah.",
		"_dmarc.bücher.example":  "_dmarc.xn--bcher-kva.example.",
		"münchen。example":        "xn--mnchen-3ya.example.",
		".":                      ".",
		"com":                    "com.",
		"::ffff:192.0.2.10":      "10.2.0.192.in-addr.arpa.",
		"_443._tcp.example.test": "_443._tcp.example.test.",
	} {
		got, err := engine.ParseTarget(in)
		if err != nil || got.Name != want {
			t.Errorf("ParseTarget(%q) = %q, %v; want %q", in, got.Name, err, want)
		}
	}
}

func TestParseServer(t *testing.T) {
	for in, want := range map[string]string{
		"9.9.9.9":           "9.9.9.9:53",
		"9.9.9.9:5353":      "9.9.9.9:5353",
		"2620:fe::fe":       "[2620:fe::fe]:53",
		"[2620:fe::fe]:853": "[2620:fe::fe]:853",
	} {
		if got, err := engine.ParseServer(in); err != nil || got != want {
			t.Errorf("ParseServer(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// "All common types" runs every common type in parallel and streams each.
func TestAllCommonTypes(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	emitted := 0
	res, err := e.Lookup(context.Background(), engine.LookupRequest{Name: "example.test", All: true, Server: srv.Addr},
		func(engine.Query) { emitted++ })
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Queries) != len(engine.CommonTypes) || emitted != len(engine.CommonTypes) {
		t.Fatalf("%d queries, %d emitted, want %d", len(res.Queries), emitted, len(engine.CommonTypes))
	}
	for i, q := range res.Queries {
		want := "example.test " + engine.TypeName(engine.CommonTypes[i])
		if q.Question != want || !q.OK() {
			t.Errorf("query %d is %q (%s), want %q in order", i, q.Question, q.Error, want)
		}
	}
	if srv.Peak() < 2 {
		t.Logf("note: peak concurrency at the server was %d", srv.Peak())
	}
}

func TestQueriesRunInParallel(t *testing.T) {
	srv := testdns.Start(t)
	srv.Delay = 150 * time.Millisecond
	e := engine.New(engine.Options{})
	types := []string{"A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "DS"}
	start := time.Now()
	lookup(t, e, engine.LookupRequest{Name: "slow.example.test", Types: types, Server: srv.Addr})
	if took := time.Since(start); took > 600*time.Millisecond {
		t.Errorf("8 queries of 150ms took %v; they should overlap", took)
	}
	if srv.Peak() < 4 {
		t.Errorf("peak concurrency %d; expected the queries to overlap", srv.Peak())
	}
}

// The global cap limits how many queries are in flight at once.
func TestConcurrencyCap(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{Concurrency: 2})
	types := []string{"A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "DS"}
	res := lookup(t, e, engine.LookupRequest{Name: "slow.example.test", Types: types, Server: srv.Addr})
	for _, q := range res.Queries {
		if !q.OK() {
			t.Fatalf("%s: %s", q.Question, q.Error)
		}
	}
	if srv.Peak() > 2 {
		t.Errorf("peak concurrency %d exceeds the cap of 2", srv.Peak())
	}
}

func TestRequestLogRecordsEverythingSent(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	before := time.Now().Add(-time.Second)
	lookup(t, e, engine.LookupRequest{Name: "example.test", Types: []string{"MX"}, Server: srv.Addr})
	log := e.Log().Entries()
	if len(log) != 1 {
		t.Fatalf("log has %d entries", len(log))
	}
	if g := log[0]; g.Destination != srv.Addr || g.Transport != "udp" || g.Question != "example.test MX" || g.Time.Before(before) {
		t.Errorf("entry %+v", g)
	}
}

func TestRequestLogIsBounded(t *testing.T) {
	l := engine.NewRequestLog(3)
	for _, q := range []string{"a", "b", "c", "d", "e"} {
		l.Add(engine.LogEntry{Question: q})
	}
	got := l.Entries()
	if len(got) != 3 || got[0].Question != "c" || got[2].Question != "e" {
		t.Errorf("%+v", got)
	}
}

// With several system resolvers, a dead first one does not fail the lookup.
func TestSystemResolverFallsThrough(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{Timeout: 100 * time.Millisecond, Retries: -1, SystemServers: []string{testdns.Silent(t), srv.Addr}})
	q := lookup(t, e, engine.LookupRequest{Name: "example.test"}).Queries[0]
	if !q.OK() || q.Server != srv.Addr {
		t.Errorf("%+v", q)
	}
}
