package engine_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"dnsview/engine"
	"dnsview/internal/testdns"
)

// The same query succeeds over UDP, TCP, DNS over TLS, DNS over HTTPS and
// DNS over QUIC.
func TestEveryTransport(t *testing.T) {
	srv := testdns.Start(t)
	// Ensure a measurable RTT even when loopback rounds to 0.0 ms.
	srv.SetLatency(time.Millisecond)
	e := engine.New(engine.Options{RootCAs: srv.Roots()})
	cases := []struct{ transport, spec, sawAs string }{
		{"udp", srv.Addr, "udp"},
		{"tcp", "tcp://" + srv.Addr, "tcp"},
		{"dot", "tls://" + srv.DoT(t), "dot"},
		{"doh", "https://" + srv.DoH(t, 0) + "/dns-query", "doh"},
		{"doq", "quic://" + srv.DoQ(t), "doq"},
	}
	for _, c := range cases {
		t.Run(c.transport, func(t *testing.T) {
			q := lookup(t, e, engine.LookupRequest{Name: "example.test", Types: []string{"MX"}, Server: c.spec}).Queries[0]
			if !q.OK() {
				t.Fatal(q.Error)
			}
			if q.Transport != c.transport || q.Rcode != "NOERROR" || len(q.Answers) != 1 || q.Answers[0].Data != "10 mail.example.test." {
				t.Errorf("%+v", q)
			}
			if q.Size < 40 || q.RTTMS <= 0 || q.Attempts != 1 {
				t.Errorf("size %d rtt %v attempts %d", q.Size, q.RTTMS, q.Attempts)
			}
			if !strings.Contains(q.Raw, "("+strings.ToUpper(c.transport)+")") {
				t.Errorf("raw footer should name the transport:\n%s", q.Raw)
			}
			seen := srv.Seen()
			if last := seen[len(seen)-1]; last != "example.test. MX "+c.sawAs {
				t.Errorf("server saw %q", last)
			}
		})
	}
	// Every send is in the request log with its transport.
	var got []string
	for _, l := range e.Log().Entries() {
		got = append(got, l.Transport)
	}
	if strings.Join(got, ",") != "udp,tcp,dot,doh,doq" {
		t.Errorf("log transports %v", got)
	}
}

// A certificate that cannot be verified fails with a clear message and is
// not retried.
func TestEncryptedTransportsVerifyTheCertificate(t *testing.T) {
	srv := testdns.Start(t)
	untrusting := engine.New(engine.Options{Timeout: time.Second})
	trusting := engine.New(engine.Options{Timeout: time.Second, RootCAs: srv.Roots()})
	specs := map[string]string{
		"dot": "tls://" + srv.DoT(t),
		"doh": "https://" + srv.DoH(t, 0),
		"doq": "quic://" + srv.DoQ(t),
	}
	for name, spec := range specs {
		q := lookup(t, untrusting, engine.LookupRequest{Name: "example.test", Server: spec}).Queries[0]
		if q.OK() || !strings.Contains(q.Error, "certificate") || !strings.Contains(q.Error, "could not be verified") || q.Attempts != 1 {
			t.Errorf("%s with an untrusted certificate: attempts %d, error %q", name, q.Attempts, q.Error)
		}
		// Trusted authority, wrong name.
		p, err := engine.ParseResolverSpec(spec)
		if err != nil {
			t.Fatal(err)
		}
		p.ServerName = "other.test"
		q = lookup(t, trusting, engine.LookupRequest{Name: "example.test", Profile: &p}).Queries[0]
		if q.OK() || !strings.Contains(q.Error, `for "other.test"`) {
			t.Errorf("%s with the wrong name: %q", name, q.Error)
		}
		// Trusted authority, right name.
		p.ServerName = "dns.test"
		q = lookup(t, trusting, engine.LookupRequest{Name: "example.test", Profile: &p}).Queries[0]
		if !q.OK() || q.ServerName != "dns.test" {
			t.Errorf("%s as dns.test: %+v", name, q)
		}
	}
	if n := len(srv.Seen()); n != 3 {
		t.Errorf("server answered %d queries; only the 3 verified ones should get through", n)
	}
}

func TestDoHNonDNSAnswerIsClear(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{RootCAs: srv.Roots()})
	q := lookup(t, e, engine.LookupRequest{Name: "example.test", Server: "https://" + srv.DoH(t, 404)}).Queries[0]
	if q.OK() || !strings.Contains(q.Error, "answered HTTP 404 instead of a DNS response") || q.Attempts != 1 {
		t.Errorf("attempts %d error %q", q.Attempts, q.Error)
	}
}

func TestEncryptedTransportTimeout(t *testing.T) {
	e := engine.New(engine.Options{Timeout: 150 * time.Millisecond, Retries: -1})
	silent := testdns.Silent(t)
	start := time.Now()
	q := lookup(t, e, engine.LookupRequest{Name: "example.test", Server: "quic://" + silent}).Queries[0]
	if q.OK() || !strings.Contains(q.Error, "no response from "+silent+" over DNS over QUIC") || time.Since(start) > 2*time.Second {
		t.Errorf("after %v: %q", time.Since(start), q.Error)
	}
}

// A resolver given by hostname is looked up through the system resolver,
// and that lookup is in the request log.
func TestResolverByHostname(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{RootCAs: srv.Roots(), SystemServers: []string{srv.Addr}})
	_, port, _ := net.SplitHostPort(srv.DoT(t))
	q := lookup(t, e, engine.LookupRequest{Name: "example.test", Server: "tls://ns1.example.test:" + port}).Queries[0]
	if !q.OK() || q.Server != "127.0.0.1:"+port || q.ServerName != "ns1.example.test" {
		t.Fatalf("%+v", q)
	}
	log := e.Log().Entries()
	if len(log) != 2 || log[0].Question != "ns1.example.test A" || log[0].Destination != srv.Addr ||
		log[1].Destination != "127.0.0.1:"+port+" (ns1.example.test)" || log[1].Transport != "dot" {
		t.Errorf("log %+v", log)
	}
	_, err := e.Lookup(context.Background(), engine.LookupRequest{Name: "example.test", Server: "tls://missing.example.test"}, nil)
	if err == nil || !strings.Contains(err.Error(), "missing.example.test has no address") {
		t.Errorf("unknown resolver hostname: %v", err)
	}
}

func TestParseResolverSpec(t *testing.T) {
	type want struct{ transport, addr, path string }
	for in, w := range map[string]want{
		"9.9.9.9":                         {"udp", "9.9.9.9", ""},
		"9.9.9.9:5353":                    {"udp", "9.9.9.9:5353", ""},
		"2620:fe::fe":                     {"udp", "2620:fe::fe", ""},
		"[2620:fe::fe]:853":               {"udp", "[2620:fe::fe]:853", ""},
		"udp://9.9.9.9":                   {"udp", "9.9.9.9", ""},
		"TCP://9.9.9.9":                   {"tcp", "9.9.9.9", ""},
		"tls://dns.quad9.net":             {"dot", "dns.quad9.net", ""},
		"tls://DNS.Quad9.net:8853/":       {"dot", "dns.quad9.net:8853", ""},
		"quic://dns.quad9.net":            {"doq", "dns.quad9.net", ""},
		"https://dns.quad9.net":           {"doh", "dns.quad9.net", ""},
		"https://dns.quad9.net/dns-query": {"doh", "dns.quad9.net", "/dns-query"},
		"https://9.9.9.9:8443/q":          {"doh", "9.9.9.9:8443", "/q"},
		"router.lan":                      {"udp", "router.lan", ""},
	} {
		p, err := engine.ParseResolverSpec(in)
		if err != nil || p.Transport != w.transport || len(p.Addresses) != 1 || p.Addresses[0] != w.addr || p.Path != w.path || p.Kind != engine.KindServer {
			t.Errorf("ParseResolverSpec(%q) = %+v, %v; want %+v", in, p, err, w)
		}
	}
	for _, bad := range []string{"", "ftp://9.9.9.9", "tls://", "9.9.9.9:0", "9.9.9.9:70000", "a b", "https://dns.test/a b", "https://dns.test/q?x=1", "_x.test", "*.test", "tls://user@host"} {
		if p, err := engine.ParseResolverSpec(bad); err == nil {
			t.Errorf("ParseResolverSpec(%q) was accepted: %+v", bad, p)
		}
	}
}

// The built-in profiles only point at addresses SPEC.md lists.
func TestBuiltinsMatchTheSpec(t *testing.T) {
	allowed := map[string]bool{
		"8.8.8.8": true, "8.8.4.4": true, "dns.google": true,
		"9.9.9.9": true, "149.112.112.112": true, "dns.quad9.net": true,
		"208.67.222.222": true, "208.67.220.220": true, "doh.opendns.com": true,
		"dns.opendns.com": true, // approved on 4 December 2026 for OpenDNS over TLS
	}
	ids := map[string]bool{}
	var defaults []string
	for _, p := range engine.Builtins() {
		if ids[p.ID] || !p.Builtin {
			t.Errorf("profile %q is duplicated or not marked built-in", p.ID)
		}
		ids[p.ID] = true
		if p.Default {
			defaults = append(defaults, p.ID)
		}
		for _, a := range append(append([]string{}, p.Addresses...), p.ServerName) {
			if a != "" && !allowed[a] {
				t.Errorf("profile %q uses %q, which SPEC.md does not list", p.ID, a)
			}
		}
		if v, err := engine.ValidateProfile(p); err != nil || v.Transport != p.Transport {
			t.Errorf("profile %q does not validate: %v", p.ID, err)
		}
		if p.Kind == engine.KindServer && p.ID != "home" && p.Operator == "" {
			t.Errorf("public profile %q has no operator for the privacy note", p.ID)
		}
	}
	if got := strings.Join(defaults, ","); got != "system,home,authoritative,google,quad9,opendns" {
		t.Errorf("default set %q", got)
	}
	for _, id := range []string{"google-dot", "google-doh", "quad9-dot", "quad9-doh", "quad9-doq", "opendns-dot", "opendns-doh", "google-tcp"} {
		if !ids[id] {
			t.Errorf("missing built-in %q", id)
		}
	}
	home := engine.Builtins()[1]
	if home.ID != "home" || home.Usable() {
		t.Errorf("Home should start empty and unusable: %+v", home)
	}
	if _, err := engine.New(engine.Options{}).Resolve(context.Background(), home); err == nil || !strings.Contains(err.Error(), "no address yet") {
		t.Errorf("resolving empty Home: %v", err)
	}
}
