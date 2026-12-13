package engine_test

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
	"dnsview/internal/testdns"
)

// A client subnet is sent with the question, and the result says what the
// server made of it.
func TestClientSubnet(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{})
	ask := func(s *testdns.Server, subnet string) engine.Query {
		req := engine.Request{Name: "example.test.", Type: dns.TypeA, Upstream: engine.Upstream{Transport: "udp", Addr: s.Addr}}
		if subnet != "" {
			req.Subnet = netip.MustParsePrefix(subnet)
		}
		q := e.Exchange(context.Background(), req)
		if !q.OK() || len(q.Answers) != 1 {
			t.Fatalf("%s: %+v", subnet, q)
		}
		return q
	}
	// A server that knows nothing of client subnets does not return the option.
	if q := ask(srv, "198.51.100.0/24"); q.Subnet == nil || q.Subnet.Sent != "198.51.100.0/24" || q.Subnet.Scope != -1 || q.Answers[0].Data != "192.0.2.10" {
		t.Errorf("ignoring server: %+v %+v", q.Subnet, q.Answers)
	}
	if q := ask(srv, ""); q.Subnet != nil {
		t.Errorf("no subnet sent, but the result has one: %+v", q.Subnet)
	}

	geo := testdns.Start(t)
	geo.SetForSubnet("198.51.100.0/24", "example.test. 60 IN A 192.0.2.77")
	if q := ask(geo, "198.51.100.0/24"); q.Subnet.Scope != 24 || q.Answers[0].Data != "192.0.2.77" {
		t.Errorf("matching subnet: %+v %+v", q.Subnet, q.Answers)
	}
	// Host bits are cleared before sending.
	if q := ask(geo, "198.51.100.200/24"); q.Subnet.Sent != "198.51.100.0/24" || q.Answers[0].Data != "192.0.2.77" {
		t.Errorf("host bits: %+v", q.Subnet)
	}
	if q := ask(geo, "203.0.113.0/24"); q.Subnet.Scope != 0 || q.Answers[0].Data != "192.0.2.10" {
		t.Errorf("other subnet: %+v %+v", q.Subnet, q.Answers)
	}
	if q := ask(geo, "2001:db8:1::/56"); q.Subnet.Scope != 0 || q.Subnet.Sent != "2001:db8:1::/56" {
		t.Errorf("IPv6 subnet: %+v", q.Subnet)
	}
}

// A session opens one connection and reuses it; without one, every
// question opens its own.
func TestSessionReusesTheConnection(t *testing.T) {
	srv := testdns.Start(t)
	// Ensure a measurable RTT even when loopback rounds to 0.0 ms.
	srv.SetLatency(time.Millisecond)
	var dials atomic.Int32
	e := engine.New(engine.Options{RootCAs: srv.Roots(), Timeout: time.Second,
		AddrMap: func(a string) string { dials.Add(1); return a }})
	for _, up := range []engine.Upstream{
		{Transport: "tcp", Addr: srv.Addr},
		{Transport: "dot", Addr: srv.DoT(t)},
		{Transport: "doh", Addr: srv.DoH(t, 0)},
		{Transport: "doq", Addr: srv.DoQ(t)},
		{Transport: "udp", Addr: srv.Addr},
	} {
		t.Run(up.Transport, func(t *testing.T) {
			s := e.NewSession()
			dials.Store(0)
			var first, later float64
			for i := 0; i < 4; i++ {
				q := e.Exchange(context.Background(), engine.Request{Name: "example.test.", Type: dns.TypeA, Upstream: up, Session: s, NoRetry: true})
				if !q.OK() || q.Attempts != 1 || len(q.Answers) != 1 || q.RTTMS <= 0 {
					t.Fatalf("question %d: %+v", i, q)
				}
				if i == 0 {
					first = q.RTTMS
				} else {
					later += q.RTTMS / 3
				}
			}
			classic := up.Transport == "tcp" || up.Transport == "dot"
			if classic && dials.Load() != 1 {
				t.Errorf("%d connections opened for 4 questions; want 1", dials.Load())
			}
			if up.Transport == "dot" && later >= first {
				t.Errorf("reused questions (%.2f ms) are no faster than the first (%.2f ms), which pays for the handshake", later, first)
			}
			// Closing the session is not the end of it: the next question reconnects.
			s.Close()
			if q := e.Exchange(context.Background(), engine.Request{Name: "example.test.", Type: dns.TypeA, Upstream: up, Session: s}); !q.OK() {
				t.Errorf("after Close: %s", q.Error)
			}
			s.Close()

			if classic {
				dials.Store(0)
				for i := 0; i < 3; i++ {
					e.Exchange(context.Background(), engine.Request{Name: "example.test.", Type: dns.TypeA, Upstream: up})
				}
				if dials.Load() != 3 {
					t.Errorf("without a session %d connections were opened for 3 questions", dials.Load())
				}
			}
		})
	}
}

// NoRetry sends a question once, whatever the engine's retry setting.
func TestNoRetry(t *testing.T) {
	e := engine.New(engine.Options{Timeout: 80 * time.Millisecond, Retries: 2})
	up := engine.Upstream{Transport: "udp", Addr: testdns.Silent(t)}
	if q := e.Exchange(context.Background(), engine.Request{Name: "example.test.", Type: dns.TypeA, Upstream: up}); q.Attempts != 3 {
		t.Errorf("with retries: %d attempts", q.Attempts)
	}
	q := e.Exchange(context.Background(), engine.Request{Name: "example.test.", Type: dns.TypeA, Upstream: up, NoRetry: true})
	if q.OK() || q.Attempts != 1 {
		t.Errorf("NoRetry: %d attempts, error %q", q.Attempts, q.Error)
	}
}
