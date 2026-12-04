// Package testdns is a small authoritative DNS server on 127.0.0.1 for tests,
// so the whole suite passes with the network off.
package testdns

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnstest"
	"codeberg.org/miekg/dns/dnsutil"
)

// Zone is the test data: one record of every type dnsview lists, plus the
// odd cases the engine has to handle.
var Zone = []string{
	"example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 2026120401 7200 3600 1209600 300",
	"example.test. 300 IN NS ns1.example.test.",
	"example.test. 300 IN NS ns2.example.test.",
	"example.test. 300 IN A 192.0.2.10",
	"example.test. 300 IN AAAA 2001:db8::10",
	"example.test. 300 IN MX 10 mail.example.test.",
	`example.test. 300 IN TXT "v=spf1 -all"`,
	`example.test. 300 IN CAA 0 issue "letsencrypt.org"`,
	"example.test. 300 IN HTTPS 1 . alpn=h2,h3",
	"example.test. 300 IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
	"example.test. 300 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
	"example.test. 300 IN TYPE65400 \\# 4 0a000001",
	"www.example.test. 300 IN CNAME example.test.",
	"_sip._tcp.example.test. 300 IN SRV 10 5 5060 sip.example.test.",
	"_dns.example.test. 300 IN SVCB 1 dns.example.test. alpn=dot",
	"_443._tcp.example.test. 300 IN TLSA 3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
	"10.2.0.192.in-addr.arpa. 300 IN PTR example.test.",
	"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. 300 IN PTR example.test.",
	`ctl.example.test. 300 IN TXT "<script>alert(1)</script>"`,
}

// Special names:
//
//	big.example.test      TXT is truncated over UDP and complete over TCP
//	slow.example.test     answers after Delay
//	refused.example.test  answers REFUSED
//	anything else unknown answers NXDOMAIN
const (
	BigName     = "big.example.test."
	SlowName    = "slow.example.test."
	RefusedName = "refused.example.test."
	BigCount    = 40
)

// Server is a running test server reachable at Addr over UDP and TCP.
type Server struct {
	Addr string
	// Delay is how long SlowName takes to answer.
	Delay time.Duration

	records map[string][]dns.RR // key: lowercase name + "|" + type
	names   map[string]bool
	soa     dns.RR

	active, peak atomic.Int32
	mu           sync.Mutex
	seen         []string
}

// Start runs a server on a free port for the life of the test.
func Start(t testing.TB) *Server {
	t.Helper()
	s := &Server{records: map[string][]dns.RR{}, names: map[string]bool{}, Delay: 60 * time.Millisecond}
	for _, line := range Zone {
		rr, err := dns.New(line)
		if err != nil {
			t.Fatalf("testdns: bad zone line %q: %v", line, err)
		}
		name := strings.ToLower(rr.Header().Name)
		typ := dns.RRToType(rr)
		s.records[key(name, typ)] = append(s.records[key(name, typ)], rr)
		s.names[name] = true
		if typ == dns.TypeSOA {
			s.soa = rr
		}
	}

	handler := func(srv *dns.Server) { srv.Handler = dns.HandlerFunc(s.serve) }
	// UDP and TCP must share a port so a truncated answer can be retried.
	for try := 0; try < 20; try++ {
		stopUDP, addr, err := dnstest.UDPServer("127.0.0.1:0", handler)
		if err != nil {
			t.Fatalf("testdns: udp: %v", err)
		}
		stopTCP, _, err := dnstest.TCPServer(addr, handler)
		if err != nil {
			stopUDP()
			continue
		}
		s.Addr = addr
		t.Cleanup(func() { stopUDP(); stopTCP() })
		return s
	}
	t.Fatal("testdns: could not find a port free for both UDP and TCP")
	return nil
}

func key(name string, t uint16) string { return fmt.Sprintf("%s|%d", name, t) }

// Peak returns the highest number of queries the server handled at once.
func (s *Server) Peak() int { return int(s.peak.Load()) }

// Seen returns the questions received, as "name type transport".
func (s *Server) Seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func (s *Server) serve(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
	n := s.active.Add(1)
	for {
		p := s.peak.Load()
		if n <= p || s.peak.CompareAndSwap(p, n) {
			break
		}
	}
	defer s.active.Add(-1)

	if len(r.Question) != 1 {
		return
	}
	q := r.Question[0]
	name := strings.ToLower(q.Header().Name)
	qtype := dns.RRToType(q)
	_, udp := w.Conn().(*net.UDPConn)
	transport := "tcp"
	if udp {
		transport = "udp"
	}
	s.mu.Lock()
	s.seen = append(s.seen, fmt.Sprintf("%s %s %s", name, dnsutil.TypeToString(qtype), transport))
	s.mu.Unlock()

	m := dnsutil.SetReply(r)
	m.Authoritative = true

	switch {
	case name == RefusedName:
		m.Rcode = dns.RcodeRefused
	case name == SlowName:
		time.Sleep(s.Delay)
		m.Answer = []dns.RR{mustRR(SlowName + " 300 IN A 192.0.2.99")}
	case name == BigName:
		if udp {
			m.Truncated = true
		} else {
			for i := 0; i < BigCount; i++ {
				m.Answer = append(m.Answer, mustRR(fmt.Sprintf(`%s 300 IN TXT "record %02d %s"`, BigName, i, strings.Repeat("x", 60))))
			}
		}
	case !s.names[name]:
		m.Rcode = dns.RcodeNameError
		m.Ns = []dns.RR{s.soa}
	default:
		m.Answer = s.records[key(name, qtype)]
		if len(m.Answer) == 0 && qtype != dns.TypeCNAME {
			// Follow one CNAME, as a real server does for in-zone targets.
			if cn := s.records[key(name, dns.TypeCNAME)]; len(cn) > 0 {
				target := strings.ToLower(cn[0].(*dns.CNAME).Target)
				m.Answer = append(append([]dns.RR{}, cn...), s.records[key(target, qtype)]...)
			}
		}
		if len(m.Answer) == 0 {
			m.Ns = []dns.RR{s.soa}
		}
	}

	if err := m.Pack(); err != nil {
		return
	}
	io.Copy(w, m)
}

func mustRR(s string) dns.RR {
	rr, err := dns.New(s)
	if err != nil {
		panic(err)
	}
	return rr
}

// Silent returns the address of a UDP socket that never answers, for
// testing timeouts.
func Silent(t testing.TB) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("testdns: silent: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

// Closed returns a localhost address where nothing is listening.
func Closed(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("testdns: closed: %v", err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}
