// Package testdns is a small authoritative DNS server on 127.0.0.1 for tests,
// so the whole suite passes with the network off.
package testdns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnstest"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/quic-go/quic-go"
)

// Zone is the test data: one record of every type dnsview lists, plus the
// odd cases the engine has to handle.
var Zone = []string{
	"example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 2026120401 7200 3600 1209600 300",
	"example.test. 300 IN NS ns1.example.test.",
	"example.test. 300 IN NS ns2.example.test.",
	"ns1.example.test. 300 IN A 127.0.0.1",
	"ns2.example.test. 300 IN A 127.0.0.1",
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
	// Blackhole makes the server answer every A question with 0.0.0.0, as a
	// filtering resolver does.
	Blackhole bool
	// Rcode, when not zero, is returned for every question.
	Rcode uint16

	cert  tls.Certificate
	roots *x509.CertPool

	records map[string][]dns.RR // key: lowercase name + "|" + type
	names   map[string]bool
	soa     dns.RR
	cuts    map[string]cut // delegations to child zones, by child zone name
	// RefuseTCP makes the server ignore questions that arrive over TCP.
	RefuseTCP bool
	sign      *signer
	broken    string

	// latency delays every answer, so servers can be told apart by speed.
	latency time.Duration
	// subnets are answers that depend on the client subnet sent.
	subnets []subnetAnswer

	active, peak atomic.Int32
	mu           sync.Mutex
	seen         []string
}

// subnetAnswer is the records given, at one name, to clients in one network.
type subnetAnswer struct {
	name   string
	prefix netip.Prefix
	rrs    []dns.RR
}

// SetLatency makes the server wait before every answer.
func (s *Server) SetLatency(d time.Duration) { s.mu.Lock(); s.latency = d; s.mu.Unlock() }

// SetForSubnet makes the server give the records in lines, instead of its
// usual ones, to questions that carry a client subnet inside prefix. Once a
// server has any such answer it returns the client-subnet option on every
// reply to a question that sent one, as a server that supports it does.
func (s *Server) SetForSubnet(prefix string, lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := subnetAnswer{prefix: netip.MustParsePrefix(prefix)}
	for _, l := range lines {
		rr := mustRR(l)
		a.name = strings.ToLower(rr.Header().Name)
		a.rrs = append(a.rrs, rr)
	}
	s.subnets = append(s.subnets, a)
}

// cut is a delegation: the child zone's NS records and any glue addresses.
type cut struct{ ns, glue []dns.RR }

// Start runs a server holding Zone on a free port for the life of the test.
func Start(t testing.TB) *Server {
	t.Helper()
	return StartZone(t, Zone...)
}

// StartZone runs a server holding the records given, one per line.
func StartZone(t testing.TB, lines ...string) *Server {
	t.Helper()
	s := &Server{records: map[string][]dns.RR{}, names: map[string]bool{}, cuts: map[string]cut{}, Delay: 60 * time.Millisecond}
	for _, line := range lines {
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
	_, udp := w.Conn().(*net.UDPConn)
	transport := "tcp"
	if udp {
		transport = "udp"
	} else if _, ok := w.Conn().(*tls.Conn); ok {
		transport = "dot"
	}
	s.mu.Lock()
	drop := s.RefuseTCP && transport == "tcp"
	s.mu.Unlock()
	if drop {
		return
	}
	// The server hands over a question with only its header and question
	// read; the rest holds the EDNS flags, such as the DNSSEC one.
	r.Unpack()
	if m := s.answer(r, transport); m != nil {
		io.Copy(w, m)
	}
}

// SetBlackhole, SetRcode and SetDelay change the server's behaviour while
// it is running.
func (s *Server) SetBlackhole(on bool) { s.mu.Lock(); s.Blackhole = on; s.mu.Unlock() }

func (s *Server) SetRcode(rc uint16) { s.mu.Lock(); s.Rcode = rc; s.mu.Unlock() }

func (s *Server) SetDelay(d time.Duration) { s.mu.Lock(); s.Delay = d; s.mu.Unlock() }

func (s *Server) SetRefuseTCP(on bool) { s.mu.Lock(); s.RefuseTCP = on; s.mu.Unlock() }

// Set replaces the records at one name and type, so two servers can be made
// to disagree.
func (s *Server) Set(name string, lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var typ uint16
	var rrs []dns.RR
	for _, l := range lines {
		rr := mustRR(l)
		typ = dns.RRToType(rr)
		rrs = append(rrs, rr)
	}
	name = strings.ToLower(strings.TrimSuffix(name, ".")) + "."
	s.records[key(name, typ)] = rrs
	s.names[name] = true
}

// Delegate makes the server answer questions at or below child with a
// referral, as a parent zone does. The lines are the child's NS records and
// any glue address records.
func (s *Server) Delegate(child string, lines ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var c cut
	for _, l := range lines {
		rr := mustRR(l)
		if dns.RRToType(rr) == dns.TypeNS {
			c.ns = append(c.ns, rr)
		} else {
			c.glue = append(c.glue, rr)
		}
	}
	s.cuts[strings.ToLower(strings.TrimSuffix(child, "."))+"."] = c
}

// referral returns the delegation that covers name, if there is one.
func (s *Server) referral(name string) (cut, bool) {
	for child, c := range s.cuts {
		if name == child || strings.HasSuffix(name, "."+child) {
			return c, true
		}
	}
	return cut{}, false
}

// answer builds the packed reply to r, or nil when there is none to send.
func (s *Server) answer(r *dns.Msg, transport string) *dns.Msg {
	udp := transport == "udp"
	n := s.active.Add(1)
	for {
		p := s.peak.Load()
		if n <= p || s.peak.CompareAndSwap(p, n) {
			break
		}
	}
	defer s.active.Add(-1)

	if len(r.Question) != 1 {
		return nil
	}
	q := r.Question[0]
	name := strings.ToLower(q.Header().Name)
	qtype := dns.RRToType(q)
	s.mu.Lock()
	s.seen = append(s.seen, fmt.Sprintf("%s %s %s", name, dnsutil.TypeToString(qtype), transport))
	s.mu.Unlock()

	var sent *dns.SUBNET
	for _, o := range r.Pseudo {
		if sn, ok := o.(*dns.SUBNET); ok {
			sent = sn
		}
	}
	m := dnsutil.SetReply(r)
	m.Authoritative = true
	m.Pseudo = nil

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.latency > 0 {
		d := s.latency
		s.mu.Unlock()
		time.Sleep(d)
		s.mu.Lock()
	}
	var forSubnet []dns.RR
	var echo *dns.SUBNET
	// bySubnet returns the records clients in the sender's network get at
	// owner, and notes in the reply how wide a network they are for.
	bySubnet := func(owner string) []dns.RR {
		if echo == nil {
			return nil
		}
		for _, a := range s.subnets {
			if a.name == owner && dns.RRToType(a.rrs[0]) == qtype && a.prefix.Contains(sent.Address) {
				echo.Scope = uint8(a.prefix.Bits())
				return a.rrs
			}
		}
		return nil
	}
	if sent != nil && len(s.subnets) > 0 {
		echo = &dns.SUBNET{Family: sent.Family, Netmask: sent.Netmask, Address: sent.Address}
		m.Pseudo = []dns.RR{echo}
		forSubnet = bySubnet(name)
	}
	switch {
	case forSubnet != nil:
		m.Answer = forSubnet
	case s.Rcode != 0:
		m.Rcode = s.Rcode
	case s.Blackhole && qtype == dns.TypeA:
		m.Answer = []dns.RR{mustRR(name + " 60 IN A 0.0.0.0")}
	case name == RefusedName:
		m.Rcode = dns.RcodeRefused
	case name == SlowName:
		delay := s.Delay
		s.mu.Unlock()
		time.Sleep(delay)
		s.mu.Lock()
		m.Answer = []dns.RR{mustRR(SlowName + " 300 IN A 192.0.2.99")}
	case name == BigName:
		if udp {
			m.Truncated = true
		} else {
			for i := 0; i < BigCount; i++ {
				m.Answer = append(m.Answer, mustRR(fmt.Sprintf(`%s 300 IN TXT "record %02d %s"`, BigName, i, strings.Repeat("x", 60))))
			}
		}
	case qtype == dns.TypeDNSKEY && s.sign != nil && name == s.sign.zone && s.broken != BreakNoKeys:
		m.Answer = []dns.RR{s.sign.key}
	case qtype == dns.TypeDNSKEY && s.sign != nil && name == s.sign.zone:
		m.Ns = s.negative() // BreakNoKeys
	case qtype == dns.TypeDS && s.isCut(name) && len(s.records[key(name, qtype)]) == 0:
		// The parent answers for DS: here, that there is none.
		m.Ns = s.negative()
	case s.covered(name, qtype):
		c, _ := s.referral(name)
		m.Authoritative = false
		m.Ns, m.Extra = c.ns, c.glue
	case !s.names[name] && len(s.wild(name, qtype)) > 0:
		m.Answer = s.wild(name, qtype)
	case !s.names[name]:
		m.Rcode = dns.RcodeNameError
		m.Ns = s.negative()
	default:
		m.Answer = s.records[key(name, qtype)]
		if len(m.Answer) == 0 && qtype != dns.TypeCNAME {
			// Follow one CNAME, as a real server does for in-zone targets.
			if cn := s.records[key(name, dns.TypeCNAME)]; len(cn) > 0 {
				target := strings.ToLower(cn[0].(*dns.CNAME).Target)
				end := s.records[key(target, qtype)]
				if rrs := bySubnet(target); rrs != nil {
					end = rrs
				}
				m.Answer = append(append([]dns.RR{}, cn...), end...)
			}
		}
		if len(m.Answer) == 0 {
			m.Ns = s.negative()
		}
	}

	if r.Security && s.sign != nil && m.Authoritative {
		s.signReply(m, name)
	}
	if err := m.Pack(); err != nil {
		return nil
	}
	return m
}

func (s *Server) isCut(name string) bool {
	_, ok := s.cuts[name]
	return ok
}

// wild returns the answer a wildcard record one level up gives for name.
func (s *Server) wild(name string, qtype uint16) []dns.RR {
	_, rest, ok := strings.Cut(name, ".")
	if !ok {
		return nil
	}
	var out []dns.RR
	for _, rr := range s.records[key("*."+rest, qtype)] {
		c := rr.Clone()
		c.Header().Name = name
		out = append(out, c)
	}
	return out
}

// negative is the authority section of an answer with no records: the
// zone's SOA, when it has one.
func (s *Server) negative() []dns.RR {
	if s.soa == nil {
		return nil
	}
	return []dns.RR{s.soa}
}

// covered reports whether a question belongs to a delegated child zone. A
// name the server holds records for itself is answered from those.
func (s *Server) covered(name string, qtype uint16) bool {
	if len(s.records[key(name, qtype)]) > 0 {
		return false
	}
	_, ok := s.referral(name)
	return ok
}

// Roots returns a pool that trusts the server's certificate. The
// certificate is valid for 127.0.0.1, dns.test and ns1.example.test.
func (s *Server) Roots() *x509.CertPool {
	s.ensureCert()
	return s.roots
}

func (s *Server) ensureCert() {
	if s.roots != nil {
		return
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dnsview test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"dns.test", "ns1.example.test"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		panic(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	s.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
	s.roots = x509.NewCertPool()
	s.roots.AddCert(leaf)
}

// DoT starts DNS over TLS for this server's zone and returns its address.
func (s *Server) DoT(t testing.TB) string {
	t.Helper()
	s.ensureCert()
	stop, addr, err := dnstest.TCPServer("127.0.0.1:0", func(srv *dns.Server) {
		srv.Handler = dns.HandlerFunc(s.serve)
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{s.cert}, NextProtos: []string{"dot"}}
	})
	if err != nil {
		t.Fatalf("testdns: dot: %v", err)
	}
	t.Cleanup(stop)
	return addr
}

// DoH starts DNS over HTTPS at /dns-query and returns its address. Status,
// when not zero, is returned instead of answering.
func (s *Server) DoH(t testing.TB, status int) string {
	t.Helper()
	s.ensureCert()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /dns-query", func(w http.ResponseWriter, r *http.Request) {
		if status != 0 {
			http.Error(w, "no DNS here", status)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 65535))
		q := &dns.Msg{Data: body}
		if r.Header.Get("Content-Type") != "application/dns-message" || q.Unpack() != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		m := s.answer(q, "doh")
		if m == nil {
			http.Error(w, "no answer", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(m.Data)
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{s.cert}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatalf("testdns: doh: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

// DoQ starts DNS over QUIC and returns its address.
func (s *Server) DoQ(t testing.TB) string {
	t.Helper()
	s.ensureCert()
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{s.cert}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatalf("testdns: doq: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						defer stream.Close()
						var size [2]byte
						if _, err := io.ReadFull(stream, size[:]); err != nil {
							return
						}
						body := make([]byte, binary.BigEndian.Uint16(size[:]))
						if _, err := io.ReadFull(stream, body); err != nil {
							return
						}
						q := &dns.Msg{Data: body}
						if q.Unpack() != nil {
							return
						}
						m := s.answer(q, "doq")
						if m == nil {
							return
						}
						out := make([]byte, 2+len(m.Data))
						binary.BigEndian.PutUint16(out, uint16(len(m.Data)))
						copy(out[2:], m.Data)
						stream.Write(out)
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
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

// Cache is a caching resolver in front of one Server, for showing which
// questions a cache can answer by itself. It caches by name and type,
// negative answers included, and never expires anything.
type Cache struct {
	Addr string

	mu           sync.Mutex
	cached       map[string][]byte
	hits, misses int
}

// StartCache runs a caching resolver that gets its answers from upstream.
func StartCache(t testing.TB, upstream *Server) *Cache {
	t.Helper()
	c := &Cache{cached: map[string][]byte{}}
	handler := func(srv *dns.Server) {
		srv.Handler = dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
			r.Unpack()
			if len(r.Question) != 1 {
				return
			}
			id := r.ID
			k := key(strings.ToLower(r.Question[0].Header().Name), dns.RRToType(r.Question[0]))
			c.mu.Lock()
			data, ok := c.cached[k]
			if ok {
				c.hits++
			} else {
				c.misses++
			}
			c.mu.Unlock()
			if !ok {
				m := upstream.answer(r, "udp")
				if m == nil {
					return
				}
				// The reply shares the question's buffer; keep a copy.
				data = append([]byte(nil), m.Data...)
				c.mu.Lock()
				c.cached[k] = data
				c.mu.Unlock()
			}
			out := append([]byte(nil), data...)
			binary.BigEndian.PutUint16(out, id)
			io.Copy(w, &dns.Msg{Data: out})
		})
	}
	stop, addr, err := dnstest.UDPServer("127.0.0.1:0", handler)
	if err != nil {
		t.Fatalf("testdns: cache: %v", err)
	}
	t.Cleanup(stop)
	c.Addr = addr
	return c
}

// Counts returns how many questions the cache answered by itself and how
// many it had to pass on.
func (c *Cache) Counts() (hits, misses int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}
