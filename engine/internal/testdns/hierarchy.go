package testdns

import (
	"net"
	"strings"
	"sync"
	"testing"
)

// Made-up public addresses the hierarchy's servers are known by. They are
// from a range reserved for documentation, and AddrMap leads each one to a
// server on 127.0.0.1.
const (
	RootIP = "198.51.100.1"
	TLDIP  = "198.51.100.2"
	NS1IP  = "198.51.100.11"
	NS2IP  = "198.51.100.12"
)

// Hierarchy is a small copy of the DNS tree on 127.0.0.1: a root server, a
// server for the "test" zone and two nameservers for example.test, plus a
// stand-in for the system resolver.
//
//	.             a.root         RootIP
//	test.         a.nic.test     TLDIP
//	example.test. ns1, ns2       NS1IP, NS2IP
type Hierarchy struct {
	Root, TLD, NS1, NS2 *Server
	// Resolver stands in for the system resolver: it knows the root
	// nameservers and the addresses of the nameservers above.
	Resolver *Server

	mu    sync.Mutex
	addrs map[string]string
}

// NewHierarchy starts the servers for the life of the test.
func NewHierarchy(t testing.TB) *Hierarchy {
	t.Helper()
	h := &Hierarchy{addrs: map[string]string{}}

	h.Root = StartZone(t,
		". 300 IN SOA a.root. hostmaster.root. 2026120401 7200 3600 1209600 300",
		". 300 IN NS a.root.",
		"a.root. 300 IN A "+RootIP,
	)
	h.Root.Delegate("test.", "test. 300 IN NS a.nic.test.", "a.nic.test. 300 IN A "+TLDIP)

	h.TLD = StartZone(t,
		"test. 300 IN SOA a.nic.test. hostmaster.nic.test. 2026120401 7200 3600 1209600 300",
		"test. 300 IN NS a.nic.test.",
		"a.nic.test. 300 IN A "+TLDIP,
	)
	h.TLD.Delegate("example.test.",
		"example.test. 300 IN NS ns1.example.test.",
		"example.test. 300 IN NS ns2.example.test.",
		"ns1.example.test. 300 IN A "+NS1IP,
		"ns2.example.test. 300 IN A "+NS2IP,
	)

	zone := make([]string, 0, len(Zone)+1)
	for _, l := range Zone {
		switch {
		case strings.HasPrefix(l, "ns1.example.test."):
			l = "ns1.example.test. 300 IN A " + NS1IP
		case strings.HasPrefix(l, "ns2.example.test."):
			l = "ns2.example.test. 300 IN A " + NS2IP
		}
		zone = append(zone, l)
	}
	// An alias that leads out of the zone, so the server cannot follow it.
	zone = append(zone, "alias.example.test. 300 IN CNAME target.elsewhere.test.")
	h.NS1, h.NS2 = StartZone(t, zone...), StartZone(t, zone...)

	h.Resolver = StartZone(t,
		"example.test. 300 IN A 192.0.2.10",
		"mail.example.test. 300 IN A 192.0.2.25",
		". 300 IN NS a.root.",
		"a.root. 300 IN A "+RootIP,
		"a.nic.test. 300 IN A "+TLDIP,
		"ns1.example.test. 300 IN A "+NS1IP,
		"ns2.example.test. 300 IN A "+NS2IP,
	)

	h.Map(RootIP, h.Root)
	h.Map(TLDIP, h.TLD)
	h.Map(NS1IP, h.NS1)
	h.Map(NS2IP, h.NS2)
	return h
}

// Map makes a made-up address lead to a test server.
func (h *Hierarchy) Map(ip string, s *Server) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.addrs[ip] = s.Addr
}

// AddrMap is the engine's address hook: a mapped address goes to its test
// server, a loopback address is left alone, and anything else goes to a
// closed local port, so a test can never send a packet off this machine.
func (h *Hierarchy) AddrMap(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "127.0.0.1:1"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if to, ok := h.addrs[host]; ok {
		return to
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return addr
	}
	return "127.0.0.1:1"
}

// SignAll signs the root, the test zone and example.test, puts each zone's
// DS record in its parent, and returns the trust anchor for the root: the
// value for the engine's TrustAnchors option.
func (h *Hierarchy) SignAll(t testing.TB) []string {
	t.Helper()
	h.Root.Sign(t, ".")
	h.TLD.Sign(t, "test.")
	h.NS1.Sign(t, "example.test.")
	h.NS2.SignLike(h.NS1)
	h.Root.Set("test", h.TLD.DS())
	h.TLD.Set("example.test", h.NS1.DS())
	return []string{h.Root.DS()}
}
