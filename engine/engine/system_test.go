package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// plain is a Mac on Wi-Fi with nothing else configured.
const plain = `DNS configuration

resolver #1
  search domain[0] : home.example
  nameserver[0] : 192.168.1.1
  nameserver[1] : fe80::1%en0
  if_index : 14 (en0)
  flags    : Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : home.example
  nameserver[0] : 192.168.1.1
  if_index : 14 (en0)
  flags    : Scoped, Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
`

// vpn adds a tailnet and a corporate VPN, each with split-DNS rules.
const vpn = `DNS configuration

resolver #1
  search domain[0] : tail1234.ts.net
  search domain[1] : home.example
  nameserver[0] : 192.168.1.1
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : tail1234.ts.net.
  nameserver[0] : 100.100.100.100
  if_index : 22 (utun4)
  flags    : Supplemental, Request A records, Request AAAA records
  reach    : 0x00000003 (Reachable,Transient Connection)
  order    : 101200

resolver #3
  domain   : corp.example
  nameserver[0] : 10.8.0.53
  nameserver[1] : 10.8.0.54
  port     : 5353
  if_index : 23 (utun5)
  flags    : Supplemental, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
  order    : 102000

resolver #4
  domain   : eu.corp.example
  nameserver[0] : 10.9.0.53
  if_index : 23 (utun5)
  flags    : Supplemental, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
  order    : 102100

resolver #5
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.1.1
  if_index : 14 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  nameserver[0] : 100.100.100.100
  if_index : 22 (utun4)
  flags    : Scoped, Request A records, Request AAAA records
  reach    : 0x00000003 (Reachable,Transient Connection)
`

func TestParseScutil(t *testing.T) {
	list := ParseScutil(plain)
	if len(list) != 3 {
		t.Fatalf("%d resolvers", len(list))
	}
	r := list[0]
	if r.Number != 1 || r.Scoped || r.Interface != "en0" || !r.Reachable || r.Domain != "" ||
		strings.Join(r.Nameservers, ",") != "192.168.1.1,fe80::1%en0" || strings.Join(r.SearchDomains, ",") != "home.example" {
		t.Errorf("default resolver %+v", r)
	}
	if m := list[1]; m.Domain != "local" || m.Options != "mdns" || m.Reachable || m.Order != 300000 || len(m.Nameservers) != 0 {
		t.Errorf("mdns resolver %+v", m)
	}
	if s := list[2]; !s.Scoped || s.Interface != "en0" {
		t.Errorf("scoped resolver %+v", s)
	}

	list = ParseScutil(vpn)
	if len(list) != 7 {
		t.Fatalf("vpn: %d resolvers", len(list))
	}
	if c := list[2]; c.Domain != "corp.example" || c.Port != 5353 || c.Interface != "utun5" || len(c.Nameservers) != 2 {
		t.Errorf("corp rule %+v", c)
	}
	if ts := list[1]; ts.Domain != "tail1234.ts.net" {
		t.Errorf("trailing dot on a domain should be dropped: %q", ts.Domain)
	}
	if got := ParseScutil("garbage\nresolver #x\n  nameserver[0] : 1.1.1.1\n"); len(got) != 0 {
		t.Errorf("garbage parsed as %+v", got)
	}
}

// Which resolver a name would use, including VPN and tailnet rules.
func TestMatchResolver(t *testing.T) {
	list := ParseScutil(vpn)
	cases := []struct {
		name, wantNS, wantIn string
	}{
		{"www.example.com", "192.168.1.1", "No split-DNS rule covers www.example.com"},
		{"host.tail1234.ts.net", "100.100.100.100", `split-DNS rule for "tail1234.ts.net"`},
		{"TAIL1234.ts.net.", "100.100.100.100", "through utun4"},
		{"intranet.corp.example", "10.8.0.53", `split-DNS rule for "corp.example"`},
		{"db.eu.corp.example", "10.9.0.53", `split-DNS rule for "eu.corp.example"`}, // longest rule wins
		{"notcorp.example", "192.168.1.1", "default resolver"},                      // suffix must match on a label boundary
		{"printer.local", "", "multicast DNS"},
	}
	for _, c := range cases {
		m := MatchResolver(list, c.name)
		if m.Resolver == nil {
			t.Errorf("%s: no resolver", c.name)
			continue
		}
		got := ""
		if len(m.Resolver.Nameservers) > 0 {
			got = m.Resolver.Nameservers[0]
		}
		if got != c.wantNS || !strings.Contains(m.Explanation, c.wantIn) || m.Resolver.Scoped {
			t.Errorf("%s: nameserver %q, explanation %q; want %q and %q", c.name, got, m.Explanation, c.wantNS, c.wantIn)
		}
	}
	if m := MatchResolver(nil, "example.com"); m.Resolver != nil || !strings.Contains(m.Explanation, "no default resolver") {
		t.Errorf("no resolvers: %+v", m)
	}
}

func withScutil(t *testing.T, out string, err error) {
	t.Helper()
	old := runScutil
	runScutil = func(context.Context) (string, error) { return out, err }
	t.Cleanup(func() { runScutil = old })
}

func TestSystemView(t *testing.T) {
	withScutil(t, vpn, nil)
	e := New(Options{})
	info, err := e.System(context.Background(), "db.eu.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Resolvers) != 7 || info.Resolvers[5].Scoped != true || info.Resolvers[4].Scoped {
		t.Errorf("resolvers should list unscoped first: %+v", info.Resolvers)
	}
	if strings.Join(info.SearchDomains, ",") != "tail1234.ts.net,home.example" {
		t.Errorf("search domains %v", info.SearchDomains)
	}
	if info.FlushCommand != "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder" {
		t.Errorf("flush command %q", info.FlushCommand)
	}
	if info.Match == nil || info.Match.Resolver.Number != 4 {
		t.Errorf("match %+v", info.Match)
	}
	if info, _ := e.System(context.Background(), ""); info.Match != nil {
		t.Error("no name, so no match expected")
	}
	if _, err := e.System(context.Background(), "bad name"); err == nil {
		t.Error("an invalid name should be rejected")
	}
	// The view never sends a DNS query.
	if n := len(e.Log().Entries()); n != 0 {
		t.Errorf("request log has %d entries", n)
	}
}

// The system resolver is the default entry from scutil, with its port, and
// skips addresses that cannot be dialled as they stand.
func TestSystemServersFromScutil(t *testing.T) {
	withScutil(t, plain, nil)
	got, err := New(Options{}).SystemServers()
	if err != nil || strings.Join(got, ",") != "192.168.1.1:53,[fe80::1%en0]:53" {
		t.Errorf("%v %v", got, err)
	}
	withScutil(t, strings.Replace(vpn, "resolver #1\n  search domain[0] : tail1234.ts.net\n  search domain[1] : home.example\n  nameserver[0] : 192.168.1.1\n", "resolver #1\n  nameserver[0] : 10.0.0.2\n  port     : 5300\n", 1), nil)
	got, err = New(Options{}).SystemServers()
	if err != nil || strings.Join(got, ",") != "10.0.0.2:5300" {
		t.Errorf("with a port: %v %v", got, err)
	}
	withScutil(t, "", errors.New("scutil missing"))
	if _, err := New(Options{}).System(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "scutil") {
		t.Errorf("scutil failure: %v", err)
	}
}
