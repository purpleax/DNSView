// Package checks holds the logic that draws conclusions from DNS answers:
// each check is built from engine calls and returns the shared result shape.
package checks

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// Nameserver is one authoritative server of a zone.
type Nameserver struct {
	Host string // without the trailing dot
	Addr string // ip:port
}

// Authoritative finds the zone a name belongs to and that zone's
// nameservers. It asks the system resolver for NS records at the name and
// then at each parent until one has them, then looks up each nameserver's
// address. Every query it sends shows in the request log.
func Authoritative(ctx context.Context, e *engine.Engine, fqdn string) (zone string, servers []Nameserver, err error) {
	system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	if err != nil {
		return "", nil, err
	}
	var hosts []string
	for name := strings.ToLower(fqdn); ; name = parent(name) {
		q := e.ExchangeFirst(ctx, engine.Request{Name: name, Type: dns.TypeNS}, system)
		if !q.OK() {
			return "", nil, fmt.Errorf("cannot find the authoritative servers: %s", q.Error)
		}
		for _, r := range q.Answers {
			if r.Type == "NS" && strings.EqualFold(r.Name, name) {
				hosts = append(hosts, strings.ToLower(strings.TrimSuffix(r.Data, ".")))
			}
		}
		if len(hosts) > 0 {
			zone = name
			break
		}
		if name == "." {
			return "", nil, fmt.Errorf("cannot find the authoritative servers: no zone above %s has NS records", strings.TrimSuffix(fqdn, "."))
		}
	}
	sort.Strings(hosts)
	if len(hosts) > 16 {
		hosts = hosts[:16]
	}

	addrs := make([]string, len(hosts))
	errs := make([]error, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs[i], errs[i] = e.LookupHost(ctx, h)
		}()
	}
	wg.Wait()
	for i, h := range hosts {
		if errs[i] == nil {
			servers = append(servers, Nameserver{Host: h, Addr: net.JoinHostPort(addrs[i], e.DNSPort())})
		}
	}
	if len(servers) == 0 {
		return zone, nil, fmt.Errorf("found nameservers for %s but none has an address: %v", strings.TrimSuffix(zone, "."), errs[0])
	}
	return zone, servers, nil
}

// parent returns the name one label up; the parent of a TLD is the root.
func parent(name string) string {
	if i := strings.Index(name, "."); i >= 0 && i < len(name)-1 {
		return name[i+1:]
	}
	return "."
}
