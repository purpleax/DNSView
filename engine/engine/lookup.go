package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsconf"
)

// CommonTypes is the set run by "All common types" and the Overview tab.
// SRV, TLSA, SVCB and PTR are left out because they only exist at prefixed or
// reverse names, so asking for them at a plain hostname is noise.
var CommonTypes = []uint16{
	dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeTXT, dns.TypeNS,
	dns.TypeSOA, dns.TypeCAA, dns.TypeHTTPS, dns.TypeDS, dns.TypeDNSKEY,
}

// ListedTypes are the record types offered by name in the UI and CLI help.
var ListedTypes = []string{
	"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "PTR",
	"HTTPS", "SVCB", "DS", "DNSKEY", "TLSA",
}

// LookupRequest is the input to a lookup, as posted to /api/lookup.
type LookupRequest struct {
	// Name is a hostname or an IP address. An IP address is looked up in reverse.
	Name string `json:"name"`
	// Types are record types by name or number. Empty means A.
	Types []string `json:"types"`
	// All runs every type in CommonTypes and ignores Types.
	All bool `json:"all"`
	// Server is a resolver IP with optional port. Empty means the system resolver.
	Server string `json:"server"`
	// Transport is "udp" (default) or "tcp".
	Transport string `json:"transport"`
}

// Lookup validates the request, runs its queries in parallel and returns the
// shared result shape. emit, if not nil, is called as each query finishes so
// callers can stream partial results. An error is returned only when the
// request is invalid; no query is sent in that case.
func (e *Engine) Lookup(ctx context.Context, req LookupRequest, emit func(Query)) (*Result, error) {
	target, err := ParseTarget(req.Name)
	if err != nil {
		return nil, err
	}
	transport, err := ParseTransport(req.Transport)
	if err != nil {
		return nil, err
	}

	var types []uint16
	switch {
	case target.IsIP:
		types = []uint16{dns.TypePTR}
	case req.All:
		types = CommonTypes
	case len(req.Types) == 0:
		types = []uint16{dns.TypeA}
	default:
		seen := map[uint16]bool{}
		for _, s := range req.Types {
			t, err := ParseType(s)
			if err != nil {
				return nil, err
			}
			if !seen[t] {
				seen[t] = true
				types = append(types, t)
			}
		}
	}
	if len(types) > 64 {
		return nil, fmt.Errorf("too many record types in one lookup (%d); the limit is 64", len(types))
	}

	var servers []string
	if req.Server != "" {
		s, err := ParseServer(req.Server)
		if err != nil {
			return nil, err
		}
		servers = []string{s}
	} else {
		servers, err = e.SystemServers()
		if err != nil {
			return nil, err
		}
	}

	res := &Result{
		Feature:  "lookup",
		Target:   target.Input,
		Started:  time.Now().UTC(),
		Findings: []Finding{},
		Queries:  make([]Query, len(types)),
	}
	start := time.Now()
	var wg sync.WaitGroup
	var emitMu sync.Mutex
	for i, t := range types {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := e.exchangeFirst(ctx, Request{Name: target.Name, Type: t, Transport: transport}, servers)
			res.Queries[i] = q
			if emit != nil {
				emitMu.Lock()
				emit(q)
				emitMu.Unlock()
			}
		}()
	}
	wg.Wait()
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// exchangeFirst asks each server in turn and returns the first response. If
// none responds, the failure from the first server is returned.
func (e *Engine) exchangeFirst(ctx context.Context, req Request, servers []string) Query {
	var first Query
	for i, s := range servers {
		req.Server = s
		q := e.Exchange(ctx, req)
		if q.OK() {
			return q
		}
		if i == 0 {
			first = q
		}
		if ctx.Err() != nil {
			break
		}
	}
	return first
}

// SystemServers returns the system resolver addresses as host:port, read
// from /etc/resolv.conf.
func (e *Engine) SystemServers() ([]string, error) {
	if len(e.system) > 0 {
		return e.system, nil
	}
	conf, err := dnsconf.FromFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("cannot read the system resolver from /etc/resolv.conf: %v", err)
	}
	port := conf.Port
	if port == "" {
		port = "53"
	}
	var out []string
	for _, s := range conf.Servers {
		if _, err := netip.ParseAddr(s); err != nil {
			continue
		}
		out = append(out, net.JoinHostPort(s, port))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("this Mac has no system resolver configured; it may be offline. Enter a server address to query one directly")
	}
	return out, nil
}
