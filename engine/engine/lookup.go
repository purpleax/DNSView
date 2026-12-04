package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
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
	// Server is a resolver on one line, as ParseResolverSpec reads it, such
	// as "9.9.9.9" or "tls://dns.quad9.net". Empty means the system resolver.
	Server string `json:"server"`
	// Transport overrides the transport of a Server given without a scheme.
	Transport string `json:"transport"`
	// Profile, when set, is the resolver to use instead of Server. The API
	// fills it in from a saved profile's ID.
	Profile *Profile `json:"-"`
}

// resolver works out which profile a lookup request points at.
func (req LookupRequest) resolver() (Profile, error) {
	if req.Profile != nil {
		if req.Profile.Kind == KindAuthoritative {
			return Profile{}, fmt.Errorf("a lookup needs one resolver; use Compare to ask the authoritative servers")
		}
		return *req.Profile, nil
	}
	if strings.TrimSpace(req.Server) == "" {
		return Profile{ID: "system", Name: "System", Kind: KindSystem}, nil
	}
	p, err := ParseResolverSpec(req.Server)
	if err != nil {
		return p, err
	}
	if req.Transport != "" && !strings.Contains(req.Server, "://") {
		if p.Transport, err = ParseTransport(req.Transport); err != nil {
			return p, err
		}
	}
	return p, nil
}

// ValidateLookup checks a request without sending anything.
func ValidateLookup(req LookupRequest) error {
	_, _, _, err := req.parse()
	return err
}

func (req LookupRequest) parse() (Target, []uint16, Profile, error) {
	target, types, err := req.Question()
	if err != nil {
		return target, nil, Profile{}, err
	}
	p, err := req.resolver()
	return target, types, p, err
}

// Question validates the name and record types of a request and returns
// what it would ask, leaving the resolver aside. It sends nothing.
func (req LookupRequest) Question() (Target, []uint16, error) {
	target, err := ParseTarget(req.Name)
	if err != nil {
		return target, nil, err
	}
	if _, err := ParseTransport(req.Transport); err != nil {
		return target, nil, err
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
				return target, nil, err
			}
			if !seen[t] {
				seen[t] = true
				types = append(types, t)
			}
		}
	}
	if len(types) > 64 {
		return target, nil, fmt.Errorf("too many record types in one lookup (%d); the limit is 64", len(types))
	}
	return target, types, nil
}

// Plan validates a lookup request and works out what it would ask and of
// which servers, without asking yet. Finding a resolver given by hostname
// is the one thing it may send.
func (e *Engine) Plan(ctx context.Context, req LookupRequest) (Target, []uint16, []Upstream, Profile, error) {
	target, types, profile, err := req.parse()
	if err != nil {
		return target, nil, nil, profile, err
	}
	upstreams, err := e.Resolve(ctx, profile)
	if err != nil {
		return target, nil, nil, profile, err
	}
	if t, _ := ParseTransport(req.Transport); t == "tcp" && profile.Kind == KindSystem {
		for i := range upstreams {
			upstreams[i].Transport = "tcp"
		}
	}
	return target, types, upstreams, profile, nil
}

// Lookup validates the request, runs its queries in parallel and returns the
// shared result shape. emit, if not nil, is called as each query finishes so
// callers can stream partial results. An error is returned when the request
// is invalid, in which case nothing is sent, or when the resolver's own
// hostname cannot be looked up.
func (e *Engine) Lookup(ctx context.Context, req LookupRequest, emit func(Query)) (*Result, error) {
	target, types, upstreams, _, err := e.Plan(ctx, req)
	if err != nil {
		return nil, err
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
			q := e.ExchangeFirst(ctx, Request{Name: target.Name, Type: t}, upstreams)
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

// ExchangeFirst asks each upstream in turn and returns the first response.
// If none responds, the failure from the first is returned.
func (e *Engine) ExchangeFirst(ctx context.Context, req Request, upstreams []Upstream) Query {
	var first Query
	for i, u := range upstreams {
		req.Upstream = u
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
