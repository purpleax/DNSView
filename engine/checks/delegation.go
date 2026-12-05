package checks

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// Tags the trace and propagation checks put on queries.
const (
	TagRoots = "roots" // the question that found the root servers
	TagHop   = "hop"   // one step of the walk from the root
	TagCheck = "check" // a question put to every nameserver of the zone
	TagLame  = "lame"  // the server did not answer for a zone it is listed for
)

// What a level of the walk ended with.
const (
	hopReferral = "referral"
	hopAnswer   = "answer"
	hopCNAME    = "cname"
	hopNXDomain = "nxdomain"
	hopNoData   = "nodata"
	hopFailed   = "failed"
)

const (
	// maxLevels bounds the walk; real names sit three to five zones deep.
	maxLevels = 16
	// maxTries is how many servers of one zone are asked before giving up.
	maxTries = 3
	// maxNameservers bounds how many servers of one zone are checked.
	maxNameservers = 16
)

// nsHost is one nameserver named in a delegation, with the addresses that
// came with it (glue), if any.
type nsHost struct {
	Host  string // lower case, no trailing dot
	Addrs []string
}

// addr picks the address to ask: IPv4 when there is one, else IPv6. A
// nameserver that came without glue is looked up through the system resolver.
func (n *nsHost) addr(ctx context.Context, e *engine.Engine) (string, error) {
	if len(n.Addrs) == 0 {
		ip, err := e.LookupHost(ctx, n.Host)
		if err != nil {
			return "", err
		}
		n.Addrs = []string{ip}
	}
	pick := n.Addrs[0]
	for _, a := range n.Addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
			pick = a
			break
		}
	}
	return net.JoinHostPort(pick, e.DNSPort()), nil
}

func hostNames(ns []nsHost) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = n.Host
	}
	return out
}

// hop is one level of the walk: the zone whose servers were asked and what
// they said.
type hop struct {
	Zone    string   // fully qualified
	Servers []nsHost // the zone's nameservers, as its parent lists them
	Query   int      // index of the response that settled this level; -1 if none
	Kind    string
	Next    string // the child zone, for a referral
	Why     string // for a failed level
}

// delegation is the result of walking from the root to a name.
type delegation struct {
	hops      []hop
	rootQuery int    // index of the question that found the root servers; -1 if not sent
	hintsWhy  string // why the built-in root hints were used; empty if they were not
}

func (d *delegation) last() hop { return d.hops[len(d.hops)-1] }

// collector gathers queries from several goroutines in a stable order and
// passes each one on as it arrives.
type collector struct {
	mu   sync.Mutex
	qs   []engine.Query
	emit func(engine.Query)
}

func (c *collector) add(q engine.Query) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qs = append(c.qs, q)
	if c.emit != nil {
		c.emit(q)
	}
	return len(c.qs) - 1
}

func canon(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, ".")) + "."
}

func bare(name string) string {
	if name == "." || name == "" {
		return "."
	}
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// within reports whether name is zone or below it.
func within(name, zone string) bool {
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
}

// rootServers asks the system resolver for the root nameservers and falls
// back to the built-in hints when it will not say.
func rootServers(ctx context.Context, e *engine.Engine, c *collector) (servers []nsHost, query int, hintsWhy string) {
	query = -1
	system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	if err != nil {
		hintsWhy = err.Error()
	} else {
		q := e.ExchangeFirst(ctx, engine.Request{Name: ".", Type: dns.TypeNS}, system)
		q.Resolver = "System resolver"
		q.Tags = []string{TagRoots}
		servers = nameservers(q.Answers, q.Additional, ".")
		switch {
		case !q.OK():
			hintsWhy = q.Error
		case len(servers) == 0:
			hintsWhy = fmt.Sprintf("the system resolver (%s) answered %s with no root nameservers", q.Server, q.Rcode)
		}
		query = c.add(q)
	}
	if hintsWhy != "" {
		servers = nil
		for _, r := range engine.RootHints {
			servers = append(servers, nsHost{Host: r.Host, Addrs: []string{r.IPv4, r.IPv6}})
		}
	}
	return servers, query, hintsWhy
}

// nameservers reads the NS records owned by zone from one section of a
// response, with any addresses given for them in the additional section.
func nameservers(section, additional []engine.Record, zone string) []nsHost {
	glue := map[string][]string{}
	for _, r := range additional {
		if r.Type == "A" || r.Type == "AAAA" {
			h := bare(r.Name)
			glue[h] = append(glue[h], r.Data)
		}
	}
	var out []nsHost
	seen := map[string]bool{}
	for _, r := range section {
		if r.Type != "NS" || canon(r.Name) != zone {
			continue
		}
		h := bare(r.Data)
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, nsHost{Host: h, Addrs: glue[h]})
	}
	return out
}

// classify says what a response from one of zone's servers means for the
// walk towards name.
func classify(q engine.Query, name string, qtype uint16, zone string) (kind, next string) {
	if q.Rcode == "NXDOMAIN" {
		return hopNXDomain, ""
	}
	want := engine.TypeName(qtype)
	cname := false
	for _, r := range q.Answers {
		if r.Type == want {
			return hopAnswer, ""
		}
		if r.Type == "CNAME" {
			cname = true
		}
	}
	if cname {
		return hopCNAME, ""
	}
	if len(q.Answers) > 0 {
		return hopAnswer, ""
	}
	soa := false
	for _, r := range q.Authority {
		switch r.Type {
		case "SOA":
			soa = true
		case "NS":
			owner := canon(r.Name)
			if owner != zone && within(owner, zone) && within(name, owner) {
				return hopReferral, owner
			}
			next = owner
		}
	}
	if next != "" && !soa {
		// NS records for a zone that is not on the way down: the server is
		// pointing somewhere else rather than answering.
		return hopFailed, next
	}
	return hopNoData, ""
}

// walkDelegation follows the delegations from the root to the zone that
// holds name, asking one server at each level with recursion off.
func walkDelegation(ctx context.Context, e *engine.Engine, c *collector, name string, qtype uint16) *delegation {
	d := &delegation{}
	servers, rq, why := rootServers(ctx, e, c)
	d.rootQuery, d.hintsWhy = rq, why

	zone := "."
	for level := 0; level < maxLevels; level++ {
		h := hop{Zone: zone, Servers: servers, Query: -1, Kind: hopFailed}
		tried := 0
		var reasons []string
		for i := range servers {
			if tried == maxTries || ctx.Err() != nil {
				break
			}
			addr, err := servers[i].addr(ctx, e)
			if err != nil {
				reasons = append(reasons, err.Error())
				continue
			}
			tried++
			q := e.Exchange(ctx, engine.Request{Name: name, Type: qtype, NoRecursion: true,
				Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
			q.Resolver = servers[i].Host
			q.Tags = []string{TagHop}
			kind, next := "", ""
			switch {
			case !q.OK():
				reasons = append(reasons, q.Error)
			case q.Rcode != "NOERROR" && q.Rcode != "NXDOMAIN":
				reasons = append(reasons, fmt.Sprintf("%s answered %s", servers[i].Host, q.Rcode))
			default:
				kind, next = classify(q, name, qtype, zone)
				if kind == hopFailed {
					reasons = append(reasons, fmt.Sprintf("%s pointed to %s instead of answering for %s", servers[i].Host, bare(next), bare(zone)))
				}
			}
			if kind == "" || kind == hopFailed {
				tag := TagFailed
				if q.OK() {
					tag = TagLame
				}
				q.Tags = append(q.Tags, tag)
				c.add(q)
				continue
			}
			h.Kind, h.Next = kind, next
			h.Query = c.add(q)
			if kind == hopReferral {
				servers = nameservers(q.Authority, q.Additional, next)
			}
			break
		}
		if h.Kind == hopFailed {
			switch {
			case len(h.Servers) == 0:
				h.Why = "the zone has no nameservers listed"
			case len(reasons) == 0:
				h.Why = "the check was cancelled"
			default:
				h.Why = strings.Join(reasons, "; ")
			}
		}
		d.hops = append(d.hops, h)
		if h.Kind != hopReferral {
			return d
		}
		zone = h.Next
	}
	d.hops = append(d.hops, hop{Zone: zone, Servers: servers, Query: -1, Kind: hopFailed,
		Why: fmt.Sprintf("gave up after %d delegations; the delegations may loop", maxLevels)})
	return d
}

// soaSerial reads the serial from an SOA record's data.
func soaSerial(answers []engine.Record, zone string) (string, bool) {
	for _, r := range answers {
		if r.Type == "SOA" && canon(r.Name) == zone {
			if f := strings.Fields(r.Data); len(f) >= 3 {
				return f[2], true
			}
		}
	}
	return "", false
}

func hasFlag(q engine.Query, flag string) bool {
	for _, f := range q.Flags {
		if f == flag {
			return true
		}
	}
	return false
}

// lameReason says why a server's reply to an SOA question for zone shows it
// is not serving the zone; empty means it is.
func lameReason(q engine.Query, zone string) string {
	switch {
	case !q.OK():
		return q.Error
	case q.Rcode != "NOERROR":
		return "answered " + q.Rcode
	case !hasFlag(q, "aa"):
		return "answered without the authoritative flag, so it does not hold the zone"
	}
	if _, ok := soaSerial(q.Answers, zone); !ok {
		return "returned no SOA record for the zone"
	}
	return ""
}

func failedQuery(resolver, question, msg string, tags ...string) engine.Query {
	return engine.Query{Resolver: resolver, Question: question, Error: msg, Tags: tags,
		Answers: []engine.Record{}, Authority: []engine.Record{}, Additional: []engine.Record{}, Flags: []string{}}
}

func parseQuestion(name, typ string) (engine.Target, uint16, error) {
	target, err := engine.ParseTarget(name)
	if err != nil {
		return target, 0, err
	}
	qtype := uint16(dns.TypeA)
	switch {
	case target.IsIP:
		qtype = dns.TypePTR
	case strings.TrimSpace(typ) != "":
		if qtype, err = engine.ParseType(typ); err != nil {
			return target, 0, err
		}
	}
	return target, qtype, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// srcHop is one step of the walk as a source. A referral and an empty
// answer carry their records in the authority section, so that section is
// shown when the answer section is empty.
func srcHop(what string, q engine.Query) engine.Source {
	if len(q.Answers) == 0 && len(q.Authority) > 0 && q.OK() {
		s := srcSection(q, what, q.Authority)
		if q.Rcode != "" && q.Rcode != "NOERROR" {
			s.Answer = append([]string{q.Rcode}, s.Answer...)
		}
		return s
	}
	return srcFor(what, q)
}

// walkSources is what a walk from the root rests on: the question that
// found the root servers, or a note that the built-in list was used, and
// every question put to a nameserver on the way down, the ones that failed
// included. Queries the walk did not send are left out.
func walkSources(d *delegation, qs []engine.Query) []engine.Source {
	var out []engine.Source
	if d.rootQuery >= 0 && d.rootQuery < len(qs) {
		out = append(out, srcFor("the root servers", qs[d.rootQuery]))
	}
	if d.hintsWhy != "" {
		out = append(out, rootHintsSource(d))
	}
	zoneOf := map[int]string{}
	for _, h := range d.hops {
		if h.Query >= 0 {
			zoneOf[h.Query] = zoneLabel(h.Zone)
		}
	}
	for i, q := range qs {
		if !has(q.Tags, TagHop) {
			continue
		}
		what := zoneOf[i]
		if what == "" {
			what = "no usable response"
		}
		out = append(out, srcHop(what, q))
	}
	return out
}

// rootHintsSource says the root servers came from the list built into the
// program, and why.
func rootHintsSource(d *delegation) engine.Source {
	var hosts []string
	for _, r := range engine.RootHints {
		hosts = append(hosts, fmt.Sprintf("%s %s %s", r.Host, r.IPv4, r.IPv6))
	}
	return srcNote("the root servers", ". NS", "the root hints built into dnsview ("+engine.RootHintsVersion+"), used because "+d.hintsWhy, hosts...)
}

// rowSources turns the rows checkNameservers returns into sources: each
// nameserver's own reply to the SOA question.
func rowSources(rows []map[string]any, qs []engine.Query) []engine.Source {
	var out []engine.Source
	for _, row := range rows {
		i, ok := row["query"].(int)
		if !ok || i < 0 || i >= len(qs) {
			continue
		}
		host, _ := row["nameserver"].(string)
		out = append(out, srcFor(host, qs[i]))
	}
	return out
}
