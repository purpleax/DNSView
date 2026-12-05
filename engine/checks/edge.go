package checks

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"dnsview/engine"
	"dnsview/external"
)

// Tags the edge check puts on queries.
const (
	TagChain  = "chain"  // a step of the alias chain, asked of the system resolver
	TagPTR    = "ptr"    // a reverse lookup of one address
	TagOwner  = "owner"  // a network-owner lookup at Team Cymru
	TagSubnet = "subnet" // a question sent with a client subnet
)

// The Team Cymru IP-to-ASN zones, as listed in SPEC.md (Defaults and
// external services) and checked against the service's page on
// 4 December 2026. Each is asked for TXT records through the system
// resolver.
const (
	CymruOrigin4 = "origin.asn.cymru.com."
	CymruOrigin6 = "origin6.asn.cymru.com."
	CymruASN     = "asn.cymru.com."
)

const (
	// maxChain bounds how many aliases are followed.
	maxChain = 10
	// MaxSubnets is how many client subnets one run may test.
	MaxSubnets = 8
	// maxAddresses bounds the reverse and owner lookups of one run.
	maxAddresses = 16
)

// EdgeRequest asks where a name ends up.
type EdgeRequest struct {
	Name string `json:"name"`
	// Owner also looks up the reverse name and the network owner of each
	// address. The owner lookup goes to a third party, Team Cymru, so it
	// only happens when asked for.
	Owner bool `json:"owner"`
	// Subnets are client networks, such as "203.0.113.0/24", to send to
	// the name's own nameservers to see how the answer changes by region.
	Subnets []string `json:"subnets"`
}

// ValidateEdge checks a request without sending anything.
func ValidateEdge(req EdgeRequest) error {
	_, _, err := parseEdge(req)
	return err
}

func parseEdge(req EdgeRequest) (engine.Target, []netip.Prefix, error) {
	target, err := engine.ParseTarget(req.Name)
	if err != nil {
		return target, nil, err
	}
	subnets, err := ParseSubnets(req.Subnets)
	if err != nil {
		return target, nil, err
	}
	if target.IsIP && len(subnets) > 0 {
		return target, nil, fmt.Errorf("client subnets are tested against a name, not an IP address")
	}
	return target, subnets, nil
}

// ParseSubnets reads client subnets written as networks ("203.0.113.0/24")
// or single addresses, separated by commas or spaces. A single address, or
// a network narrower than /24 (IPv4) or /56 (IPv6), is widened to that
// size: sending more of an address than that is discouraged (RFC 7871) and
// servers do not use it.
func ParseSubnets(in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, s := range in {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
			var p netip.Prefix
			if addr, err := netip.ParseAddr(part); err == nil {
				if addr.Zone() != "" {
					return nil, fmt.Errorf("%q has an interface zone; enter the network without it", part)
				}
				p = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
			} else if p, err = netip.ParsePrefix(part); err != nil {
				return nil, fmt.Errorf("%q is not a network such as 203.0.113.0/24", part)
			}
			widest := 24
			if p.Addr().Is6() {
				widest = 56
			}
			if p.Bits() > widest {
				p = netip.PrefixFrom(p.Addr(), widest)
			}
			if p.Bits() == 0 {
				return nil, fmt.Errorf("%q covers every address; enter a real network", part)
			}
			p = p.Masked()
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) > MaxSubnets {
		return nil, fmt.Errorf("too many client subnets (%d); the limit is %d", len(out), MaxSubnets)
	}
	return out, nil
}

type edgeRun struct {
	ctx    context.Context
	e      *engine.Engine
	c      *collector
	system []engine.Upstream

	mu    sync.Mutex
	zones map[string][]nsHost // nameservers of the zone holding a name
	// tag, if set, replaces TagSubnet on questions sent to nameservers.
	tag string
}

func (r *edgeRun) sys(name string, t uint16, tag string) engine.Query {
	q := r.e.ExchangeFirst(r.ctx, engine.Request{Name: name, Type: t}, r.system)
	q.Resolver = "System"
	q.Tags = []string{tag}
	r.c.add(q)
	return q
}

// mark is how many queries the run has made so far.
func (r *edgeRun) mark() int {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	return len(r.c.qs)
}

// since returns the queries made after a mark that carry the tag.
func (r *edgeRun) since(mark int, tag string) []engine.Query {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	var out []engine.Query
	for _, q := range r.c.qs[mark:] {
		for _, t := range q.Tags {
			if t == tag {
				out = append(out, q)
				break
			}
		}
	}
	return out
}

// sourcesIn reads the sources a finding already carries.
func sourcesIn(f engine.Finding) []engine.Source {
	out, _ := f.Evidence[EvSources].([]engine.Source)
	return out
}

// maxSources bounds how many sources one finding lists.
const maxSources = 50

// capSources cuts a long list of sources and says how many were left out.
func capSources(in []engine.Source) []engine.Source { return capTo(in, maxSources) }

func capTo(in []engine.Source, n int) []engine.Source {
	if len(in) <= n {
		return in
	}
	out := append([]engine.Source{}, in[:n]...)
	return append(out, srcNote("", fmt.Sprintf("%d more questions", len(in)-n), "listed under Every query sent", "Left out here to keep the list short."))
}

// capLines cuts a long list of answer lines and says how many were left out.
func capLines(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string{}, in[:n]...), fmt.Sprintf("… and %d more", len(in)-n))
}

// sentSources lists the requests made to a service that is not a DNS
// server. The lines the finding used came back from the last of them.
func sentSources(what string, sent []external.Sent, answer ...string) []engine.Source {
	out := make([]engine.Source, 0, len(sent))
	for i, s := range sent {
		if i == len(sent)-1 {
			out = append(out, srcSent(what, s, answer...))
		} else {
			out = append(out, srcSent(what, s, "Answered or failed on the way to the request below; see the request log."))
		}
	}
	if len(out) == 0 {
		out = append(out, srcNote(what, "No request was sent", "dnsview", answer...))
	}
	return out
}

// queriesAbout indexes queries by the name they asked about.
func queriesAbout(qs []engine.Query) map[string][]engine.Query {
	out := map[string][]engine.Query{}
	for _, q := range qs {
		if f := strings.Fields(q.Question); len(f) > 0 {
			k := strings.ToLower(strings.TrimSuffix(f[0], "."))
			out[k] = append(out[k], q)
		}
	}
	return out
}

// owner asks one Team Cymru question through the system resolver.
func (r *edgeRun) owner(name string) engine.Query {
	return r.sys(name, dns.TypeTXT, TagOwner)
}

// AliasStep is one link of an alias chain.
type AliasStep struct {
	From string `json:"name"`
	To   string `json:"target"`
}

// follow walks the CNAME records in one answer from name and returns the
// steps taken, the name reached and its records of the type asked for.
func follow(answers []engine.Record, name, want string, seen map[string]bool) (steps []AliasStep, end string, found []engine.Record, loop bool) {
	end = name
	for moved := true; moved; {
		moved = false
		for _, rec := range answers {
			if rec.Type == "CNAME" && canon(rec.Name) == end {
				to := canon(rec.Data)
				steps = append(steps, AliasStep{bare(end), bare(to)})
				if seen[to] {
					return steps, to, nil, true
				}
				seen[to] = true
				end, moved = to, true
				break
			}
		}
	}
	for _, rec := range answers {
		if rec.Type == want && canon(rec.Name) == end {
			found = append(found, rec)
		}
	}
	return steps, end, found, false
}

// Edge follows a name's aliases to its final addresses and, when asked,
// finds who runs the networks they are in and how the answer changes with
// the client's network. emit, if not nil, is called as each response arrives.
func Edge(ctx context.Context, e *engine.Engine, req EdgeRequest, emit func(engine.Query)) (*engine.Result, error) {
	target, subnets, err := parseEdge(req)
	if err != nil {
		return nil, err
	}
	system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "edge", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	r := &edgeRun{ctx: ctx, e: e, c: &collector{emit: emit}, system: system, zones: map[string][]nsHost{}}
	add := func(f ...engine.Finding) { res.Findings = append(res.Findings, f...) }

	var addrs []netip.Addr
	var steps []AliasStep
	host := target.Input
	if target.IsIP {
		ip, _ := netip.ParseAddr(target.Input)
		addrs = []netip.Addr{ip.Unmap()}
	} else {
		var f engine.Finding
		f, addrs = r.chain(target.Name)
		add(f)
		steps, _ = f.Evidence["chain"].([]AliasStep)
		host = bare(target.Name)
	}
	var asns, ownerNames []string
	if req.Owner && len(addrs) > 0 {
		f := r.owners(addrs)
		add(f)
		ownerNames, _ = f.Evidence["owners"].([]string)
		if rows, ok := f.Evidence["addresses"].([]map[string]any); ok {
			for _, row := range rows {
				if a, ok := row["asn"].(string); ok {
					asns = append(asns, strings.Fields(a)...)
				}
			}
		}
	}
	if len(addrs) > 0 {
		// The answer most people came for goes first.
		who := whoServes(host, steps, req.Owner, asns, ownerNames)
		// It rests on the same answers as the findings it was worked out
		// from, and on the list built into dnsview.
		var basis []engine.Source
		for _, f := range res.Findings {
			basis = append(basis, sourcesIn(f)...)
		}
		who.Evidence = withSources(who.Evidence, append(basis, whoNote(who))...)
		res.Findings = append([]engine.Finding{who}, res.Findings...)
		// With a service named, or aliases that may hide a traffic manager,
		// look for a second CDN behind the same name.
		managed := false
		for _, s := range steps {
			managed = managed || ruleBySuffix(trafficManagers, s.To) != ""
		}
		if id, _ := who.Evidence["identified"].(bool); !target.IsIP && (id || managed) {
			if f, ok := r.steering(target.Name); ok {
				add(f)
			}
		}
	}
	if len(subnets) > 0 {
		add(r.subnets(target.Name, subnets))
	}
	res.Queries = r.c.qs
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// chain asks the system resolver for the name's addresses and reports the
// aliases on the way.
func (r *edgeRun) chain(name string) (engine.Finding, []netip.Addr) {
	var (
		steps []AliasStep
		rows  []map[string]any
		addrs []netip.Addr
	)
	var asked []engine.Query // every question the finding rests on
	seen := map[string]bool{name: true}
	cur := name
	host := bare(name)
	ev := func() map[string]any {
		if steps == nil {
			steps = []AliasStep{}
		}
		if rows == nil {
			rows = []map[string]any{}
		}
		return map[string]any{"chain": steps, "final_name": bare(cur), "addresses": rows, EvSources: srcs(asked...)}
	}
	path := func() string {
		parts := []string{host}
		for _, s := range steps {
			parts = append(parts, s.To)
		}
		return strings.Join(parts, " → ")
	}

	var last engine.Query
	for hop := 0; ; hop++ {
		q := r.sys(cur, dns.TypeA, TagChain)
		last = q
		asked = append(asked, q)
		if !q.OK() {
			return engine.Finding{Severity: SevError, Title: fmt.Sprintf("Could not look up %s", bare(cur)),
				Explanation: "The system resolver did not answer: " + q.Error + ".",
				Plain:       fmt.Sprintf("This Mac could not find out where %s leads, so nothing can be said about it yet. Try again in a moment.", bare(cur)), Evidence: ev()}, nil
		}
		more, end, found, loop := follow(q.Answers, cur, "A", seen)
		steps = append(steps, more...)
		if loop {
			cur = end
			return engine.Finding{Severity: SevError, Title: fmt.Sprintf("The aliases of %s go round in a loop", host),
				Explanation: fmt.Sprintf("Following the CNAME records leads back to a name already passed: %s. Nothing can connect to this name until the loop is removed.", path()),
				Plain:       fmt.Sprintf("%s is set up to point at another name that points back again, so visitors can never reach it. One of the pointers needs to be removed.", host),
				Evidence:    ev()}, nil
		}
		moved := end != cur
		cur = end
		for _, rec := range found {
			if ip, err := netip.ParseAddr(rec.Data); err == nil {
				addrs = append(addrs, ip)
				rows = append(rows, map[string]any{"address": rec.Data, "family": "IPv4", "ttl": rec.TTL})
			}
		}
		if len(found) > 0 || !moved || q.Rcode != "NOERROR" {
			break
		}
		if hop == maxChain {
			return engine.Finding{Severity: SevError, Title: fmt.Sprintf("%s has more than %d aliases in a row", host, maxChain),
				Explanation: "Resolvers give up on chains this long. " + path() + ".",
				Plain:       fmt.Sprintf("%s is passed from one name to the next more than %d times before reaching a server, which is too many for visitors to follow. Shorten the chain.", host, maxChain), Evidence: ev()}, nil
		}
	}
	if last.Rcode == "NXDOMAIN" {
		if len(steps) == 0 {
			return engine.Finding{Severity: SevError, Title: fmt.Sprintf("%s does not exist", host),
				Explanation: "The system resolver answered NXDOMAIN: there are no records of any type at this name.",
				Plain:       fmt.Sprintf("Nothing is set up at %s, so visitors cannot reach it. Check the spelling, or add it where the domain's records are kept.", host), Evidence: ev()}, nil
		}
		return engine.Finding{Severity: SevError, Title: fmt.Sprintf("The alias chain of %s ends at a name that does not exist", host),
			Explanation: fmt.Sprintf("%s. The last name, %s, has no records, so nothing can connect. If it belonged to a hosting or CDN service that has been closed, someone else may be able to claim it.", path(), bare(cur)),
			Plain:       fmt.Sprintf("%s points at %s, which is no longer there, so visitors cannot reach it. Remove the pointer or aim it at a service that exists; left as it is, someone else may be able to claim it.", host, bare(cur)),
			Evidence:    ev()}, nil
	}
	if last.Rcode != "NOERROR" {
		return engine.Finding{Severity: SevError, Title: fmt.Sprintf("Looking up %s failed with %s", bare(cur), last.Rcode),
			Explanation: "The system resolver could not get an answer for this name.",
			Plain:       fmt.Sprintf("Looking up %s failed, so visitors may not be able to reach it. The servers that hold the domain's records need checking.", bare(cur)), Evidence: ev()}, nil
	}

	q6 := r.sys(cur, dns.TypeAAAA, TagChain)
	asked = append(asked, q6)
	if q6.OK() {
		_, _, found, _ := follow(q6.Answers, cur, "AAAA", map[string]bool{})
		for _, rec := range found {
			if ip, err := netip.ParseAddr(rec.Data); err == nil {
				addrs = append(addrs, ip)
				rows = append(rows, map[string]any{"address": rec.Data, "family": "IPv6", "ttl": rec.TTL})
			}
		}
	}

	n := plural(len(addrs), "address", "addresses")
	switch {
	case len(addrs) == 0 && len(steps) == 0:
		return engine.Finding{Severity: SevWarn, Title: fmt.Sprintf("%s has no addresses", host),
			Explanation: "The name exists but has neither A nor AAAA records, so nothing can connect to it.",
			Plain:       fmt.Sprintf("%s exists but does not lead to any server, so nothing can connect to it. Point it at a server if it should be reachable.", host), Evidence: ev()}, nil
	case len(addrs) == 0:
		return engine.Finding{Severity: SevWarn, Title: fmt.Sprintf("The alias chain of %s ends with no addresses", host),
			Explanation: fmt.Sprintf("%s. The last name exists but has neither A nor AAAA records.", path()),
			Plain:       fmt.Sprintf("%s is passed on to %s, which does not lead to any server, so nothing can connect to it. Point it somewhere that answers.", host, bare(cur)), Evidence: ev()}, nil
	case len(steps) == 0:
		return engine.Finding{Severity: SevOK, Title: fmt.Sprintf("%s points straight at %s", host, n),
			Explanation: "There is no alias (CNAME) in between: the name holds its own address records.",
			Plain:       fmt.Sprintf("%s leads directly to %s, with no other name in between.", host, n), Evidence: ev()}, addrs
	}
	return engine.Finding{Severity: SevOK,
		Title:       fmt.Sprintf("%s reaches %s through %s", host, n, plural(len(steps), "alias", "aliases")),
		Explanation: fmt.Sprintf("%s. The addresses belong to the last name in the chain, so whoever runs %s decides where visitors go.", path(), bare(cur)),
		Plain:       fmt.Sprintf("%s is passed on to %s, and whoever runs that name decides which servers visitors reach.", host, bare(cur)),
		Evidence:    ev()}, addrs
}

// cymruName is the name to ask for the network an address is in.
func cymruName(ip netip.Addr) string {
	rev := dnsutil.ReverseAddr(ip) // d.c.b.a.in-addr.arpa. or nibbles.ip6.arpa.
	if ip.Is4() {
		return strings.TrimSuffix(rev, "in-addr.arpa.") + CymruOrigin4
	}
	return strings.TrimSuffix(rev, "ip6.arpa.") + CymruOrigin6
}

// txt returns the text of the first TXT record in a response.
func txt(q engine.Query) string {
	if m := q.Message(); m != nil {
		for _, rr := range m.Answer {
			if t, ok := rr.(*dns.TXT); ok {
				return strings.Join(t.Txt, "")
			}
		}
	}
	return ""
}

func fields(s string) []string {
	parts := strings.Split(s, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// owners looks up the reverse name of each address and the network it is
// in. Addresses in the same /24 or /64 are in the same announced network,
// so Team Cymru is asked once for each, as its usage notes request.
func (r *edgeRun) owners(addrs []netip.Addr) engine.Finding {
	if len(addrs) > maxAddresses {
		addrs = addrs[:maxAddresses]
	}
	type network struct {
		asns                             []string
		prefix, country, registry, alloc string
		problem                          string
	}
	block := func(ip netip.Addr) netip.Prefix {
		bits := 24
		if ip.Is6() {
			bits = 64
		}
		p, _ := ip.Prefix(bits)
		return p
	}

	ptrs := make([]string, len(addrs))
	ptrQs := make([]engine.Query, len(addrs))
	netQs := map[netip.Prefix]engine.Query{}
	asQs := map[string]engine.Query{}
	var qmu sync.Mutex
	nets := map[netip.Prefix]*network{}
	var order []netip.Prefix
	for _, ip := range addrs {
		if b := block(ip); nets[b] == nil {
			nets[b] = &network{}
			order = append(order, b)
		}
	}
	var wg sync.WaitGroup
	for i, ip := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := r.sys(dnsutil.ReverseAddr(ip), dns.TypePTR, TagPTR)
			ptrQs[i] = q
			for _, rec := range q.Answers {
				if rec.Type == "PTR" {
					ptrs[i] = bare(rec.Data)
					break
				}
			}
		}()
	}
	for _, b := range order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := nets[b]
			var first netip.Addr
			for _, ip := range addrs {
				if block(ip) == b {
					first = ip
					break
				}
			}
			q := r.owner(cymruName(first))
			qmu.Lock()
			netQs[b] = q
			qmu.Unlock()
			f := fields(txt(q))
			switch {
			case !q.OK():
				n.problem = "Team Cymru's service did not answer through the system resolver: " + q.Error
			case q.Rcode == "NXDOMAIN":
				n.problem = "not in a network announced on the internet"
			case len(f) < 5:
				n.problem = "no usable answer"
			default:
				n.asns = strings.Fields(f[0])
				n.prefix, n.country, n.registry, n.alloc = f[1], f[2], strings.ToUpper(f[3]), f[4]
			}
		}()
	}
	wg.Wait()

	// One more question for the name of each network operator.
	names := map[string]string{}
	var asns []string
	for _, b := range order {
		for _, a := range nets[b].asns {
			if _, ok := names[a]; !ok {
				names[a] = ""
				asns = append(asns, a)
			}
		}
	}
	var mu sync.Mutex
	for _, a := range asns {
		if _, err := fmt.Sscanf(a, "%d", new(uint32)); err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := r.owner("AS" + a + "." + CymruASN)
			qmu.Lock()
			asQs[a] = q
			qmu.Unlock()
			if f := fields(txt(q)); len(f) >= 5 {
				mu.Lock()
				names[a] = f[4]
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	label := func(a string) string {
		if names[a] != "" {
			return "AS" + a + " " + names[a]
		}
		return "AS" + a
	}
	rows := make([]map[string]any, len(addrs))
	owners := map[string]bool{}
	unknown := 0
	for i, ip := range addrs {
		n := nets[block(ip)]
		row := map[string]any{"address": ip.String(), "reverse": ptrs[i]}
		if n.problem != "" {
			row["problem"] = n.problem
			unknown++
		} else {
			var ls []string
			for _, a := range n.asns {
				ls = append(ls, label(a))
				owners[label(a)] = true
			}
			row["asn"] = strings.Join(n.asns, " ")
			row["owner"] = strings.Join(ls, "; ")
			row["network"], row["country"], row["registry"], row["allocated"] = n.prefix, n.country, n.registry, n.alloc
		}
		rows[i] = row
	}
	list := keys(owners)
	sort.Strings(list)
	// The sources: the network each address is in, the name of each
	// network's operator, then the reverse name of each address.
	var from []engine.Source
	for _, b := range order {
		from = append(from, srcFor("Network holding "+b.String(), netQs[b]))
	}
	for _, a := range asns {
		if q, ok := asQs[a]; ok {
			from = append(from, srcFor("Who runs AS"+a, q))
		}
	}
	for i, ip := range addrs {
		from = append(from, srcFor("Reverse name of "+ip.String(), ptrQs[i]))
	}
	ev := map[string]any{"addresses": rows, "owners": list, "source": "Team Cymru IP-to-ASN, asked through the system resolver", EvSources: capSources(from)}
	const note = " The country is where the network is registered, not where the server is."
	switch {
	case len(list) == 0:
		return engine.Finding{Severity: SevWarn, Title: "Could not find the network owner of any address",
			Explanation: "Team Cymru's IP-to-ASN service gave no usable answer for these addresses. It can be slow to answer the first question about a network; running the lookup again a little later often works.",
			Plain:       "The company that runs the servers behind these addresses could not be looked up this time. Running the check again a little later often works.", Evidence: ev}
	case len(list) == 1 && unknown == 0:
		return engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("Every address is in a network run by %s", list[0]),
			Explanation: fmt.Sprintf("%s checked against the internet's routing table through Team Cymru.%s", capital(plural(len(addrs), "address", "addresses")), note),
			Plain:       fmt.Sprintf("All the servers behind this name sit in a network run by %s.", list[0]),
			Evidence:    ev}
	}
	title := fmt.Sprintf("The addresses are spread over %d network operators", len(list))
	if len(list) == 1 {
		title = fmt.Sprintf("The addresses that could be placed are in a network run by %s", list[0])
	}
	plain := fmt.Sprintf("The servers behind this name are spread over the networks of %d companies: %s.", len(list), strings.Join(list, "; "))
	if len(list) == 1 {
		plain = fmt.Sprintf("The servers that could be placed sit in a network run by %s; the rest could not be placed.", list[0])
	}
	return engine.Finding{Severity: SevInfo, Title: title,
		Explanation: fmt.Sprintf("%s.%s", strings.Join(list, "; "), note), Plain: plain, Evidence: ev}
}

// servers finds the nameservers of the zone that holds name by following
// the delegations from the root, once for each name.
func (r *edgeRun) servers(name string, qtype uint16) ([]nsHost, string) {
	r.mu.Lock()
	ns, ok := r.zones[name]
	r.mu.Unlock()
	if ok {
		return ns, ""
	}
	d := walkDelegation(r.ctx, r.e, r.c, name, qtype)
	last := d.last()
	if last.Kind == hopFailed {
		return nil, fmt.Sprintf("could not find the nameservers of %s: %s", bare(name), last.Why)
	}
	r.mu.Lock()
	r.zones[name] = last.Servers
	r.mu.Unlock()
	return last.Servers, ""
}

// SubnetRow is what one client subnet got.
type SubnetRow struct {
	Subnet  string      `json:"subnet"` // "" for the question sent without one
	Chain   []AliasStep `json:"chain"`
	Answers []string    `json:"answers"`
	Server  string      `json:"server"`
	// Scope is the widest network the answer holds for, as the last server
	// reported it: -1 when it ignored the subnet, 0 when the answer is the
	// same for everyone.
	Scope   int    `json:"scope"`
	Used    bool   `json:"used"`
	Problem string `json:"problem,omitempty"`
}

// askWithSubnet follows name to its addresses by asking each zone's own
// nameservers, sending the subnet with every question.
func (r *edgeRun) askWithSubnet(name string, subnet netip.Prefix) SubnetRow {
	row := SubnetRow{Chain: []AliasStep{}, Answers: []string{}, Scope: -1}
	if subnet.IsValid() {
		row.Subnet = subnet.String()
	}
	seen := map[string]bool{name: true}
	cur := name
	for hop := 0; hop <= maxChain; hop++ {
		servers, why := r.servers(cur, dns.TypeA)
		if why != "" {
			row.Problem = why
			return row
		}
		var q engine.Query
		asked := false
		for i := range servers {
			if i == maxTries {
				break
			}
			addr, err := servers[i].addr(r.ctx, r.e)
			if err != nil {
				continue
			}
			q = r.e.Exchange(r.ctx, engine.Request{Name: cur, Type: dns.TypeA, NoRecursion: true, Subnet: subnet,
				Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
			q.Resolver = servers[i].Host
			q.Tags = []string{TagSubnet}
			if r.tag != "" {
				q.Tags = []string{r.tag}
			}
			r.c.add(q)
			if q.OK() {
				asked = true
				row.Server = servers[i].Host
				break
			}
		}
		if !asked {
			row.Problem = fmt.Sprintf("no nameserver of %s answered", bare(cur))
			return row
		}
		if q.Subnet != nil {
			row.Scope = q.Subnet.Scope
			row.Used = row.Used || q.Subnet.Scope > 0
		}
		steps, end, found, loop := follow(q.Answers, cur, "A", seen)
		row.Chain = append(row.Chain, steps...)
		if loop {
			row.Problem = "the aliases go round in a loop"
			return row
		}
		for _, rec := range found {
			row.Answers = append(row.Answers, rec.Data)
		}
		if len(found) > 0 || end == cur {
			if len(found) == 0 {
				row.Problem = "no A records (" + q.Rcode + ")"
				if q.Rcode == "NOERROR" {
					row.Problem = "no A records"
				}
			}
			sort.Strings(row.Answers)
			return row
		}
		cur = end
	}
	row.Problem = "too many aliases in a row"
	return row
}

// subnets asks the name's own nameservers once without a client subnet and
// once with each subnet given, and compares what comes back.
func (r *edgeRun) subnets(name string, subnets []netip.Prefix) engine.Finding {
	host := bare(name)
	var from []engine.Source
	ask := func(s netip.Prefix) SubnetRow {
		at := r.mark()
		row := r.askWithSubnet(name, s)
		what := "No client subnet"
		if s.IsValid() {
			what = "Client subnet " + s.String()
		}
		for _, q := range r.since(at, TagSubnet) {
			from = append(from, srcFor(what, q))
		}
		return row
	}
	rows := []SubnetRow{ask(netip.Prefix{})}
	for _, s := range subnets {
		rows = append(rows, ask(s))
	}
	sig := func(row SubnetRow) string {
		var parts []string
		for _, s := range row.Chain {
			parts = append(parts, s.To)
		}
		return strings.Join(parts, ">") + "=" + strings.Join(row.Answers, ",")
	}
	distinct := map[string]bool{}
	used, ignored, failed := 0, 0, 0
	for _, row := range rows {
		if row.Problem != "" {
			failed++
			continue
		}
		distinct[sig(row)] = true
		if row.Subnet == "" {
			continue
		}
		switch {
		case row.Used:
			used++
		case row.Scope < 0:
			ignored++
		}
	}
	if from == nil {
		from = []engine.Source{srcNote("", host+" A", "the name's own nameservers", "No question could be sent: "+rows[0].Problem)}
	}
	ev := map[string]any{"name": host, "subnets": rows, "distinct_answers": len(distinct), EvSources: capSources(from)}
	n := len(subnets)
	const how = "dnsview asked the name's own nameservers directly, once with no client subnet and once with each one given."
	switch {
	case failed == len(rows):
		return engine.Finding{Severity: SevError, Title: fmt.Sprintf("Could not test client subnets for %s", host),
			Explanation: "None of the questions got an answer: " + rows[0].Problem + ".",
			Plain:       fmt.Sprintf("The test of whether %s sends visitors to different servers by location could not be run, because none of the questions got an answer.", host), Evidence: ev}
	case len(distinct) > 1:
		return engine.Finding{Severity: SevInfo,
			Title:       fmt.Sprintf("The answer for %s changes with the client's network", host),
			Explanation: fmt.Sprintf("%d different answers came back across %s. %s Visitors are steered to different servers depending on where their resolver says they are.", len(distinct), plural(n, "subnet", "subnets"), how),
			Plain:       fmt.Sprintf("%s sends visitors to different servers depending on where they are.", host),
			Evidence:    ev}
	case used > 0:
		return engine.Finding{Severity: SevInfo,
			Title:       fmt.Sprintf("The nameservers use the client subnet, but every subnet tested got the same answer for %s", host),
			Explanation: how + " The servers said their answer was specific to the network sent, yet the networks tried all map to the same place. Try subnets from regions further apart.",
			Plain:       fmt.Sprintf("%s can send visitors to different servers by location, but every location tried was sent to the same place. Try locations further apart.", host),
			Evidence:    ev}
	case ignored == n:
		return engine.Finding{Severity: SevInfo,
			Title:       fmt.Sprintf("The nameservers of %s ignore the client subnet", host),
			Explanation: how + " None of them returned the client-subnet option, so the answer does not depend on it. A service may still steer visitors by the address of the resolver that asks, which this test cannot see.",
			Plain:       fmt.Sprintf("%s does not use the visitor's own network to choose a server. It may still choose by a rougher measure of location that this test cannot see.", host),
			Evidence:    ev}
	}
	return engine.Finding{Severity: SevInfo,
		Title:       fmt.Sprintf("%s gets the same answer whatever the client's network", host),
		Explanation: how + " The servers understood the option and said the answer is the same for every network.",
		Plain:       fmt.Sprintf("%s sends every visitor to the same servers, wherever they are.", host),
		Evidence:    ev}
}
