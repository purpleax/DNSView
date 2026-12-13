package checks

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
	"dnsview/external"
)

// MaxSubdomains is how many found names one run resolves. They are asked
// for at the bulk rate, so a full run takes under a minute.
const MaxSubdomains = 500

// TagSubdomain marks the lookups of names found in certificate logs.
const TagSubdomain = "subdomain"

// What resolving a found name showed.
const (
	SubResolves = "resolves" // it has an address
	SubNoAddr   = "no-address"
	SubGone     = "gone"     // the name no longer exists
	SubDangling = "dangling" // an alias whose target does not exist
	SubFailed   = "failed"   // no usable answer
	SubSkipped  = "skipped"  // over the limit, or the run was stopped
)

// SubdomainsRequest asks which names under a domain appear in public
// certificate transparency logs.
type SubdomainsRequest struct {
	Name string `json:"name"`
	// Owner also asks Team Cymru, a third party, which network the
	// addresses are in, to name the host of names whose aliases do not.
	Owner bool `json:"owner"`
}

// SubdomainRow is one found name and what it resolves to now.
type SubdomainRow struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// Addresses are the A records, or AAAA when there are no A records.
	Addresses []string `json:"addresses"`
	// Alias is the chain of CNAME targets, if the name is an alias.
	Alias []string `json:"alias"`
	// Certs is how many logged certificates name it; LastExpiry is the
	// latest end date among them.
	Certs      int        `json:"certs"`
	FirstSeen  *time.Time `json:"first_seen"`
	LastExpiry *time.Time `json:"last_expiry"`
	Error      string     `json:"error,omitempty"`
	// Service is the CDN or host the name is served from, when dnsview
	// recognises it; Kind is "cdn", "platform" or "cloud", and By says
	// whether the alias or the network gave it away.
	Service string `json:"service"`
	Kind    string `json:"kind"`
	By      string `json:"by"`
	// Network is the operator of the network the first address is in, when
	// the owner lookup ran and the operator is not a service dnsview knows.
	Network string `json:"network"`
}

// EstateGroup is one line of the CDN map: a service and how many of the
// domain's names it serves.
type EstateGroup struct {
	Service string `json:"service"`
	Kind    string `json:"kind"`
	Names   int    `json:"names"`
}

// maxEstateNetworks bounds the Team Cymru questions of one run.
const maxEstateNetworks = 64

// mapEstate names the CDN or host of every row that resolves: from its
// aliases, and, when owner is set, from the network its first address is
// in. Team Cymru is asked once for each /24 or /64, as in the edge check.
func mapEstate(ctx context.Context, e *engine.Engine, c *collector, system []engine.Upstream, rows []SubdomainRow, owner bool) {
	rank := map[string]int{"cdn": 3, "platform": 2, "cloud": 1}
	type netw struct {
		asns []string
		rows []int
	}
	nets := map[netip.Prefix]*netw{}
	var order []netip.Prefix
	for i := range rows {
		row := &rows[i]
		if row.State != SubResolves {
			continue
		}
		var best *service
		for _, a := range row.Alias {
			if m := serviceByAlias(a); m != nil && (best == nil || rank[m.Kind] >= rank[best.Kind]) {
				best = m
			}
		}
		if best != nil {
			row.Service, row.Kind, row.By = best.Name, best.Kind, "alias"
		}
		// A CDN named by the alias is the answer; anything less may have a
		// CDN in front of it that only the network shows.
		if !owner || (best != nil && best.Kind == "cdn") || len(row.Addresses) == 0 {
			continue
		}
		ip, err := netip.ParseAddr(row.Addresses[0])
		if err != nil {
			continue
		}
		bits := 24
		if ip.Is6() {
			bits = 64
		}
		b, _ := ip.Unmap().Prefix(bits)
		if nets[b] == nil {
			if len(order) == maxEstateNetworks {
				continue
			}
			nets[b] = &netw{}
			order = append(order, b)
		}
		nets[b].rows = append(nets[b].rows, i)
	}
	if len(order) == 0 {
		return
	}
	r := &edgeRun{ctx: ctx, e: e, c: c, system: system}
	var wg sync.WaitGroup
	tick := time.NewTicker(bulkInterval)
	defer tick.Stop()
	for i, b := range order {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := r.owner(cymruName(b.Addr()))
			if f := fields(txt(q)); q.OK() && q.Rcode == "NOERROR" && len(f) >= 5 {
				nets[b].asns = strings.Fields(f[0])
			}
		}()
	}
	wg.Wait()

	// Networks no known service runs are named after their operator.
	names := map[string]string{}
	var mu sync.Mutex
	for _, b := range order {
		known := false
		for _, a := range nets[b].asns {
			known = known || serviceByASN(a) != nil
		}
		if known || len(nets[b].asns) == 0 {
			continue
		}
		a := nets[b].asns[0]
		if _, seen := names[a]; seen || ctx.Err() != nil {
			continue
		}
		names[a] = ""
		if _, err := fmt.Sscanf(a, "%d", new(uint32)); err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f := fields(txt(r.owner("AS" + a + "." + CymruASN))); len(f) >= 5 {
				mu.Lock()
				names[a] = f[4]
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	for _, b := range order {
		n := nets[b]
		var best *service
		for _, a := range n.asns {
			if m := serviceByASN(a); m != nil && (best == nil || rank[m.Kind] > rank[best.Kind]) {
				best = m
			}
		}
		for _, i := range n.rows {
			row := &rows[i]
			switch {
			case best != nil && rank[best.Kind] > rank[row.Kind]:
				row.Service, row.Kind, row.By = best.Name, best.Kind, "network"
			case best == nil && row.Service == "" && len(n.asns) > 0:
				row.Network = strings.TrimSpace("AS" + n.asns[0] + " " + names[n.asns[0]])
			}
		}
	}
}

// estateFinding sums the rows up as the CDN map.
func estateFinding(domain string, rows []SubdomainRow, owner bool) (engine.Finding, bool) {
	count := map[string]*EstateGroup{}
	var groups []*EstateGroup
	live, unknown := 0, 0
	for _, r := range rows {
		if r.State != SubResolves {
			continue
		}
		live++
		if r.Service == "" {
			unknown++
			continue
		}
		g := count[r.Service]
		if g == nil {
			g = &EstateGroup{Service: r.Service, Kind: r.Kind}
			count[r.Service] = g
			groups = append(groups, g)
		}
		g.Names++
	}
	if live == 0 {
		return engine.Finding{}, false
	}
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].Names > groups[j].Names })
	out := make([]EstateGroup, len(groups))
	var parts []string
	for i, g := range groups {
		out[i] = *g
		parts = append(parts, fmt.Sprintf("%d on %s", g.Names, g.Service))
	}
	if unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d not recognised", unknown))
	}
	ev := map[string]any{"estate": out, "live": live, "unidentified": unknown, "owner_lookup": owner}
	title := fmt.Sprintf("%s under %s: %s", capital(plural(live, "live name", "live names")), domain, strings.Join(parts, ", "))
	expl := "Each name that resolves was matched against dnsview's built-in list of CDNs, website platforms and cloud hosts, by its aliases"
	if owner {
		expl += " and by the network its address is in (looked up at Team Cymru, a third party)."
	} else {
		expl += " only. Tick the network-owner box and run again to place the names whose aliases give nothing away."
	}
	if unknown > 0 && owner {
		expl += " Names not recognised are on a network that is none of those; the table names its operator."
	}
	say := fmt.Sprintf("Of the %s in use under %s, %s.", plural(live, "subdomain", "subdomains"), domain, strings.Join(parts, ", "))
	if unknown > 0 && !owner {
		say += " Ticking the network-owner box may place the ones not recognised."
	}
	return engine.Finding{Severity: SevInfo, Title: title, Explanation: expl, Plain: say, Evidence: ev}, true
}

func subdomainTarget(name string) (string, error) {
	t, err := engine.ParseTarget(name)
	if err != nil {
		return "", err
	}
	host := strings.TrimSuffix(t.Name, ".")
	if t.IsIP || !strings.Contains(host, ".") || strings.ContainsAny(host, "*_") {
		return "", fmt.Errorf("enter a domain name, such as example.com")
	}
	return host, nil
}

// ValidateSubdomains checks the input; nothing is sent until it passes.
func ValidateSubdomains(req SubdomainsRequest) error {
	_, err := subdomainTarget(req.Name)
	return err
}

// aliasChain returns the CNAME targets in an answer, in order from name.
func aliasChain(answers []engine.Record, name string) []string {
	var chain []string
	at := canon(name)
	for range answers {
		next := ""
		for _, r := range answers {
			if r.Type == "CNAME" && canon(r.Name) == at {
				next = canon(r.Data)
			}
		}
		if next == "" {
			break
		}
		chain = append(chain, bare(next))
		at = next
	}
	return chain
}

// Subdomains searches the certificate transparency logs once, through
// crt.sh, then looks each found name up through the system resolver and
// flags the ones that no longer resolve or are aliases to a name that does
// not exist. It is passive: no name is guessed, and the domain's own servers
// see nothing but ordinary lookups.
func Subdomains(ctx context.Context, e *engine.Engine, ext *external.Client, req SubdomainsRequest, emit func(engine.Query)) (*engine.Result, error) {
	domain, err := subdomainTarget(req.Name)
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "subdomains", Target: domain, Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()
	rec := &external.Recorder{}

	found, err := ext.CertNames(rec.Attach(ctx), domain)
	if err != nil {
		var down *external.ErrCertSearchDown
		title, expl := "The certificate search failed", capital(err.Error())+"."
		if errors.As(err, &down) {
			title = "crt.sh is not answering"
			expl = fmt.Sprintf("The certificate search service did not give a usable answer (%s). crt.sh is a free public service and is often overloaded; nothing is wrong with %s. Try again in a few minutes.", down.Why, domain)
		}
		res.Findings = append(res.Findings, engine.Finding{Code: "estate.failed", Severity: SevError, Title: title, Explanation: expl,
			Plain:    fmt.Sprintf("The subdomains of %s could not be listed, because the public service that holds the list did not answer. Nothing is wrong with the domain; try again in a few minutes.", domain),
			Evidence: map[string]any{"domain": domain, "requests": rec.Sent(), EvSources: sentSources("", rec.Sent(), capital(err.Error()))}})
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}

	rows := make([]SubdomainRow, len(found.Names))
	for i, n := range found.Names {
		rows[i] = SubdomainRow{Name: n.Name, State: SubSkipped, Addresses: []string{}, Alias: []string{}, Certs: n.Certs, FirstSeen: n.FirstSeen, LastExpiry: n.LastExpiry}
	}
	ask := len(rows)
	if ask > MaxSubdomains {
		ask = MaxSubdomains
	}

	c := &collector{emit: emit}
	if ask > 0 {
		system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
		if err != nil {
			return nil, err
		}
		var wg sync.WaitGroup
		tick := time.NewTicker(bulkInterval)
		defer tick.Stop()
	send:
		for i := 0; i < ask; i++ {
			if i > 0 {
				select {
				case <-tick.C:
				case <-ctx.Done():
					break send
				}
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				resolveSubdomain(ctx, e, c, system, &rows[i])
			}()
		}
		wg.Wait()
		mapEstate(ctx, e, c, system, rows, req.Owner)
	}
	res.Queries = c.qs
	if res.Queries == nil {
		res.Queries = []engine.Query{}
	}
	res.DurationMS = time.Since(start).Milliseconds()

	counts := map[string]int{}
	var dangling, gone []string
	for _, r := range rows {
		counts[r.State]++
		switch r.State {
		case SubDangling:
			dangling = append(dangling, r.Name)
		case SubGone:
			gone = append(gone, r.Name)
		}
	}
	wild := make([]string, len(found.Wildcards))
	for i, w := range found.Wildcards {
		wild[i] = w.Name
	}

	// What the findings rest on: the one search of the logs, and the
	// lookups of the names each finding lists.
	about := queriesAbout(res.Queries)
	logged := make([]string, len(rows))
	for i, r := range rows {
		logged[i] = r.Name
	}
	search := func(what string, lines ...string) []engine.Source {
		head := fmt.Sprintf("%s naming %s under %s", plural(found.Entries, "certificate entry", "certificate entries"), plural(len(rows), "hostname", "hostnames"), domain)
		return sentSources(what, rec.Sent(), append([]string{head}, capLines(lines, 50)...)...)
	}
	lookups := func(names []string, label func(string) string) []engine.Source {
		var out []engine.Source
		for _, n := range names {
			for _, q := range about[strings.ToLower(n)] {
				out = append(out, srcFor(label(n), q))
			}
		}
		return out
	}
	plain := func(n string) string { return n }

	sev := SevOK
	if len(rows) == 0 {
		sev = SevInfo
	}
	var parts []string
	for _, p := range []struct{ key, text string }{
		{SubResolves, "%d resolve to an address"}, {SubNoAddr, "%d exist but have no address"}, {SubGone, "%d no longer exist"},
		{SubDangling, "%d are aliases to a name that does not exist"}, {SubFailed, "%d could not be checked"}, {SubSkipped, "%d were not looked up"},
	} {
		if counts[p.key] > 0 {
			parts = append(parts, fmt.Sprintf(p.text, counts[p.key]))
		}
	}
	expl := fmt.Sprintf("No certificate logged in the public certificate transparency logs names a host under %s.", domain)
	if len(rows) > 0 {
		expl = fmt.Sprintf("These are the hostnames that appear in certificates logged for %s. Looked up now: %s. The list shows what has had a certificate, not everything that exists; names that never had one are not found, and nothing was guessed.",
			domain, strings.Join(parts, ", "))
	}
	say := fmt.Sprintf("No subdomains of %s were found in the public records of security certificates.", domain)
	if len(rows) > 0 {
		say = fmt.Sprintf("%s of %s found in the public records of security certificates. Checked now: %s.", capital(plural(len(rows), "subdomain was", "subdomains were")), domain, strings.Join(parts, ", "))
		if counts[SubDangling] > 0 {
			say += " The ones that point at something no longer there should be removed."
		}
	}
	res.Findings = append(res.Findings, engine.Finding{
		Severity:    sev,
		Title:       fmt.Sprintf("%s found in certificate logs for %s", capital(plural(len(rows), "name", "names")), domain),
		Explanation: expl,
		Plain:       say,
		Evidence: map[string]any{"rows": rows, "counts": counts, "entries": found.Entries, "wildcards": wild, "requests": rec.Sent(),
			EvSources: append(search("Names in the logs", logged...), capSources(lookups(logged, plain))...)},
	})
	if f, ok := estateFinding(domain, rows, req.Owner); ok {
		// Each name placed, with the answer that placed it; then the
		// network-owner answers, for the names placed by their network.
		var live []string
		placed := map[string]string{}
		for _, r := range rows {
			if r.State != SubResolves {
				continue
			}
			live = append(live, r.Name)
			switch {
			case r.Service != "":
				placed[r.Name] = fmt.Sprintf("%s: %s, by its %s", r.Name, r.Service, r.By)
			case r.Network != "":
				placed[r.Name] = fmt.Sprintf("%s: not recognised, network %s", r.Name, r.Network)
			default:
				placed[r.Name] = r.Name + ": not recognised"
			}
		}
		from := capTo(lookups(live, func(n string) string { return placed[n] }), 40)
		var owners []engine.Source
		for _, q := range res.Queries {
			for _, t := range q.Tags {
				if t == TagOwner {
					owners = append(owners, srcFor("Network owner (Team Cymru)", q))
				}
			}
		}
		from = append(from, capTo(owners, 20)...)
		from = append(from, srcNote("", "Which service does each alias or network belong to?", "dnsview's built-in list of CDNs and hosting services", "Each name above was matched against the list by its alias, or by the network number (AS) of its first address."))
		f.Evidence = withSources(f.Evidence, from...)
		res.Findings = append(res.Findings, f)
	}
	if len(dangling) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Code: "estate.dangling",
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%s to a target that does not exist", capital(plural(len(dangling), "alias points", "aliases point"))),
			Explanation: "Each of these is a CNAME whose target no longer exists. If the target is at a hosting service where anyone can claim the name, someone else could claim it and serve content under your domain (a subdomain takeover). Remove the record, or point it somewhere that exists.",
			Plain:       fmt.Sprintf("%s at a service that is no longer there. Someone else could claim that spot and publish under your domain, so remove each one or point it somewhere that exists.", capital(plural(len(dangling), "subdomain points", "subdomains point"))),
			Evidence:    map[string]any{"names": dangling, EvSources: capSources(lookups(dangling, plain))},
		})
	}
	if len(gone) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Code: "estate.gone",
			Severity:    SevInfo,
			Title:       fmt.Sprintf("%s no longer %s", capital(plural(len(gone), "name", "names")), map[bool]string{true: "resolves", false: "resolve"}[len(gone) == 1]),
			Explanation: "A certificate was once issued for each of these, but the DNS now says the name does not exist. That is normal for retired services; it is listed so you can confirm each was meant to go.",
			Plain:       fmt.Sprintf("%s once had a security certificate but %s. That is normal for retired services; check that each was meant to go.", capital(plural(len(gone), "subdomain", "subdomains")), map[bool]string{true: "no longer exists", false: "no longer exist"}[len(gone) == 1]),
			Evidence:    map[string]any{"names": gone, EvSources: capSources(lookups(gone, plain))},
		})
	}
	if len(wild) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Code: "estate.wildcards",
			Severity:    SevInfo,
			Title:       fmt.Sprintf("%s in the logs", capital(plural(len(wild), "wildcard certificate name", "wildcard certificate names"))),
			Explanation: "A wildcard certificate covers every name one level below it, so hosts served under it never appear in the logs by name. Wildcards are listed, not looked up.",
			Plain:       fmt.Sprintf("%s every subdomain at once, so some subdomains may exist that this list cannot show.", capital(plural(len(wild), "certificate covers", "certificates cover"))),
			Evidence:    map[string]any{"names": wild, EvSources: search("Wildcard names in the logs", wild...)},
		})
	}
	if len(rows) > MaxSubdomains {
		res.Findings = append(res.Findings, engine.Finding{Code: "estate.limit",
			Severity:    SevInfo,
			Title:       fmt.Sprintf("Only the first %d names were looked up", MaxSubdomains),
			Explanation: fmt.Sprintf("The logs hold %d names for this domain. dnsview looks up at most %d in one run, at no more than %d a second; the rest are listed without a result.", len(rows), MaxSubdomains, BulkRate),
			Plain:       fmt.Sprintf("This domain has %d subdomains on record, and only the first %d were checked. The rest are listed without a result.", len(rows), MaxSubdomains),
			Evidence:    map[string]any{"found": len(rows), "looked_up": MaxSubdomains, EvSources: search("Names in the logs")},
		})
	}
	return res, nil
}

// resolveSubdomain looks one found name up and fills in its row. It asks
// for A records, and for AAAA only when there are none.
func resolveSubdomain(ctx context.Context, e *engine.Engine, c *collector, system []engine.Upstream, row *SubdomainRow) {
	fqdn := canon(row.Name)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := e.ExchangeFirst(ctx, engine.Request{Name: fqdn, Type: qtype}, system)
		q.Resolver, q.Tags = "System", []string{TagSubdomain}
		c.add(q)
		want := engine.TypeName(qtype)
		switch {
		case !q.OK():
			row.State, row.Error = SubFailed, q.Error
			return
		case q.Rcode == "NXDOMAIN":
			row.State = SubGone
			if chain := aliasChain(q.Answers, fqdn); len(chain) > 0 {
				row.Alias, row.State = chain, SubDangling
			}
			return
		case q.Rcode != "NOERROR":
			row.State, row.Error = SubFailed, "the resolver answered "+q.Rcode
			return
		}
		if chain := aliasChain(q.Answers, fqdn); len(chain) > 0 {
			row.Alias = chain
		}
		for _, r := range q.Answers {
			if r.Type == want {
				row.Addresses = append(row.Addresses, r.Data)
			}
		}
		if len(row.Addresses) > 0 {
			row.Addresses = sortedUnique(row.Addresses)
			row.State = SubResolves
			return
		}
	}
	row.State = SubNoAddr
	if len(row.Alias) == 0 {
		return
	}
	// An alias with no address: see whether its target exists at all. Most
	// resolvers say so in the first answer; this covers the ones that do not.
	q := e.ExchangeFirst(ctx, engine.Request{Name: canon(row.Alias[len(row.Alias)-1]), Type: dns.TypeA}, system)
	q.Resolver, q.Tags = "System", []string{TagSubdomain}
	c.add(q)
	if q.OK() && q.Rcode == "NXDOMAIN" {
		row.State = SubDangling
	}
}
