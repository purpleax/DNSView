package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// Tags the health check puts on queries.
const (
	TagTCP     = "tcp"     // the reachability test over TCP
	TagRecord  = "record"  // a record fetched from the zone's own nameservers
	TagResolve = "resolve" // a target looked up through the system resolver
)

// HealthRequest asks for the health of the zone a name belongs to.
type HealthRequest struct {
	Name string
}

type healthRun struct {
	ctx     context.Context
	e       *engine.Engine
	c       *collector
	system  []engine.Upstream
	servers []nsHost // nameservers that answered for the zone
	zone    string
	mu      sync.Mutex
	cache   map[string]targetState
	tcp     map[string]engine.Query // each nameserver's reply over TCP
	parent  []engine.Source         // the parent zone's delegation
}

// targetState is what the system resolver says about a hostname.
type targetState struct {
	state string // "ok", "nxdomain", "noaddr" or "unknown"
	cname string // set when the name is an alias
	addrs []string
	why   string
	qs    []engine.Query // the questions the state was read from
}

// Health checks the zone a name belongs to: its nameservers, its SOA
// values, and records that are known to cause trouble. emit, if not nil, is
// called as each response arrives.
func Health(ctx context.Context, e *engine.Engine, req HealthRequest, emit func(engine.Query)) (*engine.Result, error) {
	target, err := engine.ParseTarget(req.Name)
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "health", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	c := &collector{emit: emit}
	add := func(f ...engine.Finding) { res.Findings = append(res.Findings, f...) }
	finish := func() (*engine.Result, error) {
		res.Queries = c.qs
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}

	d := walkDelegation(ctx, e, c, target.Name, dns.TypeSOA)
	last := d.last()
	if last.Kind == hopFailed {
		add(engine.Finding{Code: "dns.delegation.failed",
			Severity: SevError,
			Title:    fmt.Sprintf("Could not find the nameservers for %s", bare(target.Name)),
			Explanation: fmt.Sprintf("Following the delegations from the root stopped at %s: %s. Run a trace for the full path.",
				zoneLabel(last.Zone), last.Why),
			Plain:    fmt.Sprintf("The servers that should answer for %s could not be found, so nothing else could be checked. The domain may not be reachable at all.", bare(target.Name)),
			Evidence: map[string]any{"zone": bare(last.Zone), "why": last.Why, EvSources: walkSources(d, c.qs)},
		})
		return finish()
	}
	zone := last.Zone
	h := &healthRun{ctx: ctx, e: e, c: c, zone: zone, cache: map[string]targetState{}}
	h.system, _ = e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	// The delegation is the referral the parent zone's server gave: the
	// last-but-one step of the walk.
	if n := len(d.hops); n >= 2 && d.hops[n-2].Query >= 0 {
		h.parent = []engine.Source{srcHop("the parent zone, "+zoneLabel(d.hops[n-2].Zone), c.qs[d.hops[n-2].Query])}
	} else {
		h.parent = walkSources(d, c.qs)
	}

	servers := last.Servers
	if len(servers) > maxNameservers {
		servers = servers[:maxNameservers]
	}
	reports := askNameservers(ctx, e, c, servers, zone, zone, dns.TypeSOA)
	tcp := h.tcpCheck(reports)
	add(h.nameserverFindings(reports, tcp, hostNames(servers))...)

	var soa *engine.Record
	for i, r := range reports {
		if r.problem != "" {
			continue
		}
		h.servers = append(h.servers, servers[i])
		if soa == nil {
			for _, rec := range r.soa.Answers {
				if rec.Type == "SOA" {
					soa = &rec
					break
				}
			}
		}
	}
	if len(h.servers) == 0 {
		return finish()
	}
	if soa != nil {
		f := soaFinding(*soa, zone)
		for _, r := range reports {
			if r.problem == "" {
				f.Evidence = withSources(f.Evidence, srcFor(r.host, r.soa))
				break
			}
		}
		add(f)
	}

	// The remaining checks are independent, so they run at once and report
	// in a fixed order.
	parts := make([][]engine.Finding, 5)
	var wg sync.WaitGroup
	for i, fn := range []func() []engine.Finding{
		h.apex,
		func() []engine.Finding { return h.mail(reports) },
		func() []engine.Finding { return h.aliases(target.Name) },
		h.caa,
		h.wildcard,
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			parts[i] = fn()
		}()
	}
	wg.Wait()
	for _, p := range parts {
		add(p...)
	}
	return finish()
}

// tcpCheck asks each nameserver that has an address for the SOA over TCP
// and returns the failure, if any, by host.
func (h *healthRun) tcpCheck(reports []nsReport) map[string]string {
	out := make([]string, len(reports))
	var wg sync.WaitGroup
	for i, r := range reports {
		if r.soa.Server == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := h.e.Exchange(h.ctx, engine.Request{Name: h.zone, Type: dns.TypeSOA, NoRecursion: true,
				Upstream: engine.Upstream{Transport: "tcp", Addr: r.soa.Server}})
			q.Resolver = r.host
			q.Tags = []string{TagTCP}
			if !q.OK() {
				q.Tags = append(q.Tags, TagFailed)
				out[i] = q.Error
			}
			h.c.add(q)
			h.mu.Lock()
			if h.tcp == nil {
				h.tcp = map[string]engine.Query{}
			}
			h.tcp[r.host] = q
			h.mu.Unlock()
		}()
	}
	wg.Wait()
	failed := map[string]string{}
	for i, r := range reports {
		if out[i] != "" {
			failed[r.host] = out[i]
		}
	}
	return failed
}

func (h *healthRun) nameserverFindings(reports []nsReport, tcpFailed map[string]string, parentNS []string) []engine.Finding {
	var out []engine.Finding
	zone := zoneLabel(h.zone)
	rows := []map[string]any{}
	var bad []string
	why := map[string]any{}
	bySerial := map[string][]string{}
	childSet := map[string]bool{}
	for _, r := range reports {
		row := map[string]any{"nameserver": r.host, "server": r.soa.Server}
		if r.problem != "" {
			row["udp"], row["why"] = "failed", r.problem
			bad = append(bad, r.host)
			why[r.host] = r.problem
		} else {
			row["udp"], row["serial"], row["rtt_ms"] = "ok", r.serial, r.soa.RTTMS
			bySerial[r.serial] = append(bySerial[r.serial], r.host)
			for _, n := range r.lists {
				childSet[n] = true
			}
		}
		switch {
		case r.soa.Server == "":
			row["tcp"] = "not tested"
		case tcpFailed[r.host] != "":
			row["tcp"] = "failed"
		default:
			row["tcp"] = "ok"
		}
		rows = append(rows, row)
	}
	ev := map[string]any{"zone": bare(h.zone), "servers": rows}
	// Who runs the nameservers, where their names give it away.
	var hosts []string
	for _, r := range reports {
		hosts = append(hosts, r.host)
	}
	providers, unknown := dnsHostsOf(hosts)
	if providers == nil {
		providers = []string{}
	}
	ev["dns_providers"], ev["dns_unrecognised"] = providers, unknown
	// with returns the shared evidence with one finding's own sources.
	with := func(base map[string]any, s []engine.Source) map[string]any {
		out := map[string]any{EvSources: s}
		for k, v := range base {
			out[k] = v
		}
		return out
	}
	var udpAll, udpBad, udpOK, tcpAll, tcpBad, nsLists []engine.Source
	for _, r := range reports {
		one := srcFor(r.host, r.soa)
		udpAll = append(udpAll, one)
		if r.problem != "" {
			udpBad = append(udpBad, one)
		} else {
			udpOK = append(udpOK, one)
			nsLists = append(nsLists, srcFor(r.host, r.ns))
		}
		if q, ok := h.tcp[r.host]; ok && r.problem == "" {
			tcpAll = append(tcpAll, srcFor(r.host, q))
			if tcpFailed[r.host] != "" {
				tcpBad = append(tcpBad, srcFor(r.host, q))
			}
		}
	}

	switch n := len(reports); {
	case n < 2:
		out = append(out, engine.Finding{Code: "dns.nameservers",
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%s has only one nameserver", zone),
			Explanation: "If that one server is down or unreachable, every name in the zone stops resolving. Zones should have at least two nameservers on separate networks.",
			Plain:       fmt.Sprintf("Only one server answers for %s. If it goes down, the website and email go with it. Ask the company that runs the domain's DNS for a second one.", zone),
			Evidence:    with(ev, h.parent),
		})
	default:
		out = append(out, engine.Finding{Code: "dns.nameservers",
			Severity:    SevOK,
			Title:       fmt.Sprintf("%s has %d nameservers", zone, n),
			Explanation: "The parent zone delegates to more than one nameserver, so the zone survives the loss of one.",
			Plain:       fmt.Sprintf("%d servers answer for %s, so it keeps working if one of them fails.", n, zone),
			Evidence:    with(ev, h.parent),
		})
	}

	if len(bad) > 0 {
		f := engine.Finding{Code: "dns.udp",
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%d of %d nameservers did not answer for the zone", len(bad), len(reports)),
			Explanation: join(bad) + " gave no authoritative answer over UDP. Resolvers that pick one of them wait and try another, so lookups are slower and can fail. The reason for each is in the evidence.",
			Plain:       fmt.Sprintf("%d of the %d servers for %s did not reply. Visitors may be slowed down or turned away now and then. Ask the company that runs the domain's DNS to look at %s.", len(bad), len(reports), zone, join(bad)),
			Evidence:    map[string]any{"errors": why, EvSources: udpBad},
		}
		if len(bad) == len(reports) {
			f.Severity, f.Title = SevError, "No nameserver answered for the zone"
			f.Explanation = "None of the zone's nameservers gave an authoritative answer, so names in this zone will fail to resolve and the remaining checks were skipped. The reason for each is in the evidence."
			f.Plain = fmt.Sprintf("None of the servers for %s replied, so the website and email under it cannot be found. Contact the company that runs the domain's DNS straight away.", zone)
		}
		out = append(out, f)
	} else {
		out = append(out, engine.Finding{Code: "dns.udp",
			Severity:    SevOK,
			Title:       "Every nameserver answers over UDP",
			Explanation: "Each one gave an authoritative answer for the zone's SOA record.",
			Plain:       fmt.Sprintf("Every server for %s replied when asked. Nothing needs doing.", zone),
			Evidence:    with(ev, udpAll),
		})
	}

	// TCP is only worth reporting for servers that answer at all.
	var noTCP []string
	tcpWhy := map[string]any{}
	for _, r := range reports {
		if r.problem == "" && tcpFailed[r.host] != "" {
			noTCP = append(noTCP, r.host)
			tcpWhy[r.host] = tcpFailed[r.host]
		}
	}
	switch {
	case len(noTCP) > 0:
		out = append(out, engine.Finding{Code: "dns.tcp",
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%s not answer over TCP", doesList(noTCP)),
			Explanation: "DNS needs TCP as well as UDP: answers too large for UDP, such as long TXT records and DNSSEC responses, are retried over TCP and fail if port 53/TCP is blocked. Check the firewall in front of the server.",
			Plain:       fmt.Sprintf("%s not reply to the second way of asking that large answers depend on, so some lookups can fail. A firewall in front of the server is the usual cause.", doesList(noTCP)),
			Evidence:    map[string]any{"errors": tcpWhy, EvSources: tcpBad},
		})
	case len(bad) < len(reports):
		out = append(out, engine.Finding{Code: "dns.tcp",
			Severity:    SevOK,
			Title:       "Every nameserver that answers also answers over TCP",
			Explanation: "Large answers that do not fit in a UDP packet can be fetched.",
			Plain:       "The servers also reply to the second way of asking that large answers depend on. Nothing needs doing.",
			Evidence:    with(ev, tcpAll),
		})
	}

	if serials := keys(bySerial); len(serials) > 1 {
		var parts []string
		for _, s := range serials {
			parts = append(parts, fmt.Sprintf("%s on %s", s, join(bySerial[s])))
		}
		out = append(out, engine.Finding{Code: "dns.serial",
			Severity:    SevWarn,
			Title:       "The nameservers have different SOA serials",
			Explanation: "The serial is the zone's version number: " + strings.Join(parts, "; ") + ". A change is still being copied to the others, or one has stopped updating. The Propagation tab shows the detail.",
			Plain:       fmt.Sprintf("The servers for %s do not all hold the same version of its records. A recent change may still be spreading; if it stays this way, one server has stopped updating and needs attention.", zone),
			Evidence:    map[string]any{"serials": bySerial, EvSources: udpOK},
		})
	} else if len(serials) == 1 && len(bySerial[serials[0]]) > 1 {
		out = append(out, engine.Finding{Code: "dns.serial",
			Severity:    SevOK,
			Title:       fmt.Sprintf("The nameservers agree on the SOA serial (%s)", serials[0]),
			Explanation: "Every nameserver holds the same version of the zone.",
			Plain:       fmt.Sprintf("All the servers for %s hold the same version of its records.", zone),
			Evidence:    map[string]any{"serials": bySerial, EvSources: udpOK},
		})
	}

	if child := keys(childSet); len(child) > 0 && h.zone != "." {
		sort.Strings(parentNS)
		onlyParent, onlyChild := diff(parentNS, child), diff(child, parentNS)
		if len(onlyParent)+len(onlyChild) > 0 {
			out = append(out, engine.Finding{Code: "dns.parent",
				Severity:    SevWarn,
				Title:       "The parent zone and the zone itself list different nameservers",
				Explanation: "The delegation at the registrar and the zone's own NS records should name the same servers. The Propagation tab shows which side has which.",
				Plain:       fmt.Sprintf("The list of servers held at the registrar for %s does not match the list the servers themselves give. Make the two lists the same, or some visitors may be sent to the wrong place.", zone),
				Evidence: map[string]any{"parent": parentNS, "zone": child, "only_in_parent": onlyParent, "only_in_zone": onlyChild,
					EvSources: append(append([]engine.Source{}, h.parent...), nsLists...)},
			})
		}
	}
	return out
}

func doesList(names []string) string {
	if len(names) == 1 {
		return names[0] + " does"
	}
	return join(names) + " do"
}

// soaFinding checks the SOA timers against the ranges in common use (RIPE-203
// and the values the large DNS hosts ship).
func soaFinding(soa engine.Record, zone string) engine.Finding {
	f := strings.Fields(soa.Data)
	ev := map[string]any{"record": soa.Data}
	if len(f) != 7 {
		return engine.Finding{Code: "dns.soa", Severity: SevWarn, Title: "The SOA record could not be read", Explanation: "It does not have the seven fields an SOA record must have.",
			Plain: "The domain's main housekeeping entry is malformed. Ask the company that runs the domain's DNS to correct it.", Evidence: ev}
	}
	num := func(i int) int64 { n, _ := strconv.ParseInt(f[i], 10, 64); return n }
	refresh, retry, expire, minimum := num(3), num(4), num(5), num(6)
	ev["primary"], ev["contact"], ev["serial"] = bare(f[0]), bare(f[1]), f[2]
	ev["refresh_s"], ev["retry_s"], ev["expire_s"], ev["negative_ttl_s"] = refresh, retry, expire, minimum

	var issues []string
	if retry >= refresh {
		issues = append(issues, fmt.Sprintf("retry (%d s) is not shorter than refresh (%d s), so a secondary that fails to update tries again no sooner than its normal schedule", retry, refresh))
	}
	if expire < 7*86400 {
		issues = append(issues, fmt.Sprintf("expire is %s, so secondaries stop answering that soon after losing contact with the primary; one to four weeks is usual", span(expire)))
	}
	if expire <= refresh {
		issues = append(issues, "expire is not longer than refresh, so secondaries can discard the zone between updates")
	}
	if minimum > 86400 {
		issues = append(issues, fmt.Sprintf("the negative-answer TTL is %s, so a name that did not exist stays \"not found\" in caches that long after you create it; an hour or less is usual", span(minimum)))
	}
	if refresh < 300 {
		issues = append(issues, fmt.Sprintf("refresh is %d s, which makes secondaries check for changes very often", refresh))
	}
	if rname := bare(f[1]); !strings.Contains(rname, ".") {
		issues = append(issues, fmt.Sprintf("the contact field %q is not a mailbox written in DNS form, such as hostmaster.example.com", rname))
	}
	if f[2] == "0" {
		issues = append(issues, "the serial is 0, which some secondaries treat as \"never updated\"")
	}
	ev["issues"] = issues
	if len(issues) == 0 {
		return engine.Finding{Code: "dns.soa",
			Severity: SevOK,
			Title:    "The SOA values are in the usual ranges",
			Explanation: fmt.Sprintf("Refresh %s, retry %s, expire %s, negative-answer TTL %s; primary %s.",
				span(refresh), span(retry), span(expire), span(minimum), bare(f[0])),
			Plain:    "The domain's housekeeping timers, which control how its servers keep each other up to date, are set sensibly.",
			Evidence: ev,
		}
	}
	return engine.Finding{Code: "dns.soa",
		Severity:    SevWarn,
		Title:       fmt.Sprintf("%s in the SOA record %s attention", plural(len(issues), "value", "values"), map[bool]string{true: "needs", false: "need"}[len(issues) == 1]),
		Explanation: sentences(issues),
		Plain: fmt.Sprintf("%s of the domain's housekeeping timers, which control how its servers keep each other up to date, %s unusual. Nothing is broken, but ask the company that runs the domain's DNS to review them.",
			capital(plural(len(issues), "setting", "settings")), map[bool]string{true: "is", false: "are"}[len(issues) == 1]),
		Evidence: ev,
	}
}

// sentences turns a list of clauses into capitalised sentences.
func sentences(clauses []string) string {
	out := make([]string, len(clauses))
	for i, c := range clauses {
		out[i] = capital(c) + "."
	}
	return strings.Join(out, " ")
}

// span writes a number of seconds in the largest unit that fits.
func span(s int64) string {
	switch {
	case s >= 86400 && s%86400 == 0:
		return plural(int(s/86400), "day", "days")
	case s >= 3600 && s%3600 == 0:
		return plural(int(s/3600), "hour", "hours")
	case s >= 60 && s%60 == 0:
		return plural(int(s/60), "minute", "minutes")
	}
	return fmt.Sprintf("%d s", s)
}

// auth asks the zone's own nameservers, with recursion off, and returns the
// first response.
func (h *healthRun) auth(name string, qtype uint16) engine.Query {
	var q engine.Query
	tried := 0
	for i := range h.servers {
		if tried == maxTries || h.ctx.Err() != nil {
			break
		}
		addr, err := h.servers[i].addr(h.ctx, h.e)
		if err != nil {
			continue
		}
		tried++
		q = h.e.Exchange(h.ctx, engine.Request{Name: name, Type: qtype, NoRecursion: true,
			Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
		q.Resolver = h.servers[i].Host
		q.Tags = []string{TagRecord}
		if !q.OK() {
			q.Tags = append(q.Tags, TagFailed)
		}
		h.c.add(q)
		if q.OK() {
			break
		}
	}
	return q
}

// owned returns the data of the records of one type owned by name.
func owned(q engine.Query, name, typ string) []string {
	var out []string
	for _, r := range q.Answers {
		if r.Type == typ && canon(r.Name) == name {
			out = append(out, r.Data)
		}
	}
	return out
}

// lookup asks the system resolver whether a hostname exists and has an
// address, the way anything using the record would.
func (h *healthRun) lookup(host string) targetState {
	name := canon(host)
	h.mu.Lock()
	st, ok := h.cache[name]
	h.mu.Unlock()
	if ok {
		return st
	}
	st = targetState{state: "noaddr"}
	var asked []engine.Query
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		if len(h.system) == 0 {
			st = targetState{state: "unknown", why: "this Mac has no system resolver to ask"}
			break
		}
		q := h.e.ExchangeFirst(h.ctx, engine.Request{Name: name, Type: t}, h.system)
		q.Resolver = "System resolver"
		q.Tags = []string{TagResolve}
		h.c.add(q)
		asked = append(asked, q)
		if !q.OK() {
			st = targetState{state: "unknown", why: q.Error}
			break
		}
		if cn := owned(q, name, "CNAME"); len(cn) > 0 {
			st.cname = bare(cn[0])
		}
		if q.Rcode == "NXDOMAIN" {
			st.state = "nxdomain"
			break
		}
		if q.Rcode != "NOERROR" {
			st.state, st.why = "unknown", "the system resolver answered "+q.Rcode
			break
		}
		for _, r := range q.Answers {
			if r.Type == engine.TypeName(t) {
				st.addrs = append(st.addrs, r.Data)
			}
		}
		if len(st.addrs) > 0 {
			st.state = "ok"
			break
		}
	}
	st.qs = asked
	h.mu.Lock()
	h.cache[name] = st
	h.mu.Unlock()
	return st
}

func (h *healthRun) apex() []engine.Finding {
	q := h.auth(h.zone, dns.TypeCNAME)
	cn := owned(q, h.zone, "CNAME")
	if len(cn) == 0 {
		return nil
	}
	return []engine.Finding{{Code: "dns.apex",
		Severity: SevError,
		Title:    fmt.Sprintf("%s has a CNAME record at the top of the zone", zoneLabel(h.zone)),
		Explanation: fmt.Sprintf("The zone's own name is an alias for %s. A CNAME cannot sit beside other records, and the top of a zone must hold SOA and NS records, so resolvers behave unpredictably: mail and some lookups fail. Use the DNS host's ALIAS or flattened-CNAME feature, or A and AAAA records, instead.",
			bare(cn[0])),
		Plain: fmt.Sprintf("%s itself is set up as another name for %s, in a way the rules do not allow. Email and some lookups can fail. Ask the company that runs the domain's DNS for its supported way of pointing the bare domain at another name.",
			zoneLabel(h.zone), bare(cn[0])),
		Evidence: map[string]any{"name": bare(h.zone), "cname": bare(cn[0]), EvSources: srcs(q)},
	}}
}

// mail checks where the zone's MX and NS records point.
func (h *healthRun) mail(reports []nsReport) []engine.Finding {
	var out []engine.Finding
	q := h.auth(h.zone, dns.TypeMX)
	type target struct {
		kind, host string
		from       engine.Source // the record that names the host
	}
	mxSrc := srcIf(q, "the MX records", func(r engine.Record) bool { return r.Type == "MX" })
	var targets []target
	for _, d := range owned(q, h.zone, "MX") {
		if f := strings.Fields(d); len(f) == 2 && f[1] != "." {
			targets = append(targets, target{"MX", bare(f[1]), mxSrc})
		}
	}
	seen := map[string]bool{}
	for _, r := range reports {
		for j, n := range append([]string{r.host}, r.lists...) {
			if !seen[n] {
				seen[n] = true
				// The first name is from the parent's delegation; the
				// rest are from the NS records this server gave.
				from := srcFor("the zone's NS records, from "+r.host, r.ns)
				if j == 0 && len(h.parent) > 0 {
					from = h.parent[0]
				}
				targets = append(targets, target{"NS", n, from})
			}
		}
	}
	states := make([]targetState, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			states[i] = h.lookup(t.host)
		}()
	}
	wg.Wait()
	for i, t := range targets {
		st := states[i]
		ev := map[string]any{"record": t.kind, "target": t.host, EvSources: append([]engine.Source{t.from}, targetSources(t.host, st)...)}
		// what is the entry in everyday words, and the harm when it is broken.
		what, harm := "The domain's email is directed to", "Mail sent to the domain can bounce or be lost. Correct the mail settings."
		if t.kind == "NS" {
			what, harm = "The domain lists, as one of its servers,", "Some visitors are slowed down or turned away. Have it corrected or removed at the registrar."
		}
		switch {
		case st.state == "nxdomain":
			out = append(out, engine.Finding{Code: "dns.target",
				Severity: SevError,
				Title:    fmt.Sprintf("The %s record points at %s, which does not exist", t.kind, t.host),
				Explanation: map[string]string{
					"MX": "Mail servers that try this entry cannot deliver. If it is the only MX record, the domain receives no mail.",
					"NS": "Resolvers sent to this nameserver cannot find it, so they lose time or fail. Remove it from the zone and from the delegation at the registrar.",
				}[t.kind],
				Plain:    fmt.Sprintf("%s %s, a name that no longer exists. %s", what, t.host, harm),
				Evidence: ev,
			})
		case st.cname != "":
			ev["cname"] = st.cname
			out = append(out, engine.Finding{Code: "dns.target",
				Severity:    SevWarn,
				Title:       fmt.Sprintf("The %s record points at %s, which is an alias (CNAME)", t.kind, t.host),
				Explanation: fmt.Sprintf("%s is a CNAME for %s. The standards require MX and NS records to name a host with address records directly; some mail servers and resolvers refuse to follow an alias here. Point the record at the final hostname.", t.host, st.cname),
				Plain:       fmt.Sprintf("%s %s, which is only a nickname for %s. Some systems refuse that. Use the real name, %s, in its place.", what, t.host, st.cname, st.cname),
				Evidence:    ev,
			})
		case st.state == "noaddr":
			out = append(out, engine.Finding{Code: "dns.target",
				Severity:    SevWarn,
				Title:       fmt.Sprintf("The %s record points at %s, which has no address", t.kind, t.host),
				Explanation: "The name exists but has no A or AAAA record, so nothing can connect to it.",
				Plain:       fmt.Sprintf("%s %s, a name with no machine behind it. %s", what, t.host, harm),
				Evidence:    ev,
			})
		}
	}
	return out
}

// aliases looks for dangling CNAMEs at the name entered, the top of the
// zone's www, and the targets of SRV records at the name entered.
func (h *healthRun) aliases(name string) []engine.Finding {
	var out []engine.Finding
	names := []string{name}
	if www := "www." + h.zone; h.zone != "." && www != name {
		names = append(names, www)
	}
	type found struct {
		q      engine.Query
		srv    engine.Query
		target targetState
	}
	results := make([]found, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if n != h.zone { // the top of the zone has its own check
				results[i].q = h.auth(n, dns.TypeCNAME)
			}
			if i == 0 {
				results[i].srv = h.auth(n, dns.TypeSRV)
			}
		}()
	}
	wg.Wait()
	checked := []string{}
	var asked []engine.Source
	for i, n := range names {
		checked = append(checked, bare(n))
		if results[i].q.Question != "" {
			asked = append(asked, srcFor(bare(n), results[i].q))
		}
		if results[i].srv.Question != "" {
			asked = append(asked, srcFor(bare(n), results[i].srv))
		}
		cn := owned(results[i].q, n, "CNAME")
		if len(cn) > 0 {
			st := h.lookup(cn[0])
			asked = append(asked, targetSources(bare(cn[0]), st)...)
			ev := map[string]any{"name": bare(n), "cname": bare(cn[0]),
				EvSources: append([]engine.Source{srcFor(bare(n), results[i].q)}, targetSources(bare(cn[0]), st)...)}
			switch st.state {
			case "nxdomain":
				out = append(out, engine.Finding{Code: "dns.alias",
					Severity:    SevError,
					Title:       fmt.Sprintf("%s is a dangling alias: it points at %s, which does not exist", bare(n), bare(cn[0])),
					Explanation: "The CNAME is still published but its target is gone. Besides not working, this is a takeover risk: if the target was a hosting or cloud service name, someone else can claim that name and serve their own content on yours. Delete the record or point it at something you control.",
					Plain:       fmt.Sprintf("%s points at %s, which is no longer there. It does not work, and someone else could claim that spot and show their own content under your name. Remove the entry or point it somewhere you control.", bare(n), bare(cn[0])),
					Evidence:    ev,
				})
			case "noaddr":
				out = append(out, engine.Finding{Code: "dns.alias",
					Severity:    SevWarn,
					Title:       fmt.Sprintf("%s is an alias for %s, which has no address", bare(n), bare(cn[0])),
					Explanation: "The target name exists but has no A or AAAA record, so the alias leads nowhere.",
					Plain:       fmt.Sprintf("%s points at %s, which has no machine behind it, so visitors reach nothing. Point it somewhere that works or remove it.", bare(n), bare(cn[0])),
					Evidence:    ev,
				})
			case "unknown":
				out = append(out, engine.Finding{Code: "dns.alias",
					Severity:    SevInfo,
					Title:       fmt.Sprintf("Could not check where the alias at %s leads", bare(n)),
					Explanation: fmt.Sprintf("%s is an alias for %s, but looking that up failed: %s.", bare(n), bare(cn[0]), st.why),
					Plain:       fmt.Sprintf("%s points at %s, but it could not be confirmed that anything is there. Try again later.", bare(n), bare(cn[0])),
					Evidence:    ev,
				})
			}
		}
		for _, d := range owned(results[i].srv, n, "SRV") {
			f := strings.Fields(d)
			if len(f) != 4 || f[3] == "." {
				continue
			}
			st := h.lookup(f[3])
			asked = append(asked, targetSources(bare(f[3]), st)...)
			if st.state == "nxdomain" {
				out = append(out, engine.Finding{Code: "dns.target",
					Severity:    SevError,
					Title:       fmt.Sprintf("The SRV record at %s points at %s, which does not exist", bare(n), bare(f[3])),
					Explanation: "Clients that use this service record are sent to a host that is not there.",
					Plain:       fmt.Sprintf("A service entry at %s sends apps to %s, which does not exist, so that service cannot be reached. Correct or remove the entry.", bare(n), bare(f[3])),
					Evidence: map[string]any{"record": "SRV", "name": bare(n), "target": bare(f[3]),
						EvSources: append([]engine.Source{srcFor(bare(n), results[i].srv)}, targetSources(bare(f[3]), st)...)},
				})
			}
		}
	}
	if len(out) == 0 {
		out = append(out, engine.Finding{Code: "dns.aliases",
			Severity:    SevOK,
			Title:       "No dangling aliases found",
			Explanation: fmt.Sprintf("Checked %s for a CNAME whose target no longer exists. Other subdomains are not checked here.", join(checked)),
			Plain:       fmt.Sprintf("%s does not point at anything that has gone away. Other subdomains are not covered by this check.", join(checked)),
			Evidence:    map[string]any{"checked": checked, EvSources: asked},
		})
	}
	return out
}

func (h *healthRun) caa() []engine.Finding {
	q := h.auth(h.zone, dns.TypeCAA)
	if !q.OK() {
		return nil
	}
	if recs := owned(q, h.zone, "CAA"); len(recs) > 0 {
		return []engine.Finding{{Code: "dns.caa",
			Severity:    SevOK,
			Title:       "CAA records limit who may issue certificates",
			Explanation: fmt.Sprintf("The zone %s publishes %s saying which certificate authorities may issue for it.", zoneLabel(h.zone), plural(len(recs), "CAA record", "CAA records")),
			Plain:       fmt.Sprintf("%s names which companies are allowed to issue security certificates for it, which makes a fraudulent certificate harder to get.", capital(zoneLabel(h.zone))),
			Evidence:    map[string]any{"records": recs, EvSources: srcs(q)},
		}}
	}
	return []engine.Finding{{Code: "dns.caa",
		Severity:    SevInfo,
		Title:       "There is no CAA record",
		Explanation: "Without one, any certificate authority may issue a certificate for this domain. A CAA record naming the authorities you use narrows that; it is optional but recommended.",
		Plain:       fmt.Sprintf("%s does not say which companies may issue security certificates for it, so any of them can. Naming the ones you use is optional but recommended.", capital(zoneLabel(h.zone))),
		Evidence:    map[string]any{"name": bare(h.zone), EvSources: srcs(q)},
	}}
}

// wildcard asks for a name that cannot exist; an answer means a wildcard
// record is producing it.
func (h *healthRun) wildcard() []engine.Finding {
	b := make([]byte, 6)
	rand.Read(b)
	probe := "dnsview-probe-" + hex.EncodeToString(b) + "." + h.zone
	if h.zone == "." {
		return nil
	}
	q := h.auth(probe, dns.TypeA)
	if !q.OK() || q.Rcode != "NOERROR" || len(q.Answers) == 0 {
		return nil
	}
	var data []string
	for _, r := range q.Answers {
		data = append(data, r.Type+" "+r.Data)
	}
	return []engine.Finding{{Code: "dns.wildcard",
		Severity: SevInfo,
		Title:    fmt.Sprintf("%s has a wildcard record", zoneLabel(h.zone)),
		Explanation: fmt.Sprintf("A made-up name under the zone was answered with %s, so every name that has no record of its own resolves. That is fine when intended, but it hides typing mistakes and means a lookup succeeding does not prove a record exists.",
			strings.Join(data, ", ")),
		Plain:    fmt.Sprintf("Any name under %s works, even one nobody set up, because of a catch-all entry. That is fine if intended, but it hides typing mistakes.", zoneLabel(h.zone)),
		Evidence: map[string]any{"asked": bare(probe), "answer": data, EvSources: srcs(q)},
	}}
}

// targetSources is what was asked of the system resolver about a hostname
// a record points at.
func targetSources(host string, st targetState) []engine.Source {
	if len(st.qs) == 0 {
		why := st.why
		if why == "" {
			why = "nothing was asked"
		}
		return []engine.Source{srcNote(host, host+" A", "System resolver", "Not asked: "+why)}
	}
	out := make([]engine.Source, 0, len(st.qs))
	for _, q := range st.qs {
		out = append(out, srcFor(host, q))
	}
	return out
}
