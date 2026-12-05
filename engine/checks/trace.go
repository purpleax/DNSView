package checks

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// TraceRequest asks for the delegation path of one question.
type TraceRequest struct {
	Name string
	// Type is a record type by name or number. Empty means A.
	Type string
}

// Trace walks the delegations from the root to the name, one zone at a
// time, the way "dig +trace" does, and then asks every nameserver at the
// last delegation whether it really serves the zone. emit, if not nil, is
// called as each response arrives.
func Trace(ctx context.Context, e *engine.Engine, req TraceRequest, emit func(engine.Query)) (*engine.Result, error) {
	target, qtype, err := parseQuestion(req.Name, req.Type)
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "trace", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	c := &collector{emit: emit}
	question := bare(target.Name) + " " + engine.TypeName(qtype)

	d := walkDelegation(ctx, e, c, target.Name, qtype)
	last := d.last()

	var checked []map[string]any
	var lame []string
	if last.Kind != hopFailed && last.Zone != "." {
		checked, lame = checkNameservers(ctx, e, c, last.Zone, last.Servers)
	}

	res.Queries = c.qs
	path := tracePath(d, res.Queries)
	res.Findings = append(res.Findings, traceOutcome(d, res.Queries, question, path))

	if n := len(checked); n > 0 {
		zone := bare(last.Zone)
		ev := map[string]any{"zone": zone, "nameservers": checked, EvSources: rowSources(checked, res.Queries)}
		switch {
		case len(lame) == 0:
			res.Findings = append(res.Findings, engine.Finding{
				Severity:    SevOK,
				Title:       fmt.Sprintf("All %s for %s answer for the zone", plural(n, "nameserver", "nameservers"), zone),
				Explanation: "Each nameserver the parent zone lists was asked for the zone's SOA record and answered authoritatively.",
				Plain:       fmt.Sprintf("Every server that is meant to answer for %s does so. Nothing needs doing.", zone),
				Evidence:    ev,
			})
		case len(lame) == n:
			res.Findings = append(res.Findings, engine.Finding{
				Severity:    SevError,
				Title:       fmt.Sprintf("None of the nameservers for %s answers for the zone", zone),
				Explanation: "The parent zone sends resolvers to these nameservers, but none of them gave an authoritative answer for the zone's SOA record. Names in the zone will fail to resolve. The reason for each is in the evidence.",
				Plain:       fmt.Sprintf("None of the servers that are meant to answer for %s is doing so, so the website and email under it cannot be found. Ask the company that runs the domain's DNS to fix them.", zone),
				Evidence:    ev,
			})
		default:
			verb := "is"
			if len(lame) > 1 {
				verb = "are"
			}
			res.Findings = append(res.Findings, engine.Finding{
				Severity:    SevWarn,
				Title:       fmt.Sprintf("%s %s lame for %s", join(lame), verb, zone),
				Explanation: "A lame nameserver is one the parent zone lists but which does not answer for the zone. Resolvers that try it first lose time or fail, so lookups are slow or fail now and then. Fix the server or remove it from the delegation at the registrar.",
				Plain:       fmt.Sprintf("%s is listed as a server for %s but does not answer for it, so some visitors are slowed down or turned away now and then. Have it fixed, or have it taken off the list at the registrar.", join(lame), zone),
				Evidence:    ev,
			})
		}
	}

	var skipped []map[string]any
	var skippedSrc []engine.Source
	for _, q := range res.Queries {
		if has(q.Tags, TagHop) && (has(q.Tags, TagFailed) || has(q.Tags, TagLame)) {
			skippedSrc = append(skippedSrc, srcHop(q.Resolver, q))
			why := q.Error
			if why == "" {
				why = "answered " + q.Rcode + " without an answer or a referral"
			}
			skipped = append(skipped, map[string]any{"nameserver": q.Resolver, "server": q.Server, "why": why})
		}
	}
	if len(skipped) > 0 && last.Kind != hopFailed {
		res.Findings = append(res.Findings, engine.Finding{
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%s on the way gave no usable response", plural(len(skipped), "nameserver", "nameservers")),
			Explanation: "The trace went on by asking the next nameserver of the same zone. Resolvers do the same, at the cost of a delay.",
			Plain:       fmt.Sprintf("%s on the way did not reply, so the lookup had to try another one. Visitors get there in the end, a little more slowly.", capital(plural(len(skipped), "server", "servers"))),
			Evidence:    map[string]any{"skipped": skipped, EvSources: skippedSrc},
		})
	}
	if d.hintsWhy != "" {
		res.Findings = append(res.Findings, engine.Finding{
			Severity:    SevInfo,
			Title:       "Started from the built-in list of root servers",
			Explanation: "The system resolver did not say which servers serve the root, so the trace used the list built into dnsview. The result is the same; the root servers rarely change.",
			Plain:       "This Mac did not say where lookups start, so dnsview used its own built-in starting list. The result is the same and nothing needs doing.",
			Evidence:    map[string]any{"why": d.hintsWhy, "list": engine.RootHintsVersion, EvSources: hintsSources(d, res.Queries)},
		})
	}
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

func has(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

// checkNameservers asks every nameserver of a zone for its SOA record with
// recursion off. It returns one row per nameserver and the names of the
// lame ones.
func checkNameservers(ctx context.Context, e *engine.Engine, c *collector, zone string, servers []nsHost) (rows []map[string]any, lame []string) {
	if len(servers) > maxNameservers {
		servers = servers[:maxNameservers]
	}
	question := bare(zone) + " SOA"
	out := make([]engine.Query, len(servers))
	var wg sync.WaitGroup
	for i := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ns := &servers[i]
			addr, err := ns.addr(ctx, e)
			if err != nil {
				out[i] = failedQuery(ns.Host, question, err.Error())
				return
			}
			q := e.Exchange(ctx, engine.Request{Name: zone, Type: dns.TypeSOA, NoRecursion: true,
				Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
			q.Resolver = ns.Host
			out[i] = q
		}()
	}
	wg.Wait()
	for i, q := range out {
		row := map[string]any{"nameserver": servers[i].Host, "server": q.Server}
		q.Tags = []string{TagCheck}
		if why := lameReason(q, zone); why != "" {
			q.Tags = append(q.Tags, TagLame)
			lame = append(lame, servers[i].Host)
			row["status"], row["why"] = "lame", why
		} else {
			serial, _ := soaSerial(q.Answers, zone)
			row["status"], row["serial"], row["rtt_ms"] = "ok", serial, q.RTTMS
		}
		row["query"] = c.add(q)
		rows = append(rows, row)
	}
	return rows, lame
}

// tracePath describes the walk as a list of steps for the evidence.
func tracePath(d *delegation, qs []engine.Query) []map[string]any {
	var path []map[string]any
	first := map[string]any{"zone": ".", "asked": "System resolver", "result": "roots",
		"nameservers": hostNames(d.hops[0].Servers)}
	if d.rootQuery >= 0 {
		first["server"], first["rtt_ms"], first["query"] = qs[d.rootQuery].Server, qs[d.rootQuery].RTTMS, d.rootQuery
	}
	if d.hintsWhy != "" {
		first["asked"], first["result"] = "Built-in root hints", "hints"
	}
	path = append(path, first)
	for _, h := range d.hops {
		step := map[string]any{"zone": bare(h.Zone), "result": h.Kind}
		if h.Query >= 0 {
			q := qs[h.Query]
			step["asked"], step["server"], step["rtt_ms"], step["query"] = q.Resolver, q.Server, q.RTTMS, h.Query
		}
		switch h.Kind {
		case hopReferral:
			q := qs[h.Query]
			step["next"] = bare(h.Next)
			step["nameservers"] = hostNames(nameservers(q.Authority, q.Additional, h.Next))
		case hopFailed:
			step["why"] = h.Why
		}
		path = append(path, step)
	}
	return path
}

// traceOutcome writes the finding that says how the walk ended.
func traceOutcome(d *delegation, qs []engine.Query, question string, path []map[string]any) engine.Finding {
	last := d.last()
	var zones []string
	for _, h := range d.hops {
		z := bare(h.Zone)
		if z == "." {
			z = "the root"
		}
		zones = append(zones, z)
	}
	route := strings.Join(zones, " → ")
	ev := map[string]any{"path": path, "zone": bare(last.Zone), EvSources: walkSources(d, qs)}
	if last.Kind == hopFailed {
		return engine.Finding{
			Severity: SevError,
			Title:    fmt.Sprintf("The trace stopped at %s", zoneLabel(last.Zone)),
			Explanation: fmt.Sprintf("No nameserver for %s gave a usable response, so the path to %s could not be followed any further: %s.",
				zoneLabel(last.Zone), question, last.Why),
			Plain: fmt.Sprintf("The lookup for %s could not be completed, because none of the servers for %s replied. Until they do, the name cannot be reached.",
				strings.Fields(question)[0], zoneLabel(last.Zone)),
			Evidence: ev,
		}
	}
	q := qs[last.Query]
	who := fmt.Sprintf("%s (%s)", q.Resolver, q.Server)
	switch last.Kind {
	case hopAnswer:
		var data []string
		for _, r := range q.Answers {
			data = append(data, r.Type+" "+r.Data)
		}
		ev["answer"] = data
		return engine.Finding{
			Severity:    SevOK,
			Title:       fmt.Sprintf("%s was answered by %s", question, q.Resolver),
			Explanation: fmt.Sprintf("The delegations lead %s. %s, a nameserver for %s, answered: %s.", route, who, zoneLabel(last.Zone), strings.Join(data, ", ")),
			Plain:       fmt.Sprintf("Following the chain of servers from the top of the internet's naming system down, %s was found and answered by %s. The path works.", strings.Fields(question)[0], q.Resolver),
			Evidence:    ev,
		}
	case hopCNAME:
		targetName := ""
		for _, r := range q.Answers {
			if r.Type == "CNAME" {
				targetName = bare(r.Data)
			}
		}
		ev["cname"] = targetName
		return engine.Finding{
			Severity: SevInfo,
			Title:    fmt.Sprintf("%s is an alias for %s", strings.Fields(question)[0], targetName),
			Explanation: fmt.Sprintf("The delegations lead %s. %s answered with a CNAME record, so the answer lives under another name. The trace stops here, as dig +trace does; trace %s to follow it.",
				route, who, targetName),
			Plain:    fmt.Sprintf("%s is another name for %s, so the real answer is held under that second name. The path to it works.", strings.Fields(question)[0], targetName),
			Evidence: ev,
		}
	case hopNXDomain:
		return engine.Finding{
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%s does not exist", strings.Fields(question)[0]),
			Explanation: fmt.Sprintf("The delegations lead %s. %s, a nameserver for %s, says there is no such name (NXDOMAIN).", route, who, zoneLabel(last.Zone)),
			Plain:       fmt.Sprintf("The servers for %s say the name %s has not been set up. If it should exist, add it where the domain's DNS is managed.", zoneLabel(last.Zone), strings.Fields(question)[0]),
			Evidence:    ev,
		}
	}
	return engine.Finding{
		Severity: SevInfo,
		Title:    fmt.Sprintf("%s exists but has no %s records", strings.Fields(question)[0], strings.Fields(question)[1]),
		Explanation: fmt.Sprintf("The delegations lead %s. %s, a nameserver for %s, answered with no records of that type.",
			route, who, zoneLabel(last.Zone)),
		Plain:    fmt.Sprintf("The name %s is set up, but it holds nothing of the kind that was asked for.", strings.Fields(question)[0]),
		Evidence: ev,
	}
}

func zoneLabel(zone string) string {
	if zone == "." {
		return "the root zone"
	}
	return bare(zone)
}

// hintsSources is what the "built-in root servers" finding rests on: the
// system resolver's reply to the question about the root, when one was
// sent, and the built-in list used in its place.
func hintsSources(d *delegation, qs []engine.Query) []engine.Source {
	var out []engine.Source
	if d.rootQuery >= 0 && d.rootQuery < len(qs) {
		out = append(out, srcFor("the root servers", qs[d.rootQuery]))
	}
	return append(out, rootHintsSource(d))
}
