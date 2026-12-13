package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// Tags the propagation check puts on the questions it asks each nameserver.
const (
	TagSOA    = "soa"
	TagNS     = "ns"
	TagAnswer = "answer"
)

// PropagationRequest asks whether a record is the same on every
// authoritative nameserver of its zone.
type PropagationRequest struct {
	Name string
	// Type is a record type by name or number. Empty means A.
	Type string
}

// nsReport is what one nameserver said.
type nsReport struct {
	host              string
	inParent, inChild bool
	soa, ns, answer   engine.Query
	problem           string // why the server is not serving the zone; empty when it is
	serial            string
	lists             []string // the NS set this server gives for the zone
}

// Propagation finds the zone that holds the name, asks every one of its
// nameservers directly for the zone's SOA and NS records and for the record
// itself, and reports where they differ. emit, if not nil, is called as each
// response arrives.
func Propagation(ctx context.Context, e *engine.Engine, req PropagationRequest, emit func(engine.Query)) (*engine.Result, error) {
	target, qtype, err := parseQuestion(req.Name, req.Type)
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "propagation", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	c := &collector{emit: emit}
	tname := engine.TypeName(qtype)
	question := bare(target.Name) + " " + tname
	finish := func() (*engine.Result, error) {
		res.Queries = c.qs
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}

	d := walkDelegation(ctx, e, c, target.Name, qtype)
	last := d.last()
	if last.Kind == hopFailed {
		res.Findings = append(res.Findings, engine.Finding{Code: "propagation.delegation.failed",
			Severity: SevError,
			Title:    fmt.Sprintf("Could not find the nameservers for %s", bare(target.Name)),
			Explanation: fmt.Sprintf("Following the delegations from the root stopped at %s: %s. Run a trace for the full path.",
				zoneLabel(last.Zone), last.Why),
			Plain:    fmt.Sprintf("The servers that hold the records for %s could not be found, so nothing could be compared. Check the name is spelt correctly and the domain is still registered.", bare(target.Name)),
			Evidence: map[string]any{"zone": bare(last.Zone), "why": last.Why, EvSources: propReferral(d, c)},
		})
		return finish()
	}
	zone := last.Zone
	parentKnown := zone != "."

	servers := last.Servers
	if len(servers) > maxNameservers {
		servers = servers[:maxNameservers]
	}
	reports := askNameservers(ctx, e, c, servers, zone, target.Name, qtype)
	known := map[string]bool{}
	for i := range reports {
		reports[i].inParent = true
		known[reports[i].host] = true
	}
	// Nameservers the zone lists for itself that the parent does not.
	var extra []nsHost
	for _, r := range reports {
		for _, n := range nameservers(r.ns.Answers, r.ns.Additional, zone) {
			if !known[n.Host] && len(reports)+len(extra) < maxNameservers {
				known[n.Host] = true
				extra = append(extra, n)
			}
		}
	}
	reports = append(reports, askNameservers(ctx, e, c, extra, zone, target.Name, qtype)...)

	childSet := map[string]bool{}
	for _, r := range reports {
		for _, h := range r.lists {
			childSet[h] = true
		}
	}
	for i := range reports {
		reports[i].inChild = childSet[reports[i].host]
	}
	parentNS := hostNames(servers)
	sort.Strings(parentNS)
	childNS := keys(childSet)

	rows := []map[string]any{}
	for _, r := range reports {
		row := map[string]any{"nameserver": r.host, "server": r.soa.Server, "in_parent": r.inParent, "in_child": r.inChild}
		if r.problem != "" {
			row["status"], row["why"] = "failed", r.problem
		} else {
			row["status"], row["serial"], row["rtt_ms"] = "ok", r.serial, r.soa.RTTMS
			if r.answer.OK() {
				row["answer"] = summary(r.answer, tname)
			} else {
				row["answer"] = "no response"
			}
		}
		rows = append(rows, row)
	}
	overview := map[string]any{"zone": bare(zone), "question": question, "servers": rows, "child_ns": childNS}
	explain := fmt.Sprintf("Each nameserver was asked directly, with recursion off, for the zone's SOA and NS records and for %s.", question)
	if parentKnown {
		overview["parent_ns"] = parentNS
		explain += " The list of nameservers comes from the parent zone's delegation, plus any others the zone lists for itself."
	}
	res.Findings = append(res.Findings, engine.Finding{Code: "propagation.servers",
		Severity:    SevInfo,
		Title:       fmt.Sprintf("%s is in the zone %s, served by %s", bare(target.Name), zoneLabel(zone), plural(len(reports), "nameserver", "nameservers")),
		Explanation: explain,
		Plain:       fmt.Sprintf("The records for %s are held by %s, and each one was asked directly.", bare(target.Name), plural(len(reports), "nameserver", "nameservers")),
		Evidence:    withSources(overview, append(propReferral(d, c), reportSources(reports, "soa")...)...),
	})

	// Nameservers that are not serving the zone.
	var bad []string
	why := map[string]any{}
	var good []nsReport
	for _, r := range reports {
		if r.problem != "" {
			bad = append(bad, r.host)
			why[r.host] = r.problem
		} else {
			good = append(good, r)
		}
	}
	res.Findings[0].Coverage = &engine.Coverage{Unit: "nameservers", Answered: len(good), Requested: len(reports)}
	if len(bad) > 0 {
		f := engine.Finding{Code: "propagation.servers.partial",
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%d of %d nameservers did not answer for the zone", len(bad), len(reports)),
			Explanation: join(bad) + " gave no authoritative answer for the zone's SOA record. Resolvers that pick one of them wait and try another, so lookups are slower and can fail. The reason for each is in the evidence.",
			Plain:       fmt.Sprintf("%d of the domain's %d nameservers did not reply properly (%s), which makes lookups slower and sometimes fail. Ask the DNS provider to check them.", len(bad), len(reports), join(bad)),
			Evidence:    map[string]any{"errors": why, EvSources: reportSources(failedReports(reports), "soa")},
		}
		if len(good) == 0 {
			f.Code = "propagation.servers.unavailable"
			f.Severity, f.Title = SevError, "No nameserver answered for the zone"
			f.Explanation = "None of the zone's nameservers gave an authoritative answer, so there is nothing to compare. Names in this zone will fail to resolve. The reason for each is in the evidence."
			f.Plain = "None of the domain's nameservers replied properly, so names under it will not work. Contact the DNS provider straight away."
		}
		res.Findings = append(res.Findings, f)
	}
	if len(good) == 0 {
		return finish()
	}

	// SOA serials.
	bySerial := map[string][]string{}
	for _, r := range good {
		bySerial[r.serial] = append(bySerial[r.serial], r.host)
	}
	serials := keys(bySerial)
	switch {
	case len(serials) > 1:
		var parts []string
		for _, s := range serials {
			parts = append(parts, fmt.Sprintf("%s on %s", s, join(bySerial[s])))
		}
		res.Findings = append(res.Findings, engine.Finding{Code: "propagation.serial.different",
			Severity: SevWarn,
			Title:    "The nameservers have different SOA serials",
			Explanation: "The serial is the zone's version number: " + strings.Join(parts, "; ") +
				". Either a change is still being copied from the primary to the others, or one of them has stopped updating. If the serials still differ after the zone's refresh time, check zone transfers to the server that is behind.",
			Plain:    "The domain's nameservers hold different versions of its records. A recent change may still be copying across; if it stays like this, ask the DNS provider why one server is behind.",
			Evidence: map[string]any{"serials": bySerial, EvSources: reportSources(good, "soa")},
		})
	case len(good) > 1:
		res.Findings = append(res.Findings, engine.Finding{Code: "propagation.serial.same",
			Severity:    SevOK,
			Title:       fmt.Sprintf("All %d nameservers have the same SOA serial (%s)", len(good), serials[0]),
			Explanation: "Every nameserver holds the same version of the zone.",
			Plain:       fmt.Sprintf("All %d of the domain's nameservers hold the same version of its records.", len(good)),
			Evidence:    map[string]any{"serials": bySerial, EvSources: reportSources(good, "soa")},
		})
	default:
		res.Findings = append(res.Findings, engine.Finding{Code: "propagation.serial.single",
			Severity:    SevInfo,
			Title:       "Only one nameserver answered, so there is nothing to compare",
			Explanation: fmt.Sprintf("%s has SOA serial %s.", good[0].host, good[0].serial),
			Plain:       fmt.Sprintf("Only %s replied, so there was no second server to compare it with.", good[0].host),
			Evidence:    map[string]any{"serials": bySerial, EvSources: reportSources(good, "soa")},
		})
	}

	// The record itself.
	byAnswer := map[string][]string{}
	shown := map[string]string{}
	answered := 0
	for _, r := range good {
		if !r.answer.OK() {
			continue
		}
		answered++
		sig := signature(r.answer, tname)
		byAnswer[sig] = append(byAnswer[sig], r.host)
		shown[sig] = summary(r.answer, tname)
	}
	answers := map[string]any{}
	for sig, hosts := range byAnswer {
		answers[shown[sig]] = hosts
	}
	switch {
	case len(byAnswer) > 1:
		res.Findings = append(res.Findings, engine.Finding{Code: "propagation.answers.different", Coverage: &engine.Coverage{Unit: "nameservers", Answered: answered, Requested: len(reports)},
			Severity:    SevWarn,
			Title:       fmt.Sprintf("The nameservers give different answers for %s", question),
			Explanation: "Which answer a resolver gets depends on which nameserver it happens to ask, so people will see different results until every nameserver has the same data. The evidence lists who gives which answer.",
			Plain:       fmt.Sprintf("The domain's nameservers give different answers for %s, so people will see different results until they match. Wait if a change was made recently; otherwise ask the DNS provider to check.", bare(target.Name)),
			Evidence:    map[string]any{"answers": answers, EvSources: reportSources(good, "answer")},
		})
	case answered > 1:
		res.Findings = append(res.Findings, engine.Finding{Code: "propagation.answers.same", Coverage: &engine.Coverage{Unit: "nameservers", Answered: answered, Requested: len(reports)},
			Severity:    SevOK,
			Title:       fmt.Sprintf("All %d nameservers give the same answer for %s", answered, question),
			Explanation: "The record is the same at the source everywhere. If a resolver still shows something else, it is serving an older copy from its cache until the TTL runs out.",
			Plain:       fmt.Sprintf("All %d nameservers that replied give the same answer for %s, so the change is complete at the source. Anywhere still showing an older answer will catch up by itself.", answered, bare(target.Name)),
			Evidence:    map[string]any{"answers": answers, EvSources: reportSources(good, "answer")},
		})
	}

	// The parent's delegation against the zone's own NS records.
	lists := map[string][]string{}
	for _, r := range good {
		if len(r.lists) > 0 {
			k := strings.Join(r.lists, ", ")
			lists[k] = append(lists[k], r.host)
		}
	}
	if len(lists) > 1 {
		res.Findings = append(res.Findings, engine.Finding{Code: "propagation.ns.different",
			Severity:    SevWarn,
			Title:       "The nameservers disagree about the zone's NS records",
			Explanation: "Each nameserver was asked which nameservers serve the zone and they gave different lists, which means they hold different versions of the zone.",
			Plain:       "The domain's nameservers do not agree on which servers look after the domain, so they hold different versions of its records. Ask the DNS provider to bring them into line.",
			Evidence:    map[string]any{"lists": lists, EvSources: reportSources(good, "ns")},
		})
	}
	if parentKnown && len(childNS) > 0 {
		onlyParent, onlyChild := diff(parentNS, childNS), diff(childNS, parentNS)
		ev := map[string]any{"parent": parentNS, "zone": childNS, "only_in_parent": onlyParent, "only_in_zone": onlyChild,
			EvSources: append(propReferral(d, c), reportSources(good, "ns")...)}
		if len(onlyParent)+len(onlyChild) == 0 {
			res.Findings = append(res.Findings, engine.Finding{Code: "propagation.delegation.same",
				Severity:    SevOK,
				Title:       "The parent zone and the zone itself list the same nameservers",
				Explanation: "The delegation at the parent matches the zone's own NS records.",
				Plain:       "The list of nameservers held at the registry matches the list the domain publishes itself.",
				Evidence:    ev,
			})
		} else {
			var parts []string
			if len(onlyParent) > 0 {
				parts = append(parts, join(onlyParent)+" is listed only at the parent, so resolvers are still sent there although the zone no longer names it")
			}
			if len(onlyChild) > 0 {
				parts = append(parts, join(onlyChild)+" is listed only in the zone, so it gets little or no traffic until it is added at the registrar")
			}
			res.Findings = append(res.Findings, engine.Finding{Code: "propagation.delegation.different",
				Severity:    SevWarn,
				Title:       "The parent zone and the zone itself list different nameservers",
				Explanation: strings.Join(parts, ". ") + ". Make the registrar's nameserver list and the zone's NS records the same.",
				Plain:       "The list of nameservers held at the registry is not the same as the list the domain publishes itself. Make the nameserver list at the registrar match the one at the DNS provider.",
				Evidence:    ev,
			})
		}
	}
	return finish()
}

// askNameservers puts the three questions to each nameserver at once.
func askNameservers(ctx context.Context, e *engine.Engine, c *collector, servers []nsHost, zone, name string, qtype uint16) []nsReport {
	reports := make([]nsReport, len(servers))
	sameAsSOA := name == zone && qtype == dns.TypeSOA
	sameAsNS := name == zone && qtype == dns.TypeNS
	var wg sync.WaitGroup
	for i := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ns := &servers[i]
			r := &reports[i]
			r.host = ns.Host
			addr, err := ns.addr(ctx, e)
			if err != nil {
				r.problem = err.Error()
				r.soa = failedQuery(ns.Host, bare(zone)+" SOA", err.Error(), TagSOA, TagFailed)
				r.ns, r.answer = r.soa, r.soa
				c.add(r.soa)
				return
			}
			ask := func(n string, t uint16, tags ...string) engine.Query {
				q := e.Exchange(ctx, engine.Request{Name: n, Type: t, NoRecursion: true,
					Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
				q.Resolver = ns.Host
				q.Tags = tags
				return q
			}
			var inner sync.WaitGroup
			inner.Add(2)
			go func() {
				defer inner.Done()
				tags := []string{TagSOA}
				if sameAsSOA {
					tags = append(tags, TagAnswer)
				}
				r.soa = ask(zone, dns.TypeSOA, tags...)
			}()
			go func() {
				defer inner.Done()
				tags := []string{TagNS}
				if sameAsNS {
					tags = append(tags, TagAnswer)
				}
				r.ns = ask(zone, dns.TypeNS, tags...)
			}()
			if !sameAsSOA && !sameAsNS {
				inner.Add(1)
				go func() {
					defer inner.Done()
					r.answer = ask(name, qtype, TagAnswer)
				}()
			}
			inner.Wait()
			switch {
			case sameAsSOA:
				r.answer = r.soa
			case sameAsNS:
				r.answer = r.ns
			}
			if r.problem = lameReason(r.soa, zone); r.problem != "" {
				tag := TagLame
				if !r.soa.OK() {
					tag = TagFailed
				}
				r.soa.Tags = append(r.soa.Tags, tag)
			}
			r.serial, _ = soaSerial(r.soa.Answers, zone)
			if r.problem == "" && r.ns.OK() {
				r.lists = hostNames(nameservers(r.ns.Answers, nil, zone))
				sort.Strings(r.lists)
			}
			c.add(r.soa)
			c.add(r.ns)
			if !sameAsSOA && !sameAsNS {
				c.add(r.answer)
			}
		}()
	}
	wg.Wait()
	return reports
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// diff returns the members of a that are not in b.
func diff(a, b []string) []string {
	in := map[string]bool{}
	for _, s := range b {
		in[s] = true
	}
	out := []string{}
	for _, s := range a {
		if !in[s] {
			out = append(out, s)
		}
	}
	return out
}

// propReferral is the source for where a zone's nameserver list came from:
// the parent's referral that named them, or, when the walk from the root
// stopped, the response it stopped at.
func propReferral(d *delegation, c *collector) []engine.Source {
	last := d.last()
	c.mu.Lock()
	defer c.mu.Unlock()
	at := func(i int) (engine.Query, bool) {
		if i < 0 || i >= len(c.qs) {
			return engine.Query{}, false
		}
		return c.qs[i], true
	}
	if last.Kind != hopFailed {
		for _, h := range d.hops {
			if h.Kind == hopReferral && h.Next == last.Zone {
				if q, ok := at(h.Query); ok {
					return []engine.Source{srcSection(q, "The parent zone's delegation of "+zoneLabel(last.Zone), q.Authority)}
				}
			}
		}
	}
	if q, ok := at(last.Query); ok {
		what := "Where the walk from the root ended"
		if last.Kind == hopFailed {
			what = "Where the walk from the root stopped"
		}
		if len(q.Answers) == 0 && len(q.Authority) > 0 {
			return []engine.Source{srcSection(q, what, q.Authority)}
		}
		return []engine.Source{srcFor(what, q)}
	}
	if last.Why != "" {
		return []engine.Source{srcNote("", "The nameservers of "+zoneLabel(last.Zone), "following the delegations from the root", last.Why)}
	}
	if q, ok := at(d.rootQuery); ok {
		return []engine.Source{srcFor("The root servers", q)}
	}
	return []engine.Source{srcNote("", "The root servers", "the root hints built into dnsview", engine.RootHintsVersion)}
}

// reportSources gives, for each nameserver, one of the three questions it
// was asked: "soa", "ns" or "answer".
func reportSources(reports []nsReport, which string) []engine.Source {
	out := []engine.Source{}
	for _, r := range reports {
		q := r.soa
		switch which {
		case "ns":
			q = r.ns
		case "answer":
			q = r.answer
		}
		out = append(out, srcFor(r.host, q))
	}
	return out
}

// failedReports keeps the nameservers that are not serving the zone.
func failedReports(reports []nsReport) []nsReport {
	var out []nsReport
	for _, r := range reports {
		if r.problem != "" {
			out = append(out, r)
		}
	}
	return out
}
