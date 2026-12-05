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

// Severities used in findings.
const (
	SevOK    = "ok"
	SevInfo  = "info"
	SevWarn  = "warn"
	SevError = "error"
)

// Tags the compare check puts on queries.
const (
	TagDiffers = "differs"
	// TagOtherAddresses marks a resolver that returns the same alias as the
	// rest but reaches different addresses through it.
	TagOtherAddresses = "other-addresses"
	TagFiltered       = "filtered"
	TagFailed         = "failed"
)

const authPrefix = "Authoritative: "

// maxResolvers bounds one comparison.
const maxResolvers = 40

// CompareRequest asks one question of several resolvers.
type CompareRequest struct {
	Name string
	// Type is a record type by name or number. Empty means A.
	Type string
	// Profiles are the resolvers to ask, in display order.
	Profiles []engine.Profile
}

// Compare asks every resolver the same question at once and reports where
// their answers differ. emit, if not nil, is called as each answer arrives.
func Compare(ctx context.Context, e *engine.Engine, req CompareRequest, emit func(engine.Query)) (*engine.Result, error) {
	target, err := engine.ParseTarget(req.Name)
	if err != nil {
		return nil, err
	}
	qtype := uint16(dns.TypeA)
	switch {
	case target.IsIP:
		qtype = dns.TypePTR
	case strings.TrimSpace(req.Type) != "":
		if qtype, err = engine.ParseType(req.Type); err != nil {
			return nil, err
		}
	}
	var profiles []engine.Profile
	var skipped []string
	for _, p := range req.Profiles {
		if p.Usable() {
			profiles = append(profiles, p)
		} else {
			skipped = append(skipped, p.Name)
		}
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("choose at least one resolver to compare")
	}
	if len(profiles) > maxResolvers {
		return nil, fmt.Errorf("too many resolvers in one comparison (%d); the limit is %d", len(profiles), maxResolvers)
	}

	res := &engine.Result{Feature: "compare", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	question := strings.TrimSuffix(target.Name, ".") + " " + engine.TypeName(qtype)
	if target.Name == "." {
		question = ". " + engine.TypeName(qtype)
	}

	var emitMu sync.Mutex
	send := func(q engine.Query) engine.Query {
		if emit != nil {
			emitMu.Lock()
			emit(q)
			emitMu.Unlock()
		}
		return q
	}
	failed := func(resolver, msg string) engine.Query {
		return engine.Query{Resolver: resolver, Question: question, Error: msg,
			Answers: []engine.Record{}, Authority: []engine.Record{}, Additional: []engine.Record{}, Flags: []string{}}
	}

	groups := make([][]engine.Query, len(profiles))
	var wg sync.WaitGroup
	for i, p := range profiles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.Kind == engine.KindAuthoritative {
				_, servers, err := Authoritative(ctx, e, target.Name)
				if err != nil {
					groups[i] = []engine.Query{send(failed(p.Name, err.Error()))}
					return
				}
				qs := make([]engine.Query, len(servers))
				var inner sync.WaitGroup
				for j, ns := range servers {
					inner.Add(1)
					go func() {
						defer inner.Done()
						q := e.Exchange(ctx, engine.Request{Name: target.Name, Type: qtype, NoRecursion: true,
							Upstream: engine.Upstream{Transport: "udp", Addr: ns.Addr}})
						q.Resolver = authPrefix + ns.Host
						qs[j] = send(q)
					}()
				}
				inner.Wait()
				groups[i] = qs
				return
			}
			ups, err := e.Resolve(ctx, p)
			if err != nil {
				groups[i] = []engine.Query{send(failed(p.Name, err.Error()))}
				return
			}
			q := e.ExchangeFirst(ctx, engine.Request{Name: target.Name, Type: qtype}, ups)
			q.Resolver = p.Name
			groups[i] = []engine.Query{send(q)}
		}()
	}
	wg.Wait()
	for _, g := range groups {
		res.Queries = append(res.Queries, g...)
	}

	res.Findings = analyse(res.Queries, engine.TypeName(qtype))
	if len(skipped) > 0 {
		res.Findings = append(res.Findings, engine.Finding{
			Severity:    SevInfo,
			Title:       strings.Join(skipped, ", ") + " was left out",
			Explanation: "It has no address yet, so there was nothing to ask. Add one in Settings to include it.",
			Plain:       strings.Join(skipped, ", ") + " could not be included because no address has been entered for it. Enter one in Settings to compare it too.",
			Evidence: map[string]any{"resolvers": skipped, EvSources: []engine.Source{
				srcNote("", "Which resolvers in Settings have an address", "dnsview's own settings on this Mac", "No address set for "+join(skipped)+", so no question was sent")}},
		})
	}
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// splitAnswer divides an answer into what the name itself holds and, when that
// is an alias, where the alias leads. A zone's own nameserver returns only
// the alias when the target is in another zone, while a resolver follows it
// and adds the final records, so the two parts are compared separately.
//
// head is the alias (the CNAME that starts the chain) when the question was
// for another type and the answer has one; otherwise it is the records of
// the type asked for, or every answer record when there are none of that
// type. tail is the records of the type asked for behind an alias. TTL and
// order are ignored.
func splitAnswer(q engine.Query, qtype string) (head, tail []string, alias bool) {
	var of, all []string
	var cnames []engine.Record
	targets := map[string]bool{}
	for _, r := range q.Answers {
		s := r.Type + " " + strings.ToLower(r.Data)
		all = append(all, s)
		if r.Type == qtype {
			of = append(of, s)
		}
		if r.Type == "CNAME" {
			cnames = append(cnames, r)
			targets[strings.ToLower(strings.TrimSuffix(r.Data, "."))] = true
		}
	}
	sort.Strings(of)
	sort.Strings(all)
	if qtype != "CNAME" && len(cnames) > 0 {
		start := cnames[0]
		for _, r := range cnames {
			if !targets[strings.ToLower(strings.TrimSuffix(r.Name, "."))] {
				start = r
				break
			}
		}
		return []string{"CNAME " + strings.ToLower(start.Data)}, of, true
	}
	if len(of) == 0 {
		of = all
	}
	return of, nil, false
}

// signature reduces an answer to the response code and the set of records
// of the type asked for, ignoring TTL and order. When there are none of that
// type, every answer record counts. Propagation compares nameservers of one
// zone with it; Compare uses headSignature.
func signature(q engine.Query, qtype string) string {
	var of, all []string
	for _, r := range q.Answers {
		s := r.Type + " " + strings.ToLower(r.Data)
		all = append(all, s)
		if r.Type == qtype {
			of = append(of, s)
		}
	}
	if len(of) == 0 {
		of = all
	}
	sort.Strings(of)
	return q.Rcode + "\n" + strings.Join(of, "\n")
}

// headSignature is what Compare matches between servers: the response code
// and what the name itself holds, which for an alias is the alias alone.
func headSignature(q engine.Query, qtype string) string {
	head, _, _ := splitAnswer(q, qtype)
	return q.Rcode + "\n" + strings.Join(head, "\n")
}

func summary(q engine.Query, qtype string) string { return describe(q, signature(q, qtype)) }

func headSummary(q engine.Query, qtype string) string { return describe(q, headSignature(q, qtype)) }

func describe(q engine.Query, sig string) string {
	lines := strings.Split(sig, "\n")
	if len(lines) == 1 || lines[1] == "" {
		if q.Rcode == "NOERROR" {
			return "no records"
		}
		return q.Rcode
	}
	return strings.Join(lines[1:], ", ")
}

func isAuth(q engine.Query) bool { return strings.HasPrefix(q.Resolver, authPrefix) }

// blackhole reports an answer that points nowhere, as filtering resolvers give.
func blackhole(q engine.Query) bool {
	for _, r := range q.Answers {
		if (r.Type == "A" && r.Data == "0.0.0.0") || (r.Type == "AAAA" && r.Data == "::") {
			return true
		}
	}
	return false
}

func join(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// analyse tags the queries and writes the findings.
func analyse(qs []engine.Query, qtype string) []engine.Finding {
	findings := []engine.Finding{}
	type group struct {
		sig       string
		resolvers []string
		first     int
	}
	var groups []*group
	bySig := map[string]*group{}
	sigs := make([]string, len(qs))
	var failed []string
	failures := map[string]any{}
	authSigs := map[string]bool{}
	for i, q := range qs {
		if !q.OK() {
			qs[i].Tags = append(qs[i].Tags, TagFailed)
			failed = append(failed, q.Resolver)
			failures[q.Resolver] = q.Error
			continue
		}
		s := headSignature(q, qtype)
		sigs[i] = s
		g := bySig[s]
		if g == nil {
			g = &group{sig: s, first: i}
			bySig[s] = g
			groups = append(groups, g)
		}
		g.resolvers = append(g.resolvers, q.Resolver)
		if isAuth(q) {
			authSigs[s] = true
		}
	}
	answered := len(qs) - len(failed)

	if len(failed) > 0 {
		sev := SevWarn
		title := fmt.Sprintf("%d of %d resolvers did not answer", len(failed), len(qs))
		if answered == 0 {
			sev, title = SevError, "No resolver answered"
		}
		findings = append(findings, engine.Finding{
			Severity:    sev,
			Title:       title,
			Explanation: join(failed) + " gave no usable response, so there is nothing to compare for them. The reason for each is in the evidence.",
			Plain:       fmt.Sprintf("%d of the %d DNS services asked gave no reply (%s), so they could not be compared. Try again, and check your connection if none replied.", len(failed), len(qs), join(failed)),
			Evidence:    map[string]any{"errors": failures, EvSources: pickSources(qs, func(i int) bool { return !qs[i].OK() })},
		})
	}
	if answered == 0 {
		return findings
	}

	// The reference is what the authoritative servers say when they agree;
	// otherwise it is the answer most resolvers gave.
	var ref *group
	basis := "most resolvers"
	if len(authSigs) == 1 {
		for s := range authSigs {
			ref = bySig[s]
		}
		basis = "the authoritative servers"
	} else {
		for _, g := range groups {
			if ref == nil || len(g.resolvers) > len(ref.resolvers) {
				ref = g
			}
		}
	}
	refRcode, refBody, _ := strings.Cut(ref.sig, "\n")
	refHasRecords := refRcode == "NOERROR" && refBody != ""

	var differ, filtered []string
	filterWhy := map[string]any{}
	for i, q := range qs {
		if !q.OK() {
			continue
		}
		if sigs[i] != ref.sig {
			qs[i].Tags = append(qs[i].Tags, TagDiffers)
			differ = append(differ, q.Resolver)
		}
		switch {
		case blackhole(q):
			filterWhy[q.Resolver] = "answered with an address that goes nowhere (0.0.0.0 or ::)"
		case !isAuth(q) && sigs[i] != ref.sig && refHasRecords && (q.Rcode == "REFUSED" || q.Rcode == "NXDOMAIN") &&
			len(bySig[sigs[i]].resolvers) < len(ref.resolvers):
			filterWhy[q.Resolver] = "answered " + q.Rcode + " while " + basis + " returned records"
		default:
			continue
		}
		qs[i].Tags = append(qs[i].Tags, TagFiltered)
		filtered = append(filtered, q.Resolver)
	}

	// Among the servers that return the reference alias, compare where it
	// leads. A nameserver that returns the alias alone has nothing to compare.
	var vary []string
	aliasOnly := 0
	aliasTarget := ""
	{
		tails := map[string]int{}
		var order []string
		tailOf := map[int]string{}
		for i, q := range qs {
			if !q.OK() || sigs[i] != ref.sig {
				continue
			}
			head, tail, alias := splitAnswer(q, qtype)
			if !alias {
				continue
			}
			aliasTarget = strings.TrimPrefix(head[0], "CNAME ")
			if len(tail) == 0 && isAuth(q) {
				aliasOnly++
				continue
			}
			t := strings.Join(tail, "\n")
			if tails[t] == 0 {
				order = append(order, t)
			}
			tails[t]++
			tailOf[i] = t
		}
		common := ""
		for _, t := range order {
			if tails[t] > tails[common] {
				common = t
			}
		}
		for i, q := range qs {
			if t, ok := tailOf[i]; ok && t != common {
				qs[i].Tags = append(qs[i].Tags, TagOtherAddresses)
				vary = append(vary, q.Resolver)
			}
		}
	}

	// The sources of a finding are the answers it compared: every server
	// that answered, or the ones named and the reference they are held
	// against.
	everyone := pickSources(qs, func(i int) bool { return qs[i].OK() })
	named := func(names []string) []engine.Source {
		in := map[string]bool{}
		for _, n := range names {
			in[n] = true
		}
		return pickSources(qs, func(i int) bool { return qs[i].OK() && (in[qs[i].Resolver] || sigs[i] == ref.sig) })
	}
	auths := pickSources(qs, func(i int) bool { return qs[i].OK() && isAuth(qs[i]) })
	evGroups := []map[string]any{}
	for _, g := range groups {
		evGroups = append(evGroups, map[string]any{
			"answer":    headSummary(qs[g.first], qtype),
			"resolvers": g.resolvers,
			"reference": g == ref,
		})
	}

	if len(authSigs) > 1 {
		findings = append(findings, engine.Finding{
			Severity:    SevWarn,
			Title:       "The authoritative servers disagree with each other",
			Explanation: "The zone's own nameservers gave different answers to the same question. That usually means a change has not reached all of them yet, or one of them is out of sync.",
			Plain:       "The servers that hold this domain's records do not all give the same answer, so visitors can get different results. Wait if a change was made recently; otherwise ask the DNS provider to check its servers.",
			Evidence:    map[string]any{"answers": evGroups, EvSources: auths},
		})
	}
	if len(filtered) > 0 {
		verb := "looks"
		if len(filtered) > 1 {
			verb = "look"
		}
		findings = append(findings, engine.Finding{
			Severity:    SevWarn,
			Title:       join(filtered) + " " + verb + " filtered",
			Explanation: "A filtering resolver blocks a name by answering with an address that goes nowhere, or by refusing, while other resolvers return the real records. If the block is not intended, this resolver is why the name fails for anyone using it.",
			Plain:       join(filtered) + " " + map[bool]string{true: "appear", false: "appears"}[len(filtered) > 1] + " to block this name while other DNS services let it through. Anyone relying on a service that blocks it will not reach the name; if that is not intended, ask the operator to unblock it.",
			Evidence:    map[string]any{"why": filterWhy, "answers": evGroups, EvSources: named(filtered)},
		})
	}
	// A filtered resolver has its own finding; "differs" is for the rest.
	isFiltered := map[string]bool{}
	for _, r := range filtered {
		isFiltered[r] = true
	}
	allDiffer := len(differ)
	var unexplained []string
	for _, r := range differ {
		if !isFiltered[r] {
			unexplained = append(unexplained, r)
		}
	}
	differ = unexplained
	aliasNote := ""
	if aliasOnly > 0 {
		aliasNote = " The zone's own nameservers return only the alias, because its target is in another zone; resolvers follow it and add the addresses."
	}
	switch {
	case allDiffer == 0 && len(vary) == 0 && answered > 1:
		findings = append(findings, engine.Finding{
			Severity:    SevOK,
			Title:       fmt.Sprintf("All %d resolvers that answered agree", answered),
			Explanation: "Every resolver returned the same records for this question, ignoring TTLs and order." + aliasNote,
			Plain:       fmt.Sprintf("All %d DNS services that replied give the same answer for this name, so people see the same thing whichever one they use.", answered),
			Evidence:    map[string]any{"answers": evGroups, EvSources: everyone},
		})
	case allDiffer == 0 && answered > 1:
		verb := "reaches"
		if len(vary) > 1 {
			verb = "reach"
		}
		findings = append(findings, engine.Finding{
			Severity:    SevOK,
			Title:       fmt.Sprintf("All %d resolvers that answered return the same alias; %s %s other addresses through it", answered, join(vary), verb),
			Explanation: "The name is an alias for " + aliasTarget + ", and every server agrees on that. Each resolver follows the alias itself, and the service behind it can give different addresses to different resolvers. That is normal for a CDN, which answers by location." + aliasNote,
			Plain:       fmt.Sprintf("All %d DNS services that replied agree the name points at %s. Some are sent to different servers behind it, which is normal for a service that answers by location.", answered, aliasTarget),
			Evidence:    map[string]any{"alias": aliasTarget, "other_addresses": vary, "answers": evGroups, EvSources: everyone},
		})
	case len(differ) > 0:
		verb := "gives"
		if len(differ) > 1 {
			verb = "give"
		}
		findings = append(findings, engine.Finding{
			Severity:    SevInfo,
			Title:       join(differ) + " " + verb + " a different answer from " + basis,
			Explanation: "Different answers are normal for names served through a CDN or geo-DNS, which answer by location, and while a change is still spreading. Otherwise they point at a stale cache or an override on that resolver.",
			Plain: join(differ) + " " + verb + " a different answer from " + map[bool]string{true: "the domain's own servers", false: "most of the others"}[strings.Contains(basis, "authoritative")] +
				". That is normal for a site served by location or while a change is still spreading; otherwise an old or altered answer is being held there.",
			Evidence: map[string]any{"answers": evGroups, "compared_with": basis, EvSources: named(differ)},
		})
	}
	if allDiffer > 0 && len(vary) > 0 {
		verb := "reaches"
		if len(vary) > 1 {
			verb = "reach"
		}
		findings = append(findings, engine.Finding{
			Severity:    SevInfo,
			Title:       join(vary) + " " + verb + " other addresses through the same alias",
			Explanation: "These resolvers return the same alias, " + aliasTarget + ", as the reference, but follow it to different addresses. That is normal for a CDN, which answers by location." + aliasNote,
			Plain:       join(vary) + " " + map[bool]string{true: "agree", false: "agrees"}[len(vary) > 1] + " the name points at " + aliasTarget + " but " + map[bool]string{true: "are", false: "is"}[len(vary) > 1] + " sent to different servers behind it. That is normal for a service that answers by location.",
			Evidence:    map[string]any{"alias": aliasTarget, "other_addresses": vary, EvSources: named(vary)},
		})
	}
	return findings
}

// pickSources turns the queries keep accepts into sources, each labelled
// with the resolver or server that answered.
func pickSources(qs []engine.Query, keep func(i int) bool) []engine.Source {
	out := []engine.Source{}
	for i, q := range qs {
		if keep == nil || keep(i) {
			out = append(out, srcFor(q.Resolver, q))
		}
	}
	return out
}
