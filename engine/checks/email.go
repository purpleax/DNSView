package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"golang.org/x/net/publicsuffix"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// Tags the email check puts on queries.
const (
	TagSPF    = "spf"
	TagDKIM   = "dkim"
	TagDMARC  = "dmarc"
	TagMTASTS = "mta-sts"
	TagBIMI   = "bimi"
	TagMX     = "mx"
)

// SPFLookupLimit is the number of DNS lookups one SPF check may cause
// (RFC 7208, section 4.6.4).
const SPFLookupLimit = 10

// CommonSelectors are the DKIM selectors tried when none is given. DKIM
// keys cannot be listed, only fetched by selector, so these are the names
// the large mail providers use.
var CommonSelectors = []string{
	"google", "selector1", "selector2", "default", "k1", "s1", "s2",
	"dkim", "mail", "fm1", "fm2", "fm3", "protonmail",
}

const (
	maxSPFFetches = 40
	maxSelectors  = 20
)

// EmailRequest asks for a domain's mail-authentication records.
type EmailRequest struct {
	Name string
	// Selectors are DKIM selectors to look up. Empty means CommonSelectors.
	Selectors []string
	// Exact checks the name exactly as entered. Without it a name below a
	// registered domain, such as www.example.com, is checked at the
	// registered domain, where an organisation's mail is set up.
	Exact bool
}

// SPFNode is one term of an SPF record. A term that pulls in another
// domain's record carries that record's terms as children.
type SPFNode struct {
	Term      string     `json:"term"`
	Kind      string     `json:"kind"`
	Qualifier string     `json:"qualifier,omitempty"`
	Meaning   string     `json:"meaning"`
	Lookups   int        `json:"lookups"`           // DNS lookups this term costs by itself
	Total     int        `json:"total"`             // including everything it pulls in
	Domain    string     `json:"domain,omitempty"`  // for include and redirect
	Record    string     `json:"record,omitempty"`  // the record found there
	Problem   string     `json:"problem,omitempty"` // why this term breaks the record
	Ignored   bool       `json:"ignored,omitempty"` // never reached: it follows "all"
	Children  []*SPFNode `json:"children,omitempty"`
}

type emailRun struct {
	ctx     context.Context
	e       *engine.Engine
	c       *collector
	system  []engine.Upstream
	mu      sync.Mutex
	fetches int
}

// Email reads a domain's SPF, DKIM, DMARC, MTA-STS and BIMI records through
// the system resolver, as a receiving mail server would, and explains them.
// emit, if not nil, is called as each response arrives.
func Email(ctx context.Context, e *engine.Engine, req EmailRequest, emit func(engine.Query)) (*engine.Result, error) {
	target, err := engine.ParseTarget(req.Name)
	if err != nil {
		return nil, err
	}
	if target.IsIP {
		return nil, fmt.Errorf("email records belong to a domain name, not an IP address")
	}
	selectors, err := cleanSelectors(req.Selectors)
	if err != nil {
		return nil, err
	}
	system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "email", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	c := &collector{emit: emit}
	m := &emailRun{ctx: ctx, e: e, c: c, system: system}
	domain := target.Name
	// Mail for www.example.com is set up at example.com, so a name below a
	// registered domain is checked at the registered domain unless the
	// request asks for the name exactly as entered. The result says which
	// was read, and whether the name entered has mail records of its own.
	var moved *engine.Finding
	if org := registeredDomain(domain); org != "" && org != domain {
		own, known, asked := m.ownMail(domain)
		ev := map[string]any{"entered": bare(domain), "registered_domain": bare(org), "own_records": own, "exact": req.Exact}
		// The registered domain comes from a list, not a lookup; whether the
		// name entered has mail records of its own was asked.
		ev = withSources(ev, srcNote("Registered domain", "Registered domain of "+bare(domain), "Public suffix list built into dnsview (no lookup)", bare(org)))
		for _, q := range asked {
			ev = withSources(ev, srcFor("Own mail records of "+bare(domain), q))
		}
		switch {
		case req.Exact:
			ev["checked"] = bare(domain)
			expl := fmt.Sprintf("You asked for %s exactly as entered. Its registered domain is %s.", bare(domain), bare(org))
			if known && len(own) == 0 {
				expl += fmt.Sprintf(" %s has no MX or SPF record of its own, so it does not handle mail itself.", bare(domain))
			}
			moved = &engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("Showing the email records of %s itself", bare(domain)), Explanation: expl,
				Plain: fmt.Sprintf("The email checks below look at %s exactly as you entered it, not at its parent domain %s.", bare(domain), bare(org)), Evidence: ev}
		default:
			ev["checked"] = bare(org)
			expl := fmt.Sprintf("Mail for an organisation is set up at its registered domain, so the checks below read %s and not %s.", bare(org), bare(domain))
			if len(own) > 0 {
				expl += fmt.Sprintf(" %s also has its own %s; check the name exactly as entered to see those.", bare(domain), join(own))
			}
			moved = &engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("Showing the email records of %s", bare(org)), Explanation: expl,
				Plain: fmt.Sprintf("Email is set up for the whole of %s, so the checks below look there and not at %s.", bare(org), bare(domain)), Evidence: ev}
			domain = org
		}
	}

	parts := make([][]engine.Finding, 6)
	var dmarcPolicy string
	var wg sync.WaitGroup
	for i, fn := range []func() []engine.Finding{
		func() []engine.Finding { return m.mx(domain) },
		func() []engine.Finding { return m.spf(domain) },
		func() []engine.Finding { return m.dkim(domain, selectors, len(req.Selectors) > 0) },
		func() []engine.Finding { f, p := m.dmarc(domain); dmarcPolicy = p; return f },
		func() []engine.Finding { return m.mtaSTS(domain) },
		nil,
	} {
		if fn == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			parts[i] = fn()
		}()
	}
	wg.Wait()
	parts[5] = m.bimi(domain, dmarcPolicy)
	if moved != nil {
		res.Findings = append(res.Findings, *moved)
	}
	codes := [...]string{"email.mx", "email.spf", "email.dkim", "email.dmarc", "email.mta-sts", "email.bimi"}
	for i, p := range parts {
		if len(p) > 0 {
			p[0].Code = codes[i]
		}
		res.Findings = append(res.Findings, p...)
	}
	res.Queries = c.qs
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// registeredDomain is the domain an organisation registered: example.com for
// www.example.com, example.co.uk for mail.example.co.uk. It is worked out
// from the public suffix list built into the program, with no lookup. Empty
// when the name is itself a public suffix.
func registeredDomain(name string) string {
	org, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(bare(name)))
	if err != nil {
		return ""
	}
	return org + "."
}

// ownMail says which mail records a name has of its own: "MX record", "SPF
// record" or both. ok is false when the lookups failed, so nothing is known.
// asked holds the lookups made, for the finding's sources.
func (m *emailRun) ownMail(domain string) (own []string, ok bool, asked []engine.Query) {
	q := m.e.ExchangeFirst(m.ctx, engine.Request{Name: domain, Type: dns.TypeMX}, m.system)
	q.Resolver, q.Tags = "System resolver", []string{TagMX}
	m.c.add(q)
	asked = append(asked, q)
	if !q.OK() || (q.Rcode != "NOERROR" && q.Rcode != "NXDOMAIN") {
		return nil, false, asked
	}
	for _, r := range q.Answers {
		if r.Type == "MX" {
			own = append(own, "MX record")
			break
		}
	}
	spf, sq := m.spfRecords(domain)
	asked = append(asked, sq)
	if !sq.OK() {
		return nil, false, asked
	}
	if len(spf) > 0 {
		own = append(own, "SPF record")
	}
	return own, true, asked
}

// ValidateEmail checks a request without sending anything.
func ValidateEmail(req EmailRequest) error {
	target, err := engine.ParseTarget(req.Name)
	if err != nil {
		return err
	}
	if target.IsIP {
		return fmt.Errorf("email records belong to a domain name, not an IP address")
	}
	_, err = cleanSelectors(req.Selectors)
	return err
}

func cleanSelectors(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
			sel := strings.ToLower(strings.TrimSuffix(part, "."))
			if _, err := engine.ParseTarget(sel + "._domainkey.example"); err != nil || strings.HasPrefix(sel, "*") {
				return nil, fmt.Errorf("%q is not a valid DKIM selector", part)
			}
			if !seen[sel] {
				seen[sel] = true
				out = append(out, sel)
			}
		}
	}
	if len(out) > maxSelectors {
		return nil, fmt.Errorf("too many DKIM selectors (%d); the limit is %d", len(out), maxSelectors)
	}
	if len(out) == 0 {
		return CommonSelectors, nil
	}
	return out, nil
}

// txt fetches the TXT records at a name, each joined into one string as
// mail software reads them.
func (m *emailRun) txt(name, tag string) ([]string, engine.Query) {
	q := m.e.ExchangeFirst(m.ctx, engine.Request{Name: name, Type: dns.TypeTXT}, m.system)
	q.Resolver = "System resolver"
	q.Tags = []string{tag}
	if !q.OK() {
		q.Tags = append(q.Tags, TagFailed)
	}
	m.c.add(q)
	var out []string
	if msg := q.Message(); msg != nil {
		for _, rr := range msg.Answer {
			if t, ok := rr.(*dns.TXT); ok {
				out = append(out, strings.Join(t.Txt, ""))
			}
		}
	}
	return out, q
}

// withPrefix keeps the records that start with a version tag such as
// "v=spf1", compared without regard to case.
func withPrefix(records []string, tag string) []string {
	var out []string
	for _, r := range records {
		t := strings.TrimSpace(r)
		if len(t) >= len(tag) && strings.EqualFold(t[:len(tag)], tag) && (len(t) == len(tag) || t[len(tag)] == ' ' || t[len(tag)] == ';') {
			out = append(out, t)
		}
	}
	return out
}

// tags parses "k=v; k=v" records, as DKIM, DMARC, MTA-STS and BIMI use.
func tags(record string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		if k, v, ok := strings.Cut(part, "="); ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

// mailTXT is a TXT lookup as a source, keeping only the records that start
// with a version tag such as "v=spf1". When none does, the whole answer is
// shown, since that is what proves the record is absent.
func mailTXT(what string, q engine.Query, tag string) engine.Source {
	keep := func(r engine.Record) bool {
		if r.Type != "TXT" {
			return false
		}
		data := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(r.Data, `"`, "")))
		return strings.HasPrefix(data, strings.ToLower(tag))
	}
	for _, r := range q.Answers {
		if keep(r) {
			return srcIf(q, what, keep)
		}
	}
	return srcFor(what, q)
}

// spfTrail carries the SPF lookups made so far while a record is walked:
// chain is the records that lead to the term being read, and all is every
// lookup of the walk.
type spfTrail struct {
	chain []engine.Source
	all   *[]engine.Source
}

// with returns the trail one record deeper.
func (t spfTrail) with(s engine.Source) spfTrail {
	*t.all = append(*t.all, s)
	return spfTrail{chain: append(append([]engine.Source{}, t.chain...), s), all: t.all}
}

func lookupFailed(what string, q engine.Query) engine.Finding {
	return engine.Finding{
		Severity:    SevWarn,
		Title:       "Could not look up the " + what,
		Explanation: "The system resolver gave no usable response, so this part was not checked: " + q.Error + ".",
		Plain:       "One part of the email setup could not be read this time, so it was not checked. Run the check again; if it keeps failing, this Mac's network connection may be the cause.",
		Evidence:    map[string]any{"question": q.Question, "error": q.Error, EvSources: srcs(q)},
	}
}

func (m *emailRun) mx(domain string) []engine.Finding {
	q := m.e.ExchangeFirst(m.ctx, engine.Request{Name: domain, Type: dns.TypeMX}, m.system)
	q.Resolver = "System resolver"
	q.Tags = []string{TagMX}
	m.c.add(q)
	if !q.OK() {
		return []engine.Finding{lookupFailed("MX records", q)}
	}
	type mxHost struct {
		pref int
		host string
	}
	var list []mxHost
	null := false
	for _, r := range q.Answers {
		if f := strings.Fields(r.Data); r.Type == "MX" && len(f) == 2 {
			if f[1] == "." {
				null = true
				continue
			}
			pref, _ := strconv.Atoi(f[0])
			list = append(list, mxHost{pref, bare(f[1])})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].pref != list[j].pref {
			return list[i].pref < list[j].pref
		}
		return list[i].host < list[j].host
	})
	var hosts []string
	for _, m := range list {
		hosts = append(hosts, fmt.Sprintf("%d %s", m.pref, m.host))
	}
	switch {
	case null && len(hosts) == 0:
		return []engine.Finding{{Severity: SevInfo, Title: bare(domain) + " says it accepts no mail",
			Plain:       bare(domain) + " is set up to receive no email at all. That is deliberate, and fine for a domain that is not used for mail.",
			Explanation: "It publishes a null MX record (a single dot), which tells senders not to try. SPF and DMARC still matter, to stop others sending mail in its name.",
			Evidence:    map[string]any{"mx": []string{"0 ."}, EvSources: srcs(q)}}}
	case len(hosts) == 0:
		return []engine.Finding{{Severity: SevInfo, Title: bare(domain) + " has no MX records",
			Plain:       bare(domain) + " has nowhere for incoming email to go, so mail sent to it is not delivered in the normal way. Nothing needs doing if the domain is not used for email.",
			Explanation: "Nothing says where mail for this domain goes, so it does not receive mail in the normal way. If it sends none either, an SPF record of \"v=spf1 -all\" and a DMARC policy of reject stop others using its name.",
			Evidence:    map[string]any{"rcode": q.Rcode, EvSources: srcs(q)}}}
	}
	return []engine.Finding{{Severity: SevOK, Title: fmt.Sprintf("Mail for %s goes to %s", bare(domain), plural(len(hosts), "server", "servers")),
		Explanation: "MX records, lowest number first: " + strings.Join(hosts, ", ") + ".",
		Plain:       fmt.Sprintf("Incoming email for %s is delivered to %s, so the domain can receive mail.", bare(domain), plural(len(hosts), "mail server", "mail servers")),
		Evidence:    map[string]any{"mx": hosts, EvSources: srcs(q)}}}
}

// spfRecords fetches the SPF records at a domain.
func (m *emailRun) spfRecords(domain string) ([]string, engine.Query) {
	all, q := m.txt(domain, TagSPF)
	return withPrefix(all, "v=spf1"), q
}

func (m *emailRun) spf(domain string) []engine.Finding {
	recs, q := m.spfRecords(domain)
	if !q.OK() {
		return []engine.Finding{lookupFailed("SPF record", q)}
	}
	switch len(recs) {
	case 0:
		return []engine.Finding{{
			Severity:    SevWarn,
			Title:       bare(domain) + " has no SPF record",
			Plain:       bare(domain) + " does not publish a list of the services allowed to send its email (SPF). Forged mail is harder to spot and genuine mail may be treated as suspect; ask whoever manages the domain to add the list.",
			Explanation: "SPF lists the servers allowed to send mail for a domain. Without it, receivers cannot tell real mail from forged mail by sender address, and some treat the domain's mail as suspect.",
			Evidence:    map[string]any{"name": bare(domain), EvSources: srcs(q)},
		}}
	case 1:
	default:
		return []engine.Finding{{
			Severity:    SevError,
			Title:       fmt.Sprintf("%s has %d SPF records", bare(domain), len(recs)),
			Plain:       fmt.Sprintf("%s publishes %d separate lists of services allowed to send its email, and only one is permitted. Mail systems ignore them all, so genuine mail can fail checks; the lists need merging into one.", bare(domain), len(recs)),
			Explanation: "A domain may have only one. With more than one, receivers give up with a permanent error and SPF fails for all of the domain's mail. Merge them into a single record.",
			Evidence:    map[string]any{"records": recs, EvSources: []engine.Source{mailTXT("", q, "v=spf1")}},
		}}
	}
	record := recs[0]
	var asked []engine.Source
	trail := spfTrail{all: &asked}.with(mailTXT("SPF record of "+bare(domain), q, "v=spf1"))
	nodes, total, problems, policy := m.walkSPF(record, domain, []string{bare(domain)}, trail)
	ev := map[string]any{"record": record, "lookups": total, "limit": SPFLookupLimit, "tree": nodes, "tree_text": spfText(nodes, "")}
	// The head finding rests on every record that was followed, and on a
	// count dnsview makes from them.
	ev = withSources(ev, asked...)
	ev = withSources(ev, srcNote("Lookup count", "Terms that cost a DNS lookup: include, a, mx, exists, ptr and redirect", "Counted by dnsview in the records above (no lookup)",
		fmt.Sprintf("%d, against a limit of %d", total, SPFLookupLimit)))

	var out []engine.Finding
	switch {
	case total > SPFLookupLimit:
		out = append(out, engine.Finding{
			Severity:    SevError,
			Title:       fmt.Sprintf("SPF needs %d DNS lookups; the limit is %d", total, SPFLookupLimit),
			Plain:       fmt.Sprintf("The list of services allowed to send email for %s has grown too long for mail systems to read (%d steps against a limit of %d), so genuine mail can fail checks. Remove services no longer used.", bare(domain), total, SPFLookupLimit),
			Explanation: "Receivers stop after ten lookups and return a permanent error, so SPF fails for the domain's mail even from allowed servers. Every include, a, mx, exists and redirect costs one, including those inside included records. Remove includes for services no longer used, or replace small ones with their ip4 and ip6 ranges.",
			Evidence:    ev,
		})
	case len(problems) == 0:
		out = append(out, engine.Finding{
			Severity:    SevOK,
			Title:       fmt.Sprintf("SPF is valid and uses %d of %d DNS lookups", total, SPFLookupLimit),
			Plain:       fmt.Sprintf("%s publishes a working list of the services allowed to send its email, which helps mail systems spot forgeries.", bare(domain)),
			Explanation: "The record parses, every included record exists, and the lookup count is within the limit. " + policy,
			Evidence:    ev,
		})
	default:
		out = append(out, engine.Finding{
			Severity:    SevInfo,
			Title:       fmt.Sprintf("SPF uses %d of %d DNS lookups", total, SPFLookupLimit),
			Plain:       fmt.Sprintf("%s publishes a list of the services allowed to send its email, and its length is within the limit, but the list has faults that are set out next.", bare(domain)),
			Explanation: "The lookup count is within the limit, but the record has other problems, listed next. " + policy,
			Evidence:    ev,
		})
	}
	return append(out, problems...)
}

// walkSPF parses one SPF record and follows its includes and redirect. It
// returns the terms, the worst-case lookup count, findings for anything
// that breaks or weakens the record, and a sentence on its final policy.
func (m *emailRun) walkSPF(record, domain string, path []string, trail spfTrail) (nodes []*SPFNode, total int, problems []engine.Finding, policy string) {
	top := len(path) == 1
	problem := func(n *SPFNode, sev, title, why string) {
		n.Problem = why
		plain := "The list of services allowed to send email for " + bare(domain) + " has a weak spot that makes it less effective at stopping forged mail. Whoever manages the domain should tidy it."
		if sev == SevError {
			plain = "The list of services allowed to send email for " + bare(domain) + " contains a mistake, so genuine mail can fail checks. Whoever manages the domain should correct it."
		} else if sev == SevInfo {
			plain = "The list of services allowed to send email for " + bare(domain) + " contains an entry worth a second look, though nothing is broken."
		}
		problems = append(problems, engine.Finding{Code: "email.spf.term", Severity: sev, Title: title, Explanation: why, Plain: plain,
			Evidence: map[string]any{"term": n.Term, "in_record_of": path[len(path)-1], EvSources: append([]engine.Source{}, trail.chain...)}})
	}
	seenAll := false
	var redirect *SPFNode
	for _, term := range strings.Fields(record)[1:] {
		n := &SPFNode{Term: term}
		nodes = append(nodes, n)
		if seenAll {
			n.Kind, n.Ignored, n.Meaning = "ignored", true, "never reached: it comes after \"all\""
			continue
		}
		// A modifier is name=value; a mechanism may carry :domain or /prefix.
		if name, value, ok := strings.Cut(term, "="); ok && !strings.ContainsAny(name, ":/") {
			n.Kind = strings.ToLower(name)
			switch n.Kind {
			case "redirect":
				n.Domain = strings.ToLower(strings.TrimSuffix(value, "."))
				n.Meaning = "if nothing above matches, use the SPF record of " + n.Domain + " instead"
				redirect = n
			case "exp":
				n.Meaning = "where to find the explanation text sent with a rejection"
			default:
				n.Meaning = "an unrecognised modifier, which receivers ignore"
			}
			continue
		}
		body := term
		n.Qualifier = "+"
		if strings.ContainsAny(term[:1], "+-~?") {
			n.Qualifier, body = term[:1], term[1:]
		}
		name := body
		arg := ""
		if i := strings.IndexAny(body, ":/"); i >= 0 {
			name = body[:i]
			if body[i] == ':' {
				arg = body[i+1:]
			}
		}
		n.Kind = strings.ToLower(name)
		verdict := map[string]string{"+": "allow", "-": "reject", "~": "treat as suspicious (soft fail)", "?": "take no position on"}[n.Qualifier]
		switch n.Kind {
		case "all":
			seenAll = true
			n.Meaning = verdict + " mail from every other server"
			switch n.Qualifier {
			case "+":
				policy = "It ends in +all, which allows any server at all."
				if top {
					problem(n, SevError, "SPF ends in +all, which allows anyone to send as this domain", "A record ending in +all passes SPF for every server on the internet, so it protects nothing. Use -all, or ~all while testing.")
				}
			case "?":
				policy = "It ends in ?all, which takes no position on other servers."
				if top {
					problem(n, SevWarn, "SPF ends in ?all, which gives receivers no guidance", "?all means \"no opinion\" about servers not listed, so forged mail is treated the same as if there were no SPF record. Use ~all or -all.")
				}
			case "~":
				policy = "It ends in ~all: mail from servers not listed is marked as suspicious rather than rejected."
			default:
				policy = "It ends in -all: mail from servers not listed is to be rejected."
			}
		case "ip4", "ip6":
			n.Meaning = verdict + " mail from " + arg
		case "a":
			n.Lookups = 1
			n.Meaning = verdict + " mail from the addresses of " + orSelf(arg, domain)
		case "mx":
			n.Lookups = 1
			n.Meaning = verdict + " mail from the mail servers of " + orSelf(arg, domain)
		case "exists":
			n.Lookups = 1
			n.Meaning = verdict + " mail when the name " + arg + " exists"
		case "ptr":
			n.Lookups = 1
			n.Meaning = verdict + " mail from servers whose reverse name is under " + orSelf(arg, domain)
			if top {
				problem(n, SevWarn, "SPF uses the ptr mechanism, which should not be used", "The SPF standard says not to use ptr: it is slow, unreliable, and some large receivers skip it or fail the check. List the servers with ip4, ip6, a or include instead.")
				n.Problem = "ptr is deprecated"
			}
		case "include":
			n.Lookups = 1
			n.Domain = strings.ToLower(strings.TrimSuffix(arg, "."))
			n.Meaning = "also allow whatever the SPF record of " + n.Domain + " allows"
			m.follow(n, path, &problems, trail)
		default:
			problem(n, SevError, fmt.Sprintf("SPF has a term receivers do not understand: %s", term), fmt.Sprintf("%q is not an SPF mechanism. Receivers stop with a permanent error at an unknown term, so SPF fails for all mail. Check it for a typing mistake.", term))
			n.Meaning = "not a valid SPF term"
		}
		n.Total += n.Lookups
		total += n.Total
	}
	if redirect != nil {
		if seenAll {
			redirect.Ignored = true
			redirect.Meaning += " (ignored, because the record has \"all\")"
		} else {
			redirect.Lookups = 1
			m.follow(redirect, path, &problems, trail)
			redirect.Total += redirect.Lookups
			total += redirect.Total
			policy = "It hands over to the record of " + redirect.Domain + "."
		}
	} else if !seenAll {
		policy = "It has no \"all\" at the end, so receivers take no position on servers not listed."
		if top {
			problems = append(problems, engine.Finding{Code: "email.spf.all",
				Severity:    SevWarn,
				Title:       "SPF does not end in \"all\"",
				Plain:       "The list of services allowed to send email for " + bare(domain) + " does not say what to do with mail from anyone else, so forged mail is not flagged. Whoever manages the domain should add that final instruction.",
				Explanation: "Without -all or ~all at the end, mail from servers the record does not list gets a neutral result, as if there were no SPF record for them. Add ~all, or -all once you are sure every sending service is listed.",
				Evidence:    map[string]any{"record": record, EvSources: append([]engine.Source{}, trail.chain...)},
			})
		}
	}
	return nodes, total, problems, policy
}

func orSelf(arg, domain string) string {
	if arg == "" {
		return bare(domain)
	}
	return arg
}

// follow fetches the record an include or redirect points at and hangs its
// terms under the node.
func (m *emailRun) follow(n *SPFNode, path []string, problems *[]engine.Finding, trail spfTrail) {
	// A failure rests on the records that led to the term, and on the
	// lookup of the name it points at when one was made.
	var looked []engine.Source
	fail := func(title, why string) {
		n.Problem = why
		*problems = append(*problems, engine.Finding{Code: "email.spf.term", Severity: SevError, Title: title, Explanation: why,
			Plain: "The list of services allowed to send email points at another list that is missing or broken, so genuine mail can fail checks. Whoever manages the domain should remove or correct that entry.",
			Evidence: map[string]any{"term": n.Term, "in_record_of": path[len(path)-1], "path": append(append([]string{}, path...), n.Domain),
				EvSources: append(append([]engine.Source{}, trail.chain...), looked...)}})
	}
	switch {
	case n.Domain == "":
		fail(fmt.Sprintf("SPF has %s with no domain", n.Kind), fmt.Sprintf("%q needs a domain name after it. Receivers stop with a permanent error here.", n.Term))
		return
	case strings.Contains(n.Domain, "%"):
		n.Meaning += " (the name is built from the message being checked, so it cannot be followed here)"
		return
	}
	for _, p := range path {
		if p == n.Domain {
			fail("SPF includes itself in a loop", fmt.Sprintf("Following the record leads back to %s (%s). Receivers stop with a permanent error, so SPF fails for all mail.",
				n.Domain, strings.Join(append(append([]string{}, path...), n.Domain), " → ")))
			return
		}
	}
	if _, err := engine.ParseTarget(n.Domain); err != nil {
		fail(fmt.Sprintf("SPF %s points at an invalid name", n.Kind), fmt.Sprintf("%q is not a valid domain name. Receivers stop with a permanent error here.", n.Domain))
		return
	}
	m.mu.Lock()
	m.fetches++
	over := m.fetches > maxSPFFetches || len(path) > 12
	m.mu.Unlock()
	if over {
		fail("SPF is too deeply nested to follow", fmt.Sprintf("dnsview stopped after %d included records. The record is far over the lookup limit.", maxSPFFetches))
		return
	}
	recs, q := m.spfRecords(canon(n.Domain))
	here := mailTXT("SPF record of "+n.Domain+" ("+n.Term+")", q, "v=spf1")
	looked = []engine.Source{here}
	switch {
	case !q.OK():
		n.Problem = "could not be looked up: " + q.Error
		*trail.all = append(*trail.all, here)
		f := lookupFailed("SPF record of "+n.Domain, q)
		f.Evidence[EvSources] = append(append([]engine.Source{}, trail.chain...), here)
		*problems = append(*problems, f)
	case len(recs) == 0:
		*trail.all = append(*trail.all, here)
		fail(fmt.Sprintf("SPF %s %s, which has no SPF record", map[string]string{"include": "includes", "redirect": "redirects to"}[n.Kind], n.Domain),
			fmt.Sprintf("%s publishes no SPF record (the lookup answered %s). An include or redirect that leads nowhere is a permanent error, so SPF fails for all mail. Remove it, or correct the name.", n.Domain, q.Rcode))
	case len(recs) > 1:
		*trail.all = append(*trail.all, here)
		fail(fmt.Sprintf("%s has %d SPF records", n.Domain, len(recs)), "An included domain with more than one SPF record is a permanent error for every record that includes it.")
	default:
		n.Record = recs[0]
		kids, total, probs, _ := m.walkSPF(recs[0], canon(n.Domain), append(append([]string{}, path...), n.Domain), trail.with(here))
		n.Children, n.Total = kids, total
		*problems = append(*problems, probs...)
	}
}

// spfText draws the tree as indented lines, for the terminal and for copying.
func spfText(nodes []*SPFNode, indent string) []string {
	var out []string
	for _, n := range nodes {
		line := indent + n.Term
		switch {
		case n.Ignored:
			line += "   (ignored)"
		case n.Total > n.Lookups:
			line += fmt.Sprintf("   [%s, %d with what it includes]", plural(n.Lookups, "lookup", "lookups"), n.Total)
		case n.Lookups > 0:
			line += fmt.Sprintf("   [%s]", plural(n.Lookups, "lookup", "lookups"))
		}
		if n.Problem != "" {
			line += "   ! problem"
		}
		out = append(out, line)
		out = append(out, spfText(n.Children, indent+"    ")...)
	}
	return out
}

func (m *emailRun) dkim(domain string, selectors []string, typed bool) []engine.Finding {
	type result struct {
		records []string
		q       engine.Query
	}
	results := make([]result, len(selectors))
	var wg sync.WaitGroup
	for i, s := range selectors {
		wg.Add(1)
		go func() {
			defer wg.Done()
			all, q := m.txt(s+"._domainkey."+domain, TagDKIM)
			var recs []string
			for _, r := range all {
				if t := tags(r); t["p"] != "" || strings.Contains(strings.ToLower(r), "v=dkim1") || hasKey(t, "p") {
					recs = append(recs, r)
				}
			}
			results[i] = result{recs, q}
		}()
	}
	wg.Wait()

	var out []engine.Finding
	var found, missing []string
	rows := []map[string]any{}
	var tried []engine.Source
	for i, s := range selectors {
		r := results[i]
		row := map[string]any{"selector": s, "name": s + "._domainkey." + bare(domain)}
		one := []engine.Source{srcFor("Selector "+s, r.q)}
		tried = append(tried, one...)
		switch {
		case !r.q.OK():
			row["status"], row["why"] = "failed", r.q.Error
		case len(r.records) == 0:
			row["status"] = "none"
			missing = append(missing, s)
		default:
			t := tags(r.records[0])
			kind, bits, err := dkimKey(t)
			row["status"], row["record"] = "found", r.records[0]
			found = append(found, s)
			switch {
			case t["p"] == "":
				row["key"] = "revoked"
				out = append(out, engine.Finding{Code: "email.dkim.selector", Severity: SevWarn, Title: fmt.Sprintf("The DKIM key for selector %s is revoked", s),
					Plain:       fmt.Sprintf("One of the keys used to sign the domain's email (named %s) has been withdrawn. That is the normal way to retire a key and only matters if mail is still signed with it.", s),
					Explanation: "The record exists with an empty key (p=), which tells receivers that signatures made with this selector are no longer valid. That is the right way to retire a key; it is a problem only if mail is still being signed with it.",
					Evidence:    map[string]any{"selector": s, "record": r.records[0], EvSources: one}})
			case err != nil:
				row["key"] = "unreadable"
				out = append(out, engine.Finding{Code: "email.dkim.selector", Severity: SevError, Title: fmt.Sprintf("The DKIM key for selector %s cannot be read", s),
					Plain:       fmt.Sprintf("One of the keys used to sign the domain's email (named %s) is damaged, so mail signed with it fails checks. It needs publishing again, copied exactly from the mail service.", s),
					Explanation: "The p= value is not a valid public key, so receivers cannot check signatures made with this selector and DKIM fails. It is usually a copy-and-paste error: a missing piece, or quote marks inside the value.",
					Evidence:    map[string]any{"selector": s, "record": r.records[0], "error": err.Error(), EvSources: one}})
			default:
				row["key"] = fmt.Sprintf("%s %d bits", kind, bits)
				if kind == "RSA" && bits < 1024 {
					out = append(out, engine.Finding{Code: "email.dkim.selector", Severity: SevError, Title: fmt.Sprintf("The DKIM key for selector %s is too short (%d bits)", s, bits),
						Plain:       fmt.Sprintf("One of the keys used to sign the domain's email (named %s) is too weak to be trusted, so large mail providers ignore it. Replace it with a stronger key from the mail service.", s),
						Explanation: "RSA keys under 1024 bits can be broken and large receivers ignore signatures made with them. Publish a 2048-bit key.",
						Evidence: map[string]any{"selector": s, "bits": bits, EvSources: append(append([]engine.Source{}, one...),
							srcNote("Key size", "Size of the public key in p=", "Decoded by dnsview from the record above (no lookup)", fmt.Sprintf("%s, %d bits", kind, bits)))}})
				} else if kind == "RSA" && bits < 2048 {
					out = append(out, engine.Finding{Code: "email.dkim.selector", Severity: SevInfo, Title: fmt.Sprintf("The DKIM key for selector %s is %d bits", s, bits),
						Plain:       fmt.Sprintf("One of the keys used to sign the domain's email (named %s) works but is smaller than now recommended. Consider a stronger key when convenient.", s),
						Explanation: "It still works, but 2048 bits is now the recommended size for RSA keys.",
						Evidence: map[string]any{"selector": s, "bits": bits, EvSources: append(append([]engine.Source{}, one...),
							srcNote("Key size", "Size of the public key in p=", "Decoded by dnsview from the record above (no lookup)", fmt.Sprintf("%s, %d bits", kind, bits)))}})
				}
			}
		}
		rows = append(rows, row)
	}
	ev := map[string]any{"selectors": rows, "tried": selectors, EvSources: tried}
	var head engine.Finding
	switch {
	case len(found) > 0:
		head = engine.Finding{Severity: SevOK, Title: fmt.Sprintf("DKIM key found for %s %s", map[bool]string{true: "selector", false: "selectors"}[len(found) == 1], join(found)),
			Explanation: "A DKIM record lets receivers check that a message was signed by the domain and not changed on the way.",
			Plain:       fmt.Sprintf("Email from %s can be signed, so receivers can check a message really came from the domain and was not altered (DKIM).", bare(domain))}
		if !typed {
			head.Explanation += " dnsview tried the common selector names; a mail service using another name is not shown unless you enter its selector."
		} else if len(missing) > 0 {
			head.Explanation += " No record was found for " + join(missing) + "."
		}
	case typed:
		head = engine.Finding{Severity: SevWarn, Title: fmt.Sprintf("No DKIM key found for %s %s", map[bool]string{true: "selector", false: "selectors"}[len(selectors) == 1], join(selectors)),
			Explanation: "Nothing is published at that selector, so signatures naming it cannot be checked and DKIM fails for them. Check the selector against the s= value in the DKIM-Signature header of a message the domain sent.",
			Plain:       "No signing key was found under the name you entered, so email signed with that name cannot be verified. Check the name against a message the domain has sent."}
	default:
		head = engine.Finding{Severity: SevInfo, Title: "No DKIM key found at the common selectors",
			Explanation: "DKIM keys cannot be listed, only fetched by selector name, and none of the usual names has one. The domain may sign with another selector: find it in the s= value of the DKIM-Signature header of a message it sent, and enter it in the selector field.",
			Plain:       "No email signing key was found under the usual names. The domain may still sign its mail under a name this check did not try, so this is not proof that signing is missing."}
	}
	head.Evidence = ev
	return append([]engine.Finding{head}, out...)
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

// dkimKey reads the public key from a DKIM record's tags.
func dkimKey(t map[string]string) (kind string, bits int, err error) {
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(t["p"]), ""))
	if err != nil {
		return "", 0, fmt.Errorf("the key is not valid base64")
	}
	if strings.EqualFold(t["k"], "ed25519") {
		if len(raw) != 32 {
			return "", 0, fmt.Errorf("an Ed25519 key must be 32 bytes, this is %d", len(raw))
		}
		return "Ed25519", 256, nil
	}
	pub, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		if k, err1 := x509.ParsePKCS1PublicKey(raw); err1 == nil {
			return "RSA", k.N.BitLen(), nil
		}
		return "", 0, fmt.Errorf("the key is not a public key in the expected format")
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), nil
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize, nil
	}
	return "", 0, fmt.Errorf("the key is of a type DKIM does not use")
}

// dmarc finds the DMARC record for a domain, looking at parent domains when
// the domain has none of its own, and explains the policy. It also returns
// the policy in force ("none", "quarantine", "reject" or "").
func (m *emailRun) dmarc(domain string) ([]engine.Finding, string) {
	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	var tried []string
	// asked is every lookup made on the way to the record, or to finding
	// there is none.
	var asked []engine.Source
	for i := 0; i < len(labels)-1 && i < 5; i++ {
		at := strings.Join(labels[i:], ".")
		tried = append(tried, "_dmarc."+at)
		all, q := m.txt("_dmarc."+at+".", TagDMARC)
		asked = append(asked, mailTXT("", q, "v=DMARC1"))
		if !q.OK() {
			f := lookupFailed("DMARC record", q)
			f.Evidence[EvSources] = asked
			return []engine.Finding{f}, ""
		}
		recs := withPrefix(all, "v=DMARC1")
		if len(recs) == 0 {
			continue
		}
		if len(recs) > 1 {
			return []engine.Finding{{Severity: SevError, Title: fmt.Sprintf("%s has %d DMARC records", at, len(recs)),
				Plain:       fmt.Sprintf("%s publishes %d forged-mail policies and only one is permitted, so mail systems ignore them all. Remove the extras.", at, len(recs)),
				Explanation: "A domain may have only one. With more than one, receivers ignore them all and apply no DMARC policy.",
				Evidence:    map[string]any{"records": recs, EvSources: asked}}}, ""
		}
		return dmarcFindings(recs[0], bare(domain), at, i > 0, asked)
	}
	return []engine.Finding{{
		Severity:    SevWarn,
		Title:       bare(domain) + " has no DMARC record",
		Plain:       bare(domain) + " has no policy telling mail systems what to do with email that pretends to come from it (DMARC), so forged mail may be delivered. Ask whoever manages the domain to add one.",
		Explanation: "DMARC tells receivers what to do with mail that fails SPF and DKIM, and where to send reports. Without it, forged mail using this domain is judged by each receiver's own rules, and the large mailbox providers now expect bulk senders to have one. Start with \"v=DMARC1; p=none; rua=mailto:…\" to collect reports.",
		Evidence:    map[string]any{"looked_at": tried, EvSources: asked},
	}}, ""
}

func dmarcFindings(record, domain, at string, inherited bool, asked []engine.Source) ([]engine.Finding, string) {
	t := tags(record)
	ev := map[string]any{"record": record, "found_at": "_dmarc." + at, "tags": t, EvSources: asked}
	policy := strings.ToLower(t["p"])
	if inherited && t["sp"] != "" {
		policy = strings.ToLower(t["sp"])
	}
	where := ""
	if inherited {
		where = fmt.Sprintf(" %s has no record of its own, so the one at %s applies.", domain, at)
	}
	var out []engine.Finding
	var head engine.Finding
	switch policy {
	case "reject":
		head = engine.Finding{Severity: SevOK, Title: "DMARC tells receivers to reject mail that fails",
			Explanation: "Mail that claims to be from this domain but passes neither SPF nor DKIM for it is refused. This is the strongest setting." + where,
			Plain:       "Email that pretends to come from " + domain + " is refused by mail systems. This is the strongest protection against forgery."}
	case "quarantine":
		head = engine.Finding{Severity: SevOK, Title: "DMARC tells receivers to quarantine mail that fails",
			Explanation: "Mail that claims to be from this domain but passes neither SPF nor DKIM for it goes to the spam folder." + where,
			Plain:       "Email that pretends to come from " + domain + " is sent to the spam folder. That is good protection; refusing it outright would be one step stronger."}
	case "none":
		head = engine.Finding{Severity: SevWarn, Title: "DMARC is in monitoring mode only (p=none)",
			Explanation: "Receivers deliver failing mail as usual and only send reports, so forged mail is not stopped. That is the right first step; once the reports show all real mail passing, move to quarantine and then reject." + where,
			Plain:       "Email that pretends to come from " + domain + " is reported but still delivered, so forgeries are not blocked. Once the reports show genuine mail passing, tighten the policy."}
	default:
		return []engine.Finding{{Severity: SevError, Title: "The DMARC record has no valid policy",
			Plain:       "The policy for email that pretends to come from " + domain + " is written incorrectly, so mail systems ignore it and forgeries are not blocked. It needs correcting.",
			Explanation: fmt.Sprintf("A DMARC record must have p=none, p=quarantine or p=reject; this one has p=%q. Receivers ignore a record they cannot read.", t["p"]) + where,
			Evidence:    ev}}, ""
	}
	if pct := t["pct"]; pct != "" && pct != "100" && policy != "none" {
		head.Explanation += fmt.Sprintf(" The policy applies to %s%% of failing mail (pct=%s); the rest is treated one step more gently.", pct, pct)
	}
	if !inherited && t["sp"] != "" && !strings.EqualFold(t["sp"], t["p"]) {
		head.Explanation += fmt.Sprintf(" Subdomains get a different policy: %s.", strings.ToLower(t["sp"]))
	}
	strict := func(k string) string {
		if strings.EqualFold(t[k], "s") {
			return "strict (the domains must match exactly)"
		}
		return "relaxed (a subdomain counts as a match)"
	}
	ev["alignment"] = map[string]string{"dkim": strict("adkim"), "spf": strict("aspf")}
	head.Evidence = ev
	out = append(out, head)
	if t["rua"] == "" {
		out = append(out, engine.Finding{Code: "email.dmarc.reporting", Severity: SevInfo, Title: "DMARC has no address for reports",
			Plain:       "Nobody receives the reports that show who is sending email as " + domain + ". Adding a reporting address would make problems and forgeries visible.",
			Explanation: "Without rua=, receivers send no summary reports, so there is no way to see who is sending mail as this domain or whether real mail is failing.",
			Evidence:    map[string]any{"record": record, EvSources: asked[len(asked)-1:]}})
	}
	return out, policy
}

func (m *emailRun) mtaSTS(domain string) []engine.Finding {
	all, q := m.txt("_mta-sts."+domain, TagMTASTS)
	if !q.OK() {
		return []engine.Finding{lookupFailed("MTA-STS record", q)}
	}
	recs := withPrefix(all, "v=STSv1")
	if len(recs) == 0 {
		return []engine.Finding{{Severity: SevInfo, Title: "No MTA-STS record",
			Plain:       "The domain does not insist that email sent to it travels encrypted. That is optional and most domains do not set it.",
			Explanation: "MTA-STS lets a domain require that mail sent to it travels over verified TLS. It is optional; without it, delivery falls back to unencrypted when TLS cannot be set up.",
			Evidence:    map[string]any{"name": "_mta-sts." + bare(domain), EvSources: srcs(q)}}}
	}
	return []engine.Finding{{Severity: SevOK, Title: "MTA-STS record is present",
		Plain:       "The domain asks that email sent to it travels encrypted, which protects messages on the way in.",
		Explanation: fmt.Sprintf("The record announces a policy with id %q. dnsview checks the DNS record only; the policy file itself, served over HTTPS at mta-sts.%s, is not fetched.", tags(recs[0])["id"], bare(domain)),
		Evidence:    map[string]any{"record": recs[0], EvSources: []engine.Source{mailTXT("", q, "v=STSv1")}}}}
}

func (m *emailRun) bimi(domain, dmarcPolicy string) []engine.Finding {
	all, q := m.txt("default._bimi."+domain, TagBIMI)
	if !q.OK() {
		return []engine.Finding{lookupFailed("BIMI record", q)}
	}
	recs := withPrefix(all, "v=BIMI1")
	if len(recs) == 0 {
		return []engine.Finding{{Severity: SevInfo, Title: "No BIMI record",
			Plain:       "The domain has not set a brand logo for mail apps to show beside its messages. That is optional.",
			Explanation: "BIMI lets mail apps show a brand logo beside messages that pass DMARC. It is optional.",
			Evidence:    map[string]any{"name": "default._bimi." + bare(domain), EvSources: srcs(q)}}}
	}
	t := tags(recs[0])
	f := engine.Finding{Severity: SevOK, Title: "BIMI record is present",
		Plain:       "The domain has set a brand logo for mail apps to show beside its messages.",
		Explanation: "The record names a logo for mail apps to show. dnsview checks the DNS record only; the logo and its certificate are not fetched.",
		Evidence:    map[string]any{"record": recs[0], "logo": t["l"], "certificate": t["a"], EvSources: []engine.Source{mailTXT("", q, "v=BIMI1")}}}
	if dmarcPolicy != "quarantine" && dmarcPolicy != "reject" {
		in := dmarcPolicy
		if in == "" {
			in = "none in force"
		}
		f.Evidence = withSources(f.Evidence, srcNote("DMARC policy", "DMARC policy of "+bare(domain), "The DMARC finding of this run (its lookups are listed there)", in))
		f.Severity = SevWarn
		f.Title = "BIMI record is present, but DMARC is not enforcing"
		f.Explanation = "Mail apps only show a BIMI logo for domains whose DMARC policy is quarantine or reject, so this record has no effect yet."
		f.Plain = "The domain has set a brand logo for its email, but mail apps will not show it until forged mail is blocked and not only reported."
	}
	return []engine.Finding{f}
}
