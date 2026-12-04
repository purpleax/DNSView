package checks

import (
	"context"
	"errors"
	"fmt"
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
		res.Findings = append(res.Findings, engine.Finding{Severity: SevError, Title: title, Explanation: expl,
			Evidence: map[string]any{"domain": domain, "requests": rec.Sent()}})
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
	res.Findings = append(res.Findings, engine.Finding{
		Severity:    sev,
		Title:       fmt.Sprintf("%s found in certificate logs for %s", capital(plural(len(rows), "name", "names")), domain),
		Explanation: expl,
		Evidence:    map[string]any{"rows": rows, "counts": counts, "entries": found.Entries, "wildcards": wild, "requests": rec.Sent()},
	})
	if len(dangling) > 0 {
		res.Findings = append(res.Findings, engine.Finding{
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%s to a target that does not exist", capital(plural(len(dangling), "alias points", "aliases point"))),
			Explanation: "Each of these is a CNAME whose target no longer exists. If the target is at a hosting service where anyone can claim the name, someone else could claim it and serve content under your domain (a subdomain takeover). Remove the record, or point it somewhere that exists.",
			Evidence:    map[string]any{"names": dangling},
		})
	}
	if len(gone) > 0 {
		res.Findings = append(res.Findings, engine.Finding{
			Severity:    SevInfo,
			Title:       fmt.Sprintf("%s no longer %s", capital(plural(len(gone), "name", "names")), map[bool]string{true: "resolves", false: "resolve"}[len(gone) == 1]),
			Explanation: "A certificate was once issued for each of these, but the DNS now says the name does not exist. That is normal for retired services; it is listed so you can confirm each was meant to go.",
			Evidence:    map[string]any{"names": gone},
		})
	}
	if len(wild) > 0 {
		res.Findings = append(res.Findings, engine.Finding{
			Severity:    SevInfo,
			Title:       fmt.Sprintf("%s in the logs", capital(plural(len(wild), "wildcard certificate name", "wildcard certificate names"))),
			Explanation: "A wildcard certificate covers every name one level below it, so hosts served under it never appear in the logs by name. Wildcards are listed, not looked up.",
			Evidence:    map[string]any{"names": wild},
		})
	}
	if len(rows) > MaxSubdomains {
		res.Findings = append(res.Findings, engine.Finding{
			Severity:    SevInfo,
			Title:       fmt.Sprintf("Only the first %d names were looked up", MaxSubdomains),
			Explanation: fmt.Sprintf("The logs hold %d names for this domain. dnsview looks up at most %d in one run, at no more than %d a second; the rest are listed without a result.", len(rows), MaxSubdomains, BulkRate),
			Evidence:    map[string]any{"found": len(rows), "looked_up": MaxSubdomains},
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
