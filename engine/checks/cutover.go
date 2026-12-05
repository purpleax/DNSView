package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// TagCutover marks the questions the cutover readiness check asks.
const TagCutover = "cutover"

// QuickTTL is the longest TTL, in seconds, that still lets a change be made
// and undone within a few minutes.
const QuickTTL = 300

// CutoverRequest asks whether a hostname is ready to be moved to a new CDN
// or host. Provider and Target are both optional: without them the checks
// that depend on the destination report what is published and leave the
// judgement to the reader.
type CutoverRequest struct {
	Name string `json:"name"`
	// Provider is the name of a service on the built-in list.
	Provider string `json:"provider"`
	// Target is the hostname the new provider says to point the name at.
	Target string `json:"target"`
}

// CutoverCheck is one line of the readiness checklist.
type CutoverCheck struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// State is a severity: ok, info, warn or error.
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// issuers lists the certificate authorities each service is known to get
// its customers' certificates from, as the domain a CAA record names. It is
// built in and was checked against the services' public documentation on
// 5 December 2026, so it can fall behind; findings that use it say so.
// Akamai's DigiCert entry and the Wix and Webflow entries could not be
// confirmed from a page that would load.
var issuers = map[string][]string{
	"Fastly":                  {"letsencrypt.org", "globalsign.com", "certainly.com"},
	"Cloudflare":              {"letsencrypt.org", "pki.goog", "ssl.com", "sectigo.com"},
	"Akamai":                  {"letsencrypt.org", "digicert.com"},
	"Amazon CloudFront":       {"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"},
	"Amazon Web Services":     {"amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"},
	"Azure Front Door or CDN": {"digicert.com"},
	"Bunny":                   {"letsencrypt.org"},
	"KeyCDN":                  {"letsencrypt.org"},
	"Vercel":                  {"letsencrypt.org"},
	"Netlify":                 {"letsencrypt.org"},
	"GitHub Pages":            {"letsencrypt.org"},
	"Shopify":                 {"letsencrypt.org", "pki.goog", "ssl.com"},
	"Squarespace":             {"letsencrypt.org"},
	"Wix":                     {"letsencrypt.org"},
	"Webflow":                 {"letsencrypt.org", "pki.goog"},
	"WordPress.com":           {"letsencrypt.org", "pki.goog"},
	"WP Engine":               {"letsencrypt.org", "pki.goog", "ssl.com"},
	"Heroku":                  {"letsencrypt.org"},
	"Render":                  {"letsencrypt.org", "pki.goog"},
	"Fly.io":                  {"letsencrypt.org"},
	"Firebase":                {"pki.goog", "letsencrypt.org"},
	"Google Cloud":            {"pki.goog", "letsencrypt.org"},
	"DigitalOcean":            {"letsencrypt.org", "pki.goog"},
}

// apexAlias says what each DNS host on the built-in list offers for the top
// of a zone, where a CNAME record is not allowed. Only, when set, names the
// services the feature can point at.
var apexAlias = map[string]struct {
	Offers bool
	How    string
	Only   []string
}{
	"Cloudflare":         {true, "flattens a CNAME placed at the top of a zone", nil},
	"NS1":                {true, "has ALIAS records", nil},
	"DNSimple":           {true, "has ALIAS records", nil},
	"DNS Made Easy":      {true, "has ANAME records", nil},
	"Constellix":         {true, "has ANAME records", nil},
	"Namecheap":          {true, "has ALIAS records", nil},
	"Porkbun":            {true, "has ALIAS records, which it also calls CNAME flattening", nil},
	"Gandi":              {true, "has ALIAS records", nil},
	"Name.com":           {true, "has ANAME records", nil},
	"UltraDNS":           {true, "has apex alias records", nil},
	"Oracle Cloud DNS":   {true, "has ALIAS records", nil},
	"easyDNS":            {true, "has ANAME records", nil},
	"Bunny DNS":          {true, "flattens a CNAME placed at the top of a zone", nil},
	"Vercel":             {true, "has ALIAS records", nil},
	"Google Cloud DNS":   {true, "has ALIAS records, which it lists as a preview and which cannot be used in a zone signed with DNSSEC", nil},
	"Hurricane Electric": {true, "has ALIAS records", nil},
	"Amazon Route 53":    {true, "has alias records, but only to Amazon's own services", []string{"Amazon CloudFront", "Amazon Web Services"}},
	"Azure DNS":          {true, "has alias records, but only to Azure's own services", []string{"Azure Front Door or CDN", "Microsoft Azure"}},
	"Akamai Edge DNS":    {true, "has an apex alias, but only to Akamai's own network", []string{"Akamai"}},
	"GoDaddy":            {false, "has no ALIAS or ANAME record", nil},
	"Network Solutions":  {false, "has no ALIAS or ANAME record", nil},
	"IONOS":              {false, "has no ALIAS or ANAME record", nil},
	"DigitalOcean":       {false, "has no ALIAS or ANAME record", nil},
	"Linode (Akamai)":    {false, "has no ALIAS or ANAME record", nil},
	"Hetzner":            {false, "has no ALIAS or ANAME record", nil},
	"OVHcloud":           {false, "has no ALIAS or ANAME record", nil},
	"deSEC":              {false, "has no ALIAS or ANAME record", nil},
}

// challengeHosts are the domains services hand out as the target of an
// _acme-challenge alias, where they differ from the names sites alias to.
var challengeHosts = []vendorRule{
	{Name: "Fastly", Marks: []string{"fastly-validations.com"}},
	{Name: "Akamai", Marks: []string{"validate-akdv.net"}},
	{Name: "Fly.io", Marks: []string{"flydns.net"}},
	{Name: "Google Cloud", Marks: []string{"authorize.certificatemanager.goog"}},
}

// challengeOwner names the service an _acme-challenge alias hands the
// proof of ownership to.
func challengeOwner(host string) *service {
	if svc := serviceByAlias(host); svc != nil {
		return svc
	}
	return serviceNamed(ruleBySuffix(challengeHosts, host))
}

// ServiceInfo is one entry of the built-in list, for a picker.
type ServiceInfo struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Services lists the CDNs and hosting services dnsview knows, in the order
// of the built-in list.
func Services() []ServiceInfo {
	out := make([]ServiceInfo, len(services))
	for i, s := range services {
		out[i] = ServiceInfo{s.Name, s.Kind}
	}
	return out
}

func serviceNamed(name string) *service {
	for i := range services {
		if strings.EqualFold(services[i].Name, strings.TrimSpace(name)) {
			return &services[i]
		}
	}
	return nil
}

func cutoverTarget(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", nil
	}
	t, err := engine.ParseTarget(target)
	if err != nil {
		return "", fmt.Errorf("the new target is not a valid hostname: %v", err)
	}
	if t.IsIP {
		return "", fmt.Errorf("enter the hostname the new provider gave you as the target, not an address")
	}
	return canon(t.Name), nil
}

// ValidateCutover checks the input; nothing is sent until it passes.
func ValidateCutover(req CutoverRequest) error {
	if _, err := subdomainTarget(req.Name); err != nil {
		return err
	}
	if strings.TrimSpace(req.Provider) != "" && serviceNamed(req.Provider) == nil {
		return fmt.Errorf("%q is not on dnsview's list of CDNs and hosting services; leave the provider empty and enter the target hostname", req.Provider)
	}
	_, err := cutoverTarget(req.Target)
	return err
}

const builtIn = "dnsview's built-in lists"

// Cutover checks whether a hostname is ready to be pointed at a new CDN or
// host: how fast a change takes effect, whether the name can hold an alias,
// whether its CAA records let the new provider get a certificate, and
// whether a certificate can be issued before the move. It changes nothing.
func Cutover(ctx context.Context, e *engine.Engine, req CutoverRequest, emit func(engine.Query)) (*engine.Result, error) {
	host, err := subdomainTarget(req.Name)
	if err != nil {
		return nil, err
	}
	target, err := cutoverTarget(req.Target)
	if err != nil {
		return nil, err
	}
	var provider *service
	if strings.TrimSpace(req.Provider) != "" {
		if provider = serviceNamed(req.Provider); provider == nil {
			return nil, ValidateCutover(req)
		}
	}
	system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "cutover", Target: host, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	r := &edgeRun{ctx: ctx, e: e, c: &collector{emit: emit}, system: system, zones: map[string][]nsHost{}}
	fqdn := canon(host)

	var list []CutoverCheck
	var body []engine.Finding
	add := func(key, label string, f engine.Finding) {
		list = append(list, CutoverCheck{Key: key, Label: label, State: f.Severity, Detail: f.Title})
		body = append(body, f)
	}

	// Where the name points now.
	now := r.sys(fqdn, dns.TypeA, TagCutover)
	nowSrc := []engine.Source{src(now)}
	steps, end, addrs, _ := follow(now.Answers, fqdn, "A", map[string]bool{fqdn: true})
	if now.OK() && len(addrs) == 0 && now.Rcode == "NOERROR" {
		six := r.sys(end, dns.TypeAAAA, TagCutover)
		nowSrc = append(nowSrc, src(six))
		_, _, addrs, _ = follow(six.Answers, end, "AAAA", map[string]bool{end: true})
	}
	var current *service
	for _, s := range steps {
		if svc := serviceByAlias(s.To); svc != nil {
			current = svc
		}
	}
	currentName := ""
	{
		f := engine.Finding{Severity: SevInfo, Evidence: map[string]any{"chain": steps}}
		switch {
		case !now.OK():
			f.Severity, f.Title = SevError, fmt.Sprintf("Could not look up %s", host)
			f.Explanation = "The system resolver did not answer: " + now.Error + "."
			f.Plain = fmt.Sprintf("This Mac could not find out where %s leads today, so the rest of this check may be incomplete. Try again in a moment.", host)
		case now.Rcode == "NXDOMAIN":
			f.Title = fmt.Sprintf("%s does not exist yet", host)
			f.Explanation = "There are no records at this name, so there is nothing to move: creating the record is the whole change, and visitors cannot have an old answer cached for longer than the zone's negative TTL."
			f.Plain = fmt.Sprintf("%s is not set up yet, so there is nothing to move: creating it is the whole change.", host)
		case len(addrs) == 0:
			f.Title = fmt.Sprintf("%s has no address today", host)
			f.Explanation = "The name exists but leads to no A or AAAA record, so nothing is being served from it now."
			f.Plain = fmt.Sprintf("%s exists but does not lead to any server today, so nothing is being served from it.", host)
		case current != nil:
			currentName = current.Name
			f.Title = fmt.Sprintf("%s is served through %s today", host, current.Name)
			f.Explanation = fmt.Sprintf("Its alias %s belongs to %s on dnsview's built-in list.", steps[len(steps)-1].To, current.Name)
			f.Plain = fmt.Sprintf("Today %s is delivered through %s.", host, current.Name)
			nowSrc = append(nowSrc, srcNote(current.Name, "Which service does the alias belong to?", builtIn, steps[len(steps)-1].To+" ends in a name "+current.Name+" gives its customers."))
		case len(steps) > 0:
			f.Title = fmt.Sprintf("%s is an alias of %s today", host, steps[len(steps)-1].To)
			f.Explanation = "That name is not one a CDN or hosting service on dnsview's built-in list gives its customers."
			f.Plain = fmt.Sprintf("Today %s is passed on to %s, which is not a service dnsview recognises.", host, bare(steps[len(steps)-1].To))
		default:
			f.Title = fmt.Sprintf("%s holds its own address records today", host)
			f.Explanation = "There is no alias in between. CDN & Hosting can say whose network the addresses are in."
			f.Plain = fmt.Sprintf("Today %s leads directly to its servers, with no other name in between.", host)
		}
		if provider != nil && current != nil && current.Name == provider.Name {
			f.Title = fmt.Sprintf("%s is already served through %s", host, provider.Name)
			f.Explanation += " That is the provider chosen as the destination, so the move looks done; the checks below still apply to a change of target."
			f.Plain = fmt.Sprintf("%s is already delivered through %s, the provider chosen as the destination, so the move looks done.", host, provider.Name)
		}
		f.Evidence[EvSources] = nowSrc
		add("now", "Where it points now", f)
	}

	// The destination.
	if target != "" {
		tq := r.sys(target, dns.TypeA, TagCutover)
		tSrc := []engine.Source{src(tq)}
		tSteps, tEnd, tAddrs, _ := follow(tq.Answers, target, "A", map[string]bool{target: true})
		if tq.OK() && len(tAddrs) == 0 && tq.Rcode == "NOERROR" {
			six := r.sys(tEnd, dns.TypeAAAA, TagCutover)
			tSrc = append(tSrc, src(six))
			_, _, tAddrs, _ = follow(six.Answers, tEnd, "AAAA", map[string]bool{tEnd: true})
		}
		owner := serviceByAlias(target)
		for _, s := range tSteps {
			if owner == nil {
				owner = serviceByAlias(s.To)
			}
		}
		f := engine.Finding{Severity: SevOK, Evidence: map[string]any{"target": bare(target)}}
		switch {
		case !tq.OK():
			f.Severity, f.Title = SevError, fmt.Sprintf("Could not look up the target %s", bare(target))
			f.Explanation = "The system resolver did not answer: " + tq.Error + "."
			f.Plain = fmt.Sprintf("This Mac could not check the new address %s. Try again before relying on it.", bare(target))
		case len(tAddrs) == 0:
			f.Severity, f.Title = SevError, fmt.Sprintf("The target %s does not lead to an address", bare(target))
			f.Explanation = fmt.Sprintf("The system resolver answered %s. Pointing %s at it now would take the site off the air: check the target is spelled as the provider gave it, and that the provider has finished setting it up.", noAnswer(tq), host)
			if tq.Rcode == "NOERROR" {
				f.Explanation = fmt.Sprintf("The name exists but has no A or AAAA record. Pointing %s at it now would take the site off the air: check that the provider has finished setting it up.", host)
			}
			f.Plain = fmt.Sprintf("The new address %s does not lead to any server. Moving %s to it now would take the site offline, so check it is spelled as the provider gave it and that the provider has finished setting it up.", bare(target), host)
		case provider != nil && owner != nil && owner.Name != provider.Name:
			f.Severity, f.Title = SevWarn, fmt.Sprintf("The target %s belongs to %s, not %s", bare(target), owner.Name, provider.Name)
			f.Explanation = fmt.Sprintf("The provider chosen is %s, but this target is a name %s gives its customers. One of the two is not what was meant; the checks below use %s.", provider.Name, owner.Name, provider.Name)
			f.Plain = fmt.Sprintf("The new address %s belongs to %s, but the provider chosen is %s. One of the two is not what was meant.", bare(target), owner.Name, provider.Name)
		default:
			f.Title = fmt.Sprintf("The target %s answers with %s", bare(target), plural(len(tAddrs), "address", "addresses"))
			f.Explanation = "The name the new provider gave exists and leads to an address, so pointing at it will not leave the site without an answer."
			f.Plain = fmt.Sprintf("The new address %s is live and answering, so moving to it will not leave the site unreachable.", bare(target))
			if owner != nil {
				f.Explanation += fmt.Sprintf(" It is a name %s gives its customers.", owner.Name)
			}
		}
		if owner != nil {
			tSrc = append(tSrc, srcNote(owner.Name, "Which service does the target belong to?", builtIn, bare(target)+" ends in a name "+owner.Name+" gives its customers."))
			if provider == nil {
				provider = owner
			}
		}
		f.Evidence[EvSources] = tSrc
		add("target", "The new target", f)
	}
	dest := "the new provider"
	if provider != nil {
		dest = provider.Name
	}

	// The zone, its nameservers and the record as they publish it.
	d := walkDelegation(ctx, e, r.c, fqdn, dns.TypeA)
	last := d.last()
	zone, apex := "", false
	var dnsNames []string
	ttl := int64(-1)
	if last.Kind == hopFailed {
		add("ttl", "How fast a change takes effect", engine.Finding{Severity: SevError,
			Title:       fmt.Sprintf("Could not find the nameservers of %s", host),
			Explanation: capital(last.Why) + ". Without them the TTL the zone publishes and the kind of name this is cannot be read.",
			Plain:       fmt.Sprintf("The servers that hold the records of %s could not be found, so how quickly a change takes effect could not be worked out.", host),
			Evidence:    map[string]any{EvSources: walkSources(d, r.c.qs)}})
	} else {
		zone = last.Zone
		apex = zone == fqdn
		dnsNames, _ = dnsHostsOf(hostNames(last.Servers))
		auth := func(name string, t uint16) engine.Query {
			var q engine.Query
			for i := range last.Servers {
				if i == maxTries {
					break
				}
				addr, err := last.Servers[i].addr(ctx, e)
				if err != nil {
					continue
				}
				q = e.Exchange(ctx, engine.Request{Name: name, Type: t, NoRecursion: true, Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
				q.Resolver, q.Tags = last.Servers[i].Host, []string{TagCutover}
				r.c.add(q)
				if q.OK() {
					return q
				}
			}
			if q.Question == "" {
				q = failedQuery("Nameservers of "+bare(zone), bare(name)+" "+engine.TypeName(t), "no nameserver has an address", TagCutover)
				r.c.add(q)
			}
			return q
		}
		own := func(q engine.Query, types ...string) []engine.Record {
			var out []engine.Record
			for _, rec := range q.Answers {
				for _, t := range types {
					if rec.Type == t && canon(rec.Name) == fqdn {
						out = append(out, rec)
					}
				}
			}
			return out
		}

		// TTL.
		aq := auth(fqdn, dns.TypeA)
		recs := own(aq, "CNAME", "A")
		var sixq *engine.Query
		if aq.OK() && len(recs) == 0 && aq.Rcode == "NOERROR" {
			q := auth(fqdn, dns.TypeAAAA)
			sixq = &q
			recs = own(q, "AAAA")
		}
		isAlias := len(recs) > 0 && recs[0].Type == "CNAME"
		ttlSrc := []engine.Source{srcHop("", aq)}
		if sixq != nil {
			ttlSrc = append(ttlSrc, srcHop("", *sixq))
		}
		f := engine.Finding{Severity: SevOK}
		switch {
		case !aq.OK():
			f.Severity, f.Title = SevError, fmt.Sprintf("The nameservers of %s did not answer", bare(zone))
			f.Explanation = capital(aq.Error) + ". The TTL the zone publishes could not be read."
			f.Plain = fmt.Sprintf("The servers that hold the records of %s did not answer, so how quickly a change takes effect could not be worked out.", bare(zone))
		case len(recs) == 0:
			neg := int64(-1)
			for _, rec := range aq.Authority {
				if rec.Type == "SOA" {
					neg = int64(rec.TTL)
					if fs := strings.Fields(rec.Data); len(fs) == 7 {
						var min int64
						if _, err := fmt.Sscan(fs[6], &min); err == nil && min < neg {
							neg = min
						}
					}
				}
			}
			f.Severity = SevInfo
			f.Title = fmt.Sprintf("%s has no address record at its own nameservers", host)
			f.Explanation = "There is no old answer for resolvers to hold on to."
			f.Plain = fmt.Sprintf("%s does not lead anywhere today, so there is no old setting for the internet to hold on to.", host)
			if neg >= 0 {
				ttl = neg
				f.Title = fmt.Sprintf("A new record at %s is seen within %s", host, span(neg))
				f.Explanation = fmt.Sprintf("The name has no address record today. Resolvers that have already asked remember that for up to %s (the zone's negative TTL, from its SOA record), then pick up the new record.", span(neg))
				f.Plain = fmt.Sprintf("%s does not lead anywhere today. Once it is set up, everyone sees it within %s.", host, span(neg))
			}
		default:
			ttl = int64(recs[0].TTL)
			for _, rec := range recs {
				if int64(rec.TTL) > ttl {
					ttl = int64(rec.TTL)
				}
			}
			what := "address records are"
			if isAlias {
				what = "alias (CNAME) record is"
			}
			if ttl <= QuickTTL {
				f.Title = fmt.Sprintf("A change to %s reaches everyone within %s", host, span(ttl))
				f.Explanation = fmt.Sprintf("Its %s published with a TTL of %d seconds, so resolvers drop the old answer within %s. A cutover, or a rollback, takes effect that fast.", what, ttl, span(ttl))
				f.Plain = fmt.Sprintf("A change to %s reaches every visitor within %s, and so does undoing it.", host, span(ttl))
			} else {
				f.Severity = SevWarn
				f.Title = fmt.Sprintf("A change to %s takes up to %s to reach everyone", host, span(ttl))
				f.Explanation = fmt.Sprintf("Its %s published with a TTL of %d seconds. After the cutover some visitors keep going to the old host for up to %s, and a rollback takes just as long. Lower the TTL to %d seconds or less, wait %s for the old TTL to run out, then cut over.", what, ttl, span(ttl), QuickTTL, span(ttl))
				f.Plain = fmt.Sprintf("A change to %s takes up to %s to reach every visitor, and undoing it takes as long. Shorten that waiting time to %s or less, wait %s, then make the move.", host, span(ttl), span(QuickTTL), span(ttl))
			}
		}
		f.Evidence = map[string]any{"ttl_s": ttl, "quick_ttl_s": QuickTTL, "zone": bare(zone), EvSources: ttlSrc}
		add("ttl", "How fast a change takes effect", f)

		// Can the name hold an alias?
		var referral []engine.Source
		// The level above settled on this zone with a referral naming
		// its nameservers.
		if n := len(d.hops); n >= 2 {
			if i := d.hops[n-2].Query; i >= 0 && i < len(r.c.qs) {
				referral = append(referral, srcHop("Nameservers of "+zoneLabel(zone), r.c.qs[i]))
			}
		}
		if apex {
			f := engine.Finding{Severity: SevInfo, Evidence: map[string]any{"apex": true, "zone": bare(zone), "dns_hosts": dnsNames}}
			f.Title = fmt.Sprintf("%s is the top of its zone, so it cannot be a CNAME", host)
			base := "The DNS rules do not allow a CNAME beside the NS and SOA records every zone has at its top. To follow a provider's hostname, the DNS host must offer an ALIAS or ANAME record (or flatten a CNAME); the other way is A and AAAA records holding fixed addresses the provider gives out for this purpose."
			note := []string{}
			switch {
			case len(dnsNames) == 0:
				f.Explanation = base + " dnsview does not recognise the company running this zone's nameservers, so check what it offers."
				f.Plain = fmt.Sprintf("%s is the top of the domain, which cannot be pointed at a provider's hostname in the ordinary way. dnsview does not recognise the company that keeps its records, so ask them what they offer for this.", host)
				note = append(note, "The nameservers are not on the list of DNS hosts.")
			default:
				var good, limited, bad, unknown []string
				for _, n := range dnsNames {
					a, ok := apexAlias[n]
					note = append(note, n+": "+map[bool]string{true: a.How, false: "not known"}[ok])
					switch {
					case !ok:
						unknown = append(unknown, n)
					case !a.Offers:
						bad = append(bad, n+" "+a.How)
					case a.Only == nil:
						good = append(good, n+" "+a.How)
					default:
						fits := false
						for _, o := range a.Only {
							if provider != nil && o == provider.Name {
								fits = true
							}
						}
						if fits {
							good = append(good, n+" "+a.How+", which include "+provider.Name)
						} else {
							limited = append(limited, n+" "+a.How)
						}
					}
				}
				switch {
				case len(bad)+len(limited) > 0:
					f.Severity = SevWarn
					f.Title = fmt.Sprintf("%s is the top of its zone, and its DNS host cannot alias it to %s", host, dest)
					f.Explanation = base + " To dnsview's knowledge, " + join(append(append(bad, limited...), good...)) + ". Ask " + dest + " for fixed addresses to put in A and AAAA records, or move the zone to a DNS host that can alias its top."
					f.Plain = fmt.Sprintf("%s is the top of the domain, and the company that keeps its records cannot point it at %s by hostname. Ask %s for fixed addresses to use, or keep the records with a company that can.", host, dest, dest)
				case len(good) > 0 && len(unknown) == 0:
					f.Severity = SevOK
					f.Title = fmt.Sprintf("%s is the top of its zone, and its DNS host can alias it", host)
					f.Explanation = base + " To dnsview's knowledge, " + join(good) + ", so it can follow the new provider's hostname."
					f.Plain = fmt.Sprintf("%s is the top of the domain, and the company that keeps its records has a way to point it at the new provider's hostname.", host)
				default:
					f.Explanation = base + " dnsview does not know what " + join(unknown) + " offers for this; check with the DNS host."
					f.Plain = fmt.Sprintf("%s is the top of the domain, which cannot be pointed at a provider's hostname in the ordinary way. Check with %s what it offers for this.", host, join(unknown))
				}
			}
			f.Evidence[EvSources] = append(referral, srcNote("", "What does the DNS host offer for the top of a zone?", builtIn, note...))
			add("alias", "Can it be pointed at a hostname", f)
		} else {
			f := engine.Finding{Severity: SevOK, Evidence: map[string]any{"apex": false, "zone": bare(zone), "dns_hosts": dnsNames}}
			srcsHere := []engine.Source{srcHop("", aq)}
			var beside []string
			if !isAlias {
				for _, t := range []uint16{dns.TypeMX, dns.TypeTXT} {
					q := auth(fqdn, t)
					srcsHere = append(srcsHere, srcHop("", q))
					if n := len(own(q, engine.TypeName(t))); n > 0 {
						beside = append(beside, plural(n, engine.TypeName(t)+" record", engine.TypeName(t)+" records"))
					}
				}
			}
			switch {
			case len(beside) > 0:
				f.Severity = SevWarn
				f.Title = fmt.Sprintf("%s has %s that a CNAME would displace", host, join(beside))
				f.Explanation = fmt.Sprintf("A CNAME must be the only record at its name. %s sits below the top of the zone %s, so it may hold one, but these records are at the same name today and would have to be removed or moved first. Otherwise use A and AAAA records with addresses from %s.", host, zoneLabel(zone), dest)
				f.Plain = fmt.Sprintf("%s has other settings on it, for mail or for proving ownership, that would have to be moved or removed before it can be pointed at the new provider's hostname. Otherwise ask %s for fixed addresses to use.", host, dest)
			case isAlias:
				f.Title = fmt.Sprintf("%s is already a CNAME, so the move is a change of its target", host)
				f.Explanation = fmt.Sprintf("It sits below the top of the zone %s and holds a single alias record. Pointing it at the new provider means editing that one record.", zoneLabel(zone))
				f.Plain = fmt.Sprintf("%s already points at another hostname, so the move is a single edit to where it points.", host)
			default:
				f.Title = fmt.Sprintf("%s can be made a CNAME", host)
				f.Explanation = fmt.Sprintf("It sits below the top of the zone %s and has no MX or TXT record of its own, so its address records can be replaced by an alias to the new provider's hostname.", zoneLabel(zone))
				f.Plain = fmt.Sprintf("%s can be pointed at the new provider's hostname; nothing else on it is in the way.", host)
			}
			f.Evidence[EvSources] = srcsHere
			add("alias", "Can it be pointed at a hostname", f)
		}
	}

	// CAA: the closest set at or above the name decides who may issue.
	{
		var asked []engine.Source
		var set []engine.Record
		at := ""
		failed := ""
		for name := fqdn; name != "."; name = parent(name) {
			q := r.sys(name, dns.TypeCAA, TagCutover)
			asked = append(asked, src(q))
			if !q.OK() {
				failed = q.Error
				break
			}
			for _, rec := range q.Answers {
				if rec.Type == "CAA" {
					set = append(set, rec)
				}
			}
			if len(set) > 0 {
				at = name
				break
			}
		}
		var allowed []string
		restricted := false
		for _, rec := range set {
			fs := strings.Fields(rec.Data)
			if len(fs) < 3 || !strings.EqualFold(fs[1], "issue") {
				continue
			}
			restricted = true
			v := strings.Trim(strings.Join(fs[2:], " "), `"`)
			if i := strings.Index(v, ";"); i >= 0 {
				v = v[:i]
			}
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
				allowed = append(allowed, v)
			}
		}
		sort.Strings(allowed)
		f := engine.Finding{Severity: SevOK, Evidence: map[string]any{"caa_at": bare(at), "allowed": allowed}}
		var uses []string
		if provider != nil {
			uses = issuers[provider.Name]
		}
		switch {
		case failed != "":
			f.Severity, f.Title = SevWarn, "The CAA records could not be read"
			f.Explanation = "The system resolver did not answer: " + failed + ". A certificate authority that cannot read them must refuse to issue, so this needs to work before the cutover."
			f.Plain = "The list of who may issue security certificates for this name could not be read. It has to be readable before the move, or the new provider will not be able to get a certificate."
		case len(set) == 0:
			f.Title = "No CAA records: any certificate authority may issue"
			f.Explanation = fmt.Sprintf("Neither %s nor any name above it publishes a CAA record, so nothing stops %s getting a certificate for it.", host, dest)
			f.Plain = fmt.Sprintf("The domain does not limit who may issue its security certificates, so %s can get one for %s.", dest, host)
		case !restricted:
			f.Title = "The CAA records do not limit who may issue"
			f.Explanation = fmt.Sprintf("%s publishes CAA records, but none is an \"issue\" record, so any certificate authority may issue an ordinary certificate for %s.", bare(at), host)
			f.Plain = fmt.Sprintf("The domain's rules do not limit who may issue an ordinary security certificate, so %s can get one for %s.", dest, host)
		case len(uses) > 0:
			var ok, missing []string
			for _, u := range uses {
				hit := false
				for _, a := range allowed {
					if a == u {
						hit = true
					}
				}
				if hit {
					ok = append(ok, u)
				} else {
					missing = append(missing, u)
				}
			}
			if len(ok) > 0 {
				f.Title = fmt.Sprintf("The CAA records allow %s, which %s uses", join(ok), provider.Name)
				f.Explanation = fmt.Sprintf("The CAA records at %s name the certificate authorities that may issue for %s.", bare(at), host)
				f.Plain = fmt.Sprintf("The domain limits who may issue its security certificates, and the list includes %s, which %s uses. %s can get a certificate.", join(ok), provider.Name, provider.Name)
				if len(missing) > 0 {
					f.Explanation += fmt.Sprintf(" %s can also issue through %s, which the records do not allow; that matters only if it picks one of those.", provider.Name, join(missing))
				}
			} else {
				f.Severity = SevError
				f.Title = fmt.Sprintf("The CAA records would stop %s getting a certificate", provider.Name)
				f.Explanation = fmt.Sprintf("The CAA records at %s allow only %s. %s issues through %s, none of which is on that list, so its certificate request would be refused. Add a CAA record at %s allowing one of them before the cutover.", bare(at), orNone(allowed), provider.Name, join(uses), bare(at))
				f.Plain = fmt.Sprintf("The domain allows only %s to issue its security certificates, and %s uses none of them. Add one of the issuers %s uses (%s) to the allowed list before the move, or the site will have no valid certificate.", orNone(allowed), provider.Name, provider.Name, join(uses))
			}
			f.Explanation += " The list of authorities each provider uses is built into dnsview and can fall behind; confirm it with the provider."
			asked = append(asked, srcNote(provider.Name, "Which certificate authorities does it use?", builtIn, uses...))
		default:
			f.Severity = SevInfo
			f.Title = fmt.Sprintf("Only %s may issue certificates for %s", orNone(allowed), host)
			f.Explanation = fmt.Sprintf("The CAA records at %s limit who may issue. Check that %s uses one of these authorities; if not, add a CAA record for the one it uses before the cutover.", bare(at), dest)
			f.Plain = fmt.Sprintf("The domain allows only %s to issue its security certificates. Check that %s uses one of them; if not, add the one it uses before the move.", orNone(allowed), dest)
			if provider != nil {
				f.Explanation += fmt.Sprintf(" dnsview does not know which authorities %s uses.", provider.Name)
			} else {
				f.Explanation += " Pick the provider, or enter its target, and dnsview compares them for the providers it knows."
			}
		}
		f.Evidence[EvSources] = asked
		add("caa", "Can the new provider get a certificate", f)
	}

	// The ACME challenge name, where a certificate is proved ahead of time.
	{
		name := "_acme-challenge." + fqdn
		cq := r.sys(name, dns.TypeCNAME, TagCutover)
		asked := []engine.Source{src(cq)}
		to := ""
		for _, rec := range cq.Answers {
			if rec.Type == "CNAME" && canon(rec.Name) == name {
				to = bare(rec.Data)
			}
		}
		f := engine.Finding{Severity: SevInfo, Evidence: map[string]any{"name": bare(name), "cname": to}}
		switch {
		case !cq.OK():
			f.Severity, f.Title = SevWarn, fmt.Sprintf("Could not look up %s", bare(name))
			f.Explanation = "The system resolver did not answer: " + cq.Error + "."
			f.Plain = "This Mac could not check whether a security certificate can be issued ahead of the move. Try again in a moment."
		case to != "":
			owner := challengeOwner(to)
			if owner != nil {
				asked = append(asked, srcNote(owner.Name, "Which service does the alias belong to?", builtIn, to+" ends in a name "+owner.Name+" gives its customers."))
			}
			switch {
			case owner != nil && provider != nil && owner.Name == provider.Name:
				f.Severity = SevOK
				f.Title = fmt.Sprintf("%s can issue a certificate before the cutover", provider.Name)
				f.Explanation = fmt.Sprintf("%s is an alias of %s, a name that belongs to %s. That hands the proof of ownership to %s, so it can get and renew the certificate while visitors still go to the old host.", bare(name), to, provider.Name, provider.Name)
				f.Plain = fmt.Sprintf("%s is set up to get the security certificate before the move, so visitors will not see a warning when it happens.", provider.Name)
			case owner != nil && provider != nil:
				f.Severity = SevWarn
				f.Title = fmt.Sprintf("The certificate challenge is handed to %s, not %s", owner.Name, provider.Name)
				f.Explanation = fmt.Sprintf("%s is an alias of %s, which belongs to %s. It is probably left from the current setup. %s will give its own record to put here; until it is replaced, %s cannot prove ownership through DNS ahead of the cutover.", bare(name), to, owner.Name, provider.Name, provider.Name)
				f.Plain = fmt.Sprintf("The setting that lets a provider get the security certificate ahead of time still belongs to %s, not %s. Replace it with the one %s gives you, so the certificate is ready before the move.", owner.Name, provider.Name, provider.Name)
			case owner != nil:
				f.Title = fmt.Sprintf("The certificate challenge is handed to %s", owner.Name)
				f.Explanation = fmt.Sprintf("%s is an alias of %s, which belongs to %s. If that is the new provider it can issue a certificate before the cutover; if it is the current one, the record will need replacing.", bare(name), to, owner.Name)
				f.Plain = fmt.Sprintf("The setting that lets a provider get the security certificate ahead of time belongs to %s. If that is the new provider, the certificate can be ready before the move; if it is the present one, it needs replacing.", owner.Name)
			default:
				f.Title = fmt.Sprintf("The certificate challenge is handed to %s", to)
				f.Explanation = fmt.Sprintf("%s is an alias of %s, which is not a name on dnsview's built-in list. Whoever runs that name can prove ownership of %s to a certificate authority; check it is the value %s gave.", bare(name), to, host, dest)
				f.Plain = fmt.Sprintf("The setting that lets a provider get the security certificate ahead of time points at %s, which dnsview does not recognise. Check it is the value %s gave.", to, dest)
			}
		case cq.Rcode == "NXDOMAIN" || cq.Rcode == "NOERROR":
			tq := r.sys(name, dns.TypeTXT, TagCutover)
			asked = append(asked, src(tq))
			n := 0
			for _, rec := range tq.Answers {
				if rec.Type == "TXT" {
					n++
				}
			}
			if n > 0 {
				f.Title = fmt.Sprintf("%s holds %s", bare(name), plural(n, "challenge value", "challenge values"))
				f.Explanation = fmt.Sprintf("A TXT record here answers one certificate request. dnsview cannot tell whose request it was; if %s asked for it, the certificate can be issued before the cutover. It does not cover renewals, which need a new value each time.", dest)
				f.Plain = fmt.Sprintf("A one-off proof for a security certificate is in place. If %s asked for it, the certificate can be issued before the move; it will not cover renewals.", dest)
				f.Evidence["txt"] = n
			} else {
				f.Title = "Nothing is set up to issue a certificate before the cutover"
				f.Explanation = fmt.Sprintf("There is no record at %s. Most providers give a CNAME or TXT record to put there, which lets them get the certificate while visitors still go to the old host. Without it the certificate can only be issued once the name points at %s, so the first visitors may get certificate errors. Skip this if the certificate is being uploaded by hand.", bare(name), dest)
				f.Plain = fmt.Sprintf("Nothing is set up for %s to get the security certificate before the move, so the first visitors afterwards may see a warning. Ask %s for the setting to add, unless the certificate is being uploaded by hand.", dest, dest)
			}
		default:
			f.Severity, f.Title = SevWarn, fmt.Sprintf("Could not look up %s", bare(name))
			f.Explanation = "The system resolver answered " + cq.Rcode + "."
			f.Plain = "The check of whether a security certificate can be issued ahead of the move failed. Try again in a moment."
		}
		f.Evidence[EvSources] = asked
		add("acme", "Certificate before the move", f)
	}

	// The headline counts what stands in the way.
	var errs, warns int
	var lines []string
	for _, c := range list {
		switch c.State {
		case SevError:
			errs++
		case SevWarn:
			warns++
		}
		lines = append(lines, c.Label+": "+c.Detail)
	}
	head := engine.Finding{Severity: SevOK, Title: fmt.Sprintf("%s looks ready to move to %s", host, dest)}
	head.Explanation = "Nothing in its DNS stands in the way of the cutover. This reads DNS only: it does not test that the new provider serves the site correctly."
	head.Plain = fmt.Sprintf("%s is ready to move to %s as far as its records go. This does not test that the new provider serves the site correctly.", host, dest)
	switch {
	case errs > 0:
		head.Severity = SevError
		head.Title = fmt.Sprintf("%s is not ready to move to %s: %s to fix first", host, dest, plural(errs+warns, "thing", "things"))
		head.Explanation = "At least one of the checks below would break the site or its certificate if the name were moved now."
		head.Plain = fmt.Sprintf("%s is not ready to move to %s. Moving now would break the site or its security certificate; %s to fix first.", host, dest, plural(errs+warns, "thing needs", "things need"))
	case warns > 0:
		head.Severity = SevWarn
		head.Title = fmt.Sprintf("%s can move to %s, with %s to sort out first", host, dest, plural(warns, "thing", "things"))
		head.Explanation = "Nothing would break outright, but the checks marked as warnings make the cutover slower or riskier than it needs to be."
		head.Plain = fmt.Sprintf("%s can move to %s, but %s would make the move slower or riskier than it needs to be. Sort those out first.", host, dest, plural(warns, "thing", "things"))
	}
	if provider == nil {
		head.Explanation += " No provider or target was given, so the certificate checks report what is published without comparing it with a destination."
	}
	providerName := ""
	if provider != nil {
		providerName = provider.Name
	}
	head.Evidence = map[string]any{"checklist": list, "name": host, "zone": bare(zone), "apex": apex, "provider": providerName,
		"target": bare(target), "current": currentName, "ttl_s": ttl, "dns_hosts": dnsNames,
		EvSources: []engine.Source{srcNote("", "What do the checks below say?", "The findings below, each with its own questions and answers", lines...)}}
	res.Findings = append(append(res.Findings, head), body...)
	res.Queries = r.c.qs
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// orNone joins a list for a sentence, or says there is nothing in it.
func orNone(list []string) string {
	if len(list) == 0 {
		return "no certificate authority at all"
	}
	return join(list)
}
