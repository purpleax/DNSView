package checks

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"dnsview/engine"
	"dnsview/external"
)

// ReportRequest asks for a discovery report on a domain: the headline of
// each check, gathered on one page.
type ReportRequest struct {
	Name string `json:"name"`
	// Subdomains includes the CDN map, which asks crt.sh, a third party.
	Subdomains bool `json:"subdomains"`
	// Registration includes the registrar and expiry, asked of the
	// domain's registry, a third party.
	Registration bool `json:"registration"`
	// Owner places hosts by their network as well as their aliases, which
	// asks Team Cymru, a third party.
	Owner bool `json:"owner"`
	// Web includes the response headers and certificate of the domain and
	// its www name, which connects to the website itself.
	Web bool `json:"web"`
}

// The sections of a report, in the order they are shown.
const (
	SecOverview = "Overview"
	SecSecurity = "Security"
	SecHosting  = "Hosting"
	SecWeb      = "Website"
	SecEmail    = "Email"
	SecDNS      = "DNS"
	SecEstate   = "Subdomains"
	SecVendors  = "Services in use"
	SecRegistry = "Registration"
	SecAbout    = "About this report"
)

// ReportSections lists the sections in order.
var ReportSections = []string{SecOverview, SecSecurity, SecHosting, SecWeb, SecEmail, SecDNS, SecEstate, SecVendors, SecRegistry, SecAbout}

// ValidateReport checks the input; nothing is sent until it passes.
func ValidateReport(req ReportRequest) error {
	_, err := subdomainTarget(req.Name)
	return err
}

// Report runs every discovery check for a domain side by side and keeps
// all of their findings, each marked with the section it belongs to. It
// opens with an overview in plain words and a section on the security
// products that can be seen from outside. A name below a registered domain
// is reported on at the registered domain. The few lookups of its own are
// those the security section needs.
func Report(ctx context.Context, e *engine.Engine, ext *external.Client, req ReportRequest, emit func(engine.Query)) (*engine.Result, error) {
	domain, err := subdomainTarget(req.Name)
	if err != nil {
		return nil, err
	}
	if org := bare(registeredDomain(domain)); org != "" {
		domain = org
	}
	res := &engine.Result{Feature: "report", Target: domain, Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()

	type part struct {
		section string
		run     func() (*engine.Result, error)
		// keep, when set, chooses which findings are shown; the www name
		// repeats most of what the domain itself shows.
		keep func(f engine.Finding) bool
		res  *engine.Result
		err  error
	}
	www := "www." + domain
	identified := func(f engine.Finding) bool {
		if _, ok := f.Evidence["identified"]; ok {
			return true
		}
		if _, ok := f.Evidence["samples"]; ok {
			cdns, _ := f.Evidence["cdns"].([]string)
			mgr, _ := f.Evidence["traffic_managers"].([]string)
			return len(cdns) > 1 || len(mgr) > 0
		}
		return false
	}
	apexEdge := &part{section: SecHosting, run: func() (*engine.Result, error) {
		return Edge(ctx, e, EdgeRequest{Name: domain, Owner: req.Owner}, emit)
	}}
	wwwEdge := &part{section: SecHosting, keep: identified, run: func() (*engine.Result, error) {
		return Edge(ctx, e, EdgeRequest{Name: www, Owner: req.Owner}, emit)
	}}
	vendors := &part{section: SecVendors, run: func() (*engine.Result, error) { return Vendors(ctx, e, VendorsRequest{Name: domain}, emit) }}
	dnssec := &part{section: SecDNS, run: func() (*engine.Result, error) { return DNSSEC(ctx, e, DNSSECRequest{Name: domain}, emit) }}
	parts := []*part{apexEdge, wwwEdge, vendors,
		{section: SecEmail, run: func() (*engine.Result, error) { return Email(ctx, e, EmailRequest{Name: domain}, emit) }},
		dnssec,
		{section: SecDNS, run: func() (*engine.Result, error) { return Health(ctx, e, HealthRequest{Name: domain}, emit) }},
	}
	var estate *part
	if req.Subdomains {
		estate = &part{section: SecEstate, run: func() (*engine.Result, error) {
			return Subdomains(ctx, e, ext, SubdomainsRequest{Name: domain, Owner: req.Owner}, emit)
		}}
		parts = append(parts, estate)
	}
	var registry *part
	if req.Registration {
		registry = &part{section: SecRegistry, run: func() (*engine.Result, error) {
			return Registration(ctx, e, ext, RegistrationRequest{Name: domain}, emit)
		}}
		parts = append(parts, registry)
	}
	var webs []*part
	if req.Web {
		web := func(name string) func() (*engine.Result, error) {
			return func() (*engine.Result, error) { return Web(ctx, ext, WebRequest{Name: name}, emit) }
		}
		webs = []*part{{section: SecWeb, run: web(domain)},
			// A domain with no www site is not a problem worth a line.
			{section: SecWeb, run: web(www), keep: func(f engine.Finding) bool { return f.Severity != SevError }}}
		parts = append(parts, webs...)
	}

	var wg sync.WaitGroup
	for _, p := range parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.res, p.err = p.run()
		}()
	}
	// The lookups the report makes itself, for the security section.
	var sec securityInput
	var own []engine.Query
	wg.Add(1)
	go func() { defer wg.Done(); own = securityLookups(ctx, e, ext, domain, req.Web, emit, &sec) }()
	wg.Wait()

	results := func(ps ...*part) []*engine.Result {
		var out []*engine.Result
		for _, p := range ps {
			if p != nil && p.err == nil && p.res != nil {
				out = append(out, p.res)
			}
		}
		return out
	}
	var body []engine.Finding
	res.Queries = append(res.Queries, own...)
	sec.domain, sec.webRan = domain, req.Web
	sec.webs, sec.edges, sec.vendors, sec.dnssec = results(webs...), results(wwwEdge, apexEdge), results(vendors), results(dnssec)
	for _, f := range securityFindings(sec) {
		f.Evidence["section"] = SecSecurity
		body = append(body, f)
	}
	for _, sec := range ReportSections {
		for _, p := range parts {
			if p.section != sec {
				continue
			}
			if p.err != nil {
				body = append(body, engine.Finding{Code: "report.failed", Severity: SevWarn, Title: sec + " could not be checked",
					Explanation: capital(p.err.Error()) + ".",
					Plain:       fmt.Sprintf("This part of the report could not be completed, so it says nothing about %s.", strings.ToLower(sec)),
					Evidence: map[string]any{"section": sec,
						EvSources: []engine.Source{srcNote("", sec, "dnsview", "The check stopped before it could ask anything: "+p.err.Error())}}})
				continue
			}
			res.Queries = append(res.Queries, p.res.Queries...)
			// Once pooled, report queries cannot be attributed to their section.
			// Preserve partial DNS coverage with the relevant finding.
			var coverage *engine.Coverage
			for _, q := range p.res.Queries {
				if !q.UsableObservation() {
					if coverage == nil {
						coverage = &engine.Coverage{Unit: "queries", Requested: len(p.res.Queries), Answered: len(p.res.Queries)}
					}
					coverage.Answered--
				}
			}
			for _, f := range p.res.Findings {
				if p.keep != nil && !p.keep(f) {
					continue
				}
				if coverage != nil && f.Coverage == nil {
					f.Coverage = coverage
				}
				ev := map[string]any{"section": sec, "about": p.res.Target}
				for k, v := range f.Evidence {
					ev[k] = v
				}
				f.Evidence = ev
				body = append(body, f)
			}
		}
	}
	var skipped []string
	if !req.Subdomains {
		skipped = append(skipped, "its subdomains (crt.sh)")
	}
	if !req.Registration {
		skipped = append(skipped, "registration (the registry)")
	}
	if !req.Owner {
		skipped = append(skipped, "network owners (Team Cymru)")
	}
	if !req.Web {
		skipped = append(skipped, "the website's headers and certificate (the site itself)")
	}
	if len(skipped) > 0 {
		body = append(body, engine.Finding{Severity: SevInfo, Title: "Left out of this report: " + strings.Join(skipped, ", "),
			Explanation: "These contact another service, or the website itself, and were not ticked.",
			Plain:       "Some parts were switched off for this run, so the report is not complete. Tick every box and run again for the full picture.",
			Evidence: map[string]any{"section": SecAbout,
				EvSources: []engine.Source{srcNote("", "Nothing was asked", "dnsview", "No request was sent to "+strings.Join(skipped, " or ")+".")}}})
	}
	for i := range body {
		identifyFinding(&body[i], domain)
	}
	res.Findings = append([]engine.Finding{reportOverview(domain, body, results(wwwEdge, apexEdge), results(estate), results(vendors), results(registry), len(skipped) == 0)}, body...)
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// Overview is the report's at-a-glance answers. A field is empty when the
// checks could not tell.
type Overview struct {
	// Website is the service the site is delivered by or hosted at;
	// WebsiteKind is "cdn" when it is a delivery network, "platform" or
	// "cloud" otherwise. HostedAt is any other service seen behind it.
	Website     string `json:"website"`
	WebsiteKind string `json:"website_kind"`
	// Also lists every other CDN, platform and cloud seen: behind the
	// domain's own names, and across its subdomains with how many names
	// each serves. Names is 0 for one seen only at the domain itself.
	Also []EstateGroup `json:"also"`
	// Vendors is every company found anywhere in the report, grouped by
	// what it does for the domain.
	Vendors  []VendorGroup `json:"vendors"`
	HostedAt []string      `json:"hosted_at"`
	Email    []string      `json:"email"`
	DNS      []string      `json:"dns"`
	// Registrar and Expires come from the registry; DaysLeft is -1 when
	// no expiry date is known.
	Registrar string `json:"registrar"`
	Expires   string `json:"expires"`
	DaysLeft  int    `json:"days_left"`
	// Urgent, Look and Fine count the findings by how they were judged;
	// Noted counts those that only state a fact.
	Urgent   int  `json:"urgent"`
	Look     int  `json:"look"`
	Fine     int  `json:"fine"`
	Noted    int  `json:"noted"`
	Complete bool `json:"complete"`
}

// VendorGroup is the companies found doing one job for a domain.
type VendorGroup struct {
	Role  string   `json:"role"`
	Names []string `json:"names"`
}

// allVendors gathers every company the report found, by role, with none
// left out: the services behind the domain and its subdomains, the
// companies in its DNS records, the security products seen and the
// software the website's responses name.
func allVendors(o Overview, body []engine.Finding) []VendorGroup {
	roles := []string{"Content delivery (CDN)", "Hosting", "DNS", "Receives email", "Sends email", "Security", "Website software", "Other services"}
	by := map[string][]string{}
	add := func(role, name string) {
		if name != "" {
			by[role] = appendNew(by[role], name)
		}
	}
	place := func(kind, name string) {
		if kind == "cdn" {
			add(roles[0], name)
		} else {
			add(roles[1], name)
		}
	}
	if o.Website != "" {
		place(o.WebsiteKind, o.Website)
	}
	for _, g := range o.Also {
		place(g.Kind, g.Service)
	}
	for _, f := range body {
		if also, ok := f.Evidence["also"].([]string); ok {
			for _, name := range also {
				if svc := serviceNamed(name); svc != nil {
					place(svc.Kind, name)
				}
			}
		}
		if list, ok := f.Evidence["vendors"].([]Vendor); ok {
			for _, v := range list {
				switch {
				case inList(mailGateways, v.Service) || inList(securityVendors, v.Service):
					add(roles[5], v.Service)
				case v.Role == "dns":
					add(roles[2], v.Service)
				case v.Role == "mail":
					add(roles[3], v.Service)
				case v.Role == "sender":
					add(roles[4], v.Service)
				default:
					add(roles[7], v.Service)
				}
			}
		}
		if row, ok := f.Evidence["security"].(SecurityRow); ok && row.State == "found" {
			switch row.Key {
			case "bots", "firewall", "mail", "other", "captcha", "botscripts", "signin", "reporting", "forgery":
				for _, p := range row.Products {
					// A forged-mail row leads with the policy, not a vendor.
					if !strings.HasPrefix(p, "p=") {
						add(roles[5], p)
					}
				}
			}
		}
		if seen, ok := f.Evidence["seen"].([]WebSeen); ok {
			for _, w := range seen {
				switch w.Kind {
				case "cdn":
					add(roles[0], w.Name)
				case "security":
					add(roles[5], w.Name)
				case "platform":
					add(roles[1], w.Name)
				default:
					add(roles[6], w.Name)
				}
			}
		}
	}
	out := []VendorGroup{}
	for _, role := range roles {
		if len(by[role]) > 0 {
			out = append(out, VendorGroup{Role: role, Names: by[role]})
		}
	}
	return out
}

// reportOverview is the first finding of a report: who delivers the
// website, handles the mail, runs the DNS and holds the registration, and
// how many findings need attention, in plain words.
func reportOverview(domain string, body []engine.Finding, edges, estate, vendors, registry []*engine.Result, complete bool) engine.Finding {
	o := Overview{HostedAt: []string{}, Also: []EstateGroup{}, Email: []string{}, DNS: []string{}, DaysLeft: -1, Complete: complete}
	var based []engine.Source
	for _, r := range edges {
		for _, f := range r.Findings {
			svc, _ := f.Evidence["service"].(string)
			if id, _ := f.Evidence["identified"].(bool); !id || svc == "" || o.Website != "" {
				continue
			}
			o.Website = svc
			o.WebsiteKind, _ = f.Evidence["kind"].(string)
			if also, ok := f.Evidence["also"].([]string); ok {
				o.HostedAt = append(o.HostedAt, also...)
			}
			based = append(based, srcNote("Website", "Which service is behind "+r.Target, "The Hosting section of this report", f.Title))
		}
	}
	// Every other service: across the subdomains first, where the counts
	// are, then any seen only at the domain's own names.
	also := func(g EstateGroup) {
		if g.Service == "" || g.Service == o.Website {
			return
		}
		for _, x := range o.Also {
			if x.Service == g.Service {
				return
			}
		}
		o.Also = append(o.Also, g)
	}
	for _, r := range estate {
		for _, f := range r.Findings {
			groups, ok := f.Evidence["estate"].([]EstateGroup)
			if !ok {
				continue
			}
			var lines []string
			for _, g := range groups {
				also(g)
				lines = append(lines, fmt.Sprintf("%s: %s", g.Service, plural(g.Names, "name", "names")))
			}
			if len(lines) > 0 {
				based = append(based, srcNote("Other services", "Which service each subdomain of "+domain+" is on", "The Subdomains section of this report", lines...))
			}
		}
	}
	for _, r := range edges {
		for _, f := range r.Findings {
			svc, _ := f.Evidence["service"].(string)
			kind, _ := f.Evidence["kind"].(string)
			if id, _ := f.Evidence["identified"].(bool); id && svc != "" && svc != o.Website {
				before := len(o.Also)
				also(EstateGroup{Service: svc, Kind: kind})
				if len(o.Also) > before {
					based = append(based, srcNote("Other services", "Which service is behind "+r.Target, "The Hosting section of this report", f.Title))
				}
			}
		}
	}
	for _, r := range vendors {
		if len(r.Findings) == 0 {
			continue
		}
		list, _ := r.Findings[0].Evidence["vendors"].([]Vendor)
		for _, v := range list {
			switch v.Role {
			case "mail":
				o.Email = appendNew(o.Email, v.Service)
				based = append(based, srcNote("Email", "Who receives mail for "+domain, "The domain's mail records", v.Records...))
			case "dns":
				o.DNS = appendNew(o.DNS, v.Service)
				based = append(based, srcNote("DNS", "Who runs the nameservers of "+domain, "The domain's nameserver records", v.Records...))
			}
		}
	}
	for _, r := range registry {
		for _, f := range r.Findings {
			reg, _ := f.Evidence["registration"].(*external.Registration)
			if reg == nil {
				continue
			}
			o.Registrar = reg.Registrar
			if reg.Expires != nil {
				o.Expires = ExpiryText(*reg.Expires)
				if days, ok := f.Evidence["days_left"].(int); ok {
					o.DaysLeft = days
				}
			}
			based = append(based, srcNote("Registration", "The registry's record of "+domain, "The Registration section of this report", f.Title))
		}
	}
	var worst *engine.Finding
	for i, f := range body {
		switch f.Severity {
		case SevError:
			o.Urgent++
			if worst == nil || worst.Severity != SevError {
				worst = &body[i]
			}
		case SevWarn:
			o.Look++
			if worst == nil {
				worst = &body[i]
			}
		case SevOK:
			o.Fine++
		default:
			o.Noted++
		}
	}

	o.Vendors = allVendors(o, body)
	var say []string
	switch {
	case o.Website != "" && o.WebsiteKind == "cdn" && len(o.HostedAt) > 0:
		say = append(say, fmt.Sprintf("The website is delivered by %s, with %s behind it.", o.Website, join(o.HostedAt)))
	case o.Website != "" && o.WebsiteKind != "cdn":
		say = append(say, fmt.Sprintf("The website is hosted at %s.", o.Website))
	case o.Website != "":
		say = append(say, fmt.Sprintf("The website is delivered by %s.", o.Website))
	}
	var otherCDNs, otherHosts []string
	for _, g := range o.Also {
		name := g.Service
		if g.Names > 0 {
			name += " (" + plural(g.Names, "name", "names") + ")"
		}
		if g.Kind == "cdn" {
			otherCDNs = append(otherCDNs, name)
		} else {
			otherHosts = append(otherHosts, name)
		}
	}
	if len(otherCDNs) > 0 {
		say = append(say, fmt.Sprintf("Other parts of the domain are also delivered through %s.", join(otherCDNs)))
	}
	if len(otherHosts) > 0 {
		say = append(say, fmt.Sprintf("Other parts are hosted at %s.", join(otherHosts)))
	}
	if len(o.Email) > 0 {
		say = append(say, fmt.Sprintf("Email is handled by %s.", join(o.Email)))
	}
	if len(o.DNS) > 0 {
		say = append(say, fmt.Sprintf("Its DNS is run by %s.", join(o.DNS)))
	}
	title := fmt.Sprintf("Nothing needs attention at %s", domain)
	switch {
	case o.Urgent > 0:
		title = fmt.Sprintf("%s at %s", capital(plural(o.Urgent, "urgent item", "urgent items")), domain)
		if o.Look > 0 {
			say = append(say, fmt.Sprintf("%s urgent and %s worth a look.", capital(plural(o.Urgent, "thing is", "things are")), plural(o.Look, "more is", "more are")))
		} else {
			say = append(say, capital(plural(o.Urgent, "thing is", "things are"))+" urgent.")
		}
	case o.Look > 0:
		title = fmt.Sprintf("%s to look at for %s", capital(plural(o.Look, "thing", "things")), domain)
		say = append(say, fmt.Sprintf("Nothing is urgent. %s worth a look.", capital(plural(o.Look, "thing is", "things are"))))
	default:
		say = append(say, "Nothing found needs attention.")
	}
	if worst != nil && worst.Plain != "" {
		say = append(say, "The most pressing: "+worst.Plain)
	}
	sev := SevOK
	if o.Urgent > 0 {
		sev = SevError
	} else if o.Look > 0 {
		sev = SevWarn
	}
	if len(based) == 0 {
		based = []engine.Source{srcNote("", "The findings of this report", "dnsview", "No service could be named from the domain's records.")}
	}
	return engine.Finding{Severity: sev, Title: title,
		Explanation: fmt.Sprintf("Of %d findings, %d are errors, %d are warnings, %d passed and %d state a fact. Each is listed in its section with what it rests on.",
			len(body), o.Urgent, o.Look, o.Fine, o.Noted),
		Plain:    strings.Join(say, " "),
		Evidence: map[string]any{"section": SecOverview, "overview": o, EvSources: based}}
}

// appendNew adds s to list unless it is already there.
func appendNew(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
