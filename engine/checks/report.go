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
	SecHosting  = "Hosting"
	SecWeb      = "Website"
	SecEstate   = "CDN map"
	SecVendors  = "Vendors"
	SecEmail    = "Email"
	SecDNS      = "DNS and security"
	SecRegistry = "Registration"
)

// ReportSections lists the sections in order.
var ReportSections = []string{SecHosting, SecWeb, SecEstate, SecVendors, SecEmail, SecDNS, SecRegistry}

// ValidateReport checks the input; nothing is sent until it passes.
func ValidateReport(req ReportRequest) error {
	_, err := subdomainTarget(req.Name)
	return err
}

// Report runs the discovery checks for a domain side by side and keeps the
// findings that matter from each, marked with the section they belong to.
// A name below a registered domain is reported on at the registered
// domain. It adds no lookups of its own.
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
		keep    func(f engine.Finding, i int) bool
		res     *engine.Result
		err     error
	}
	problems := func(f engine.Finding, _ int) bool { return f.Severity == SevWarn || f.Severity == SevError }
	www := "www." + domain
	hosting := func(name string) func() (*engine.Result, error) {
		return func() (*engine.Result, error) {
			return Edge(ctx, e, EdgeRequest{Name: name, Owner: req.Owner}, emit)
		}
	}
	keepHosting := func(f engine.Finding, _ int) bool {
		if _, ok := f.Evidence["identified"]; ok {
			return true
		}
		if _, ok := f.Evidence["samples"]; ok {
			cdns, _ := f.Evidence["cdns"].([]string)
			mgr, _ := f.Evidence["traffic_managers"].([]string)
			return len(cdns) > 1 || len(mgr) > 0
		}
		return f.Severity == SevError
	}
	parts := []*part{
		{section: SecHosting, run: hosting(domain), keep: keepHosting},
		{section: SecHosting, run: hosting(www), keep: func(f engine.Finding, i int) bool {
			// A domain with no www name is not a problem worth a line.
			return keepHosting(f, i) && f.Severity != SevError
		}},
		{section: SecVendors, run: func() (*engine.Result, error) { return Vendors(ctx, e, VendorsRequest{Name: domain}, emit) },
			keep: func(f engine.Finding, i int) bool { return i > 0 || f.Severity == SevError }},
		{section: SecEmail, run: func() (*engine.Result, error) { return Email(ctx, e, EmailRequest{Name: domain}, emit) }, keep: problems},
		{section: SecDNS, run: func() (*engine.Result, error) { return DNSSEC(ctx, e, DNSSECRequest{Name: domain}, emit) },
			keep: func(f engine.Finding, i int) bool { return i == 0 || problems(f, i) }},
		{section: SecDNS, run: func() (*engine.Result, error) { return Health(ctx, e, HealthRequest{Name: domain}, emit) },
			keep: problems},
	}
	if req.Subdomains {
		parts = append(parts, &part{section: SecEstate,
			run: func() (*engine.Result, error) {
				return Subdomains(ctx, e, ext, SubdomainsRequest{Name: domain, Owner: req.Owner}, emit)
			},
			keep: func(f engine.Finding, i int) bool { return i == 0 || f.Evidence["estate"] != nil || problems(f, i) }})
	}
	if req.Registration {
		parts = append(parts, &part{section: SecRegistry,
			run: func() (*engine.Result, error) {
				return Registration(ctx, e, ext, RegistrationRequest{Name: domain}, emit)
			},
			keep: func(f engine.Finding, i int) bool { return i == 0 || problems(f, i) }})
	}

	if req.Web {
		web := func(name string) func() (*engine.Result, error) {
			return func() (*engine.Result, error) { return Web(ctx, ext, WebRequest{Name: name}, emit) }
		}
		parts = append(parts, &part{section: SecWeb, run: web(domain), keep: func(engine.Finding, int) bool { return true }},
			// A domain with no www site is not a problem worth a line.
			&part{section: SecWeb, run: web(www), keep: func(f engine.Finding, i int) bool { return i > 0 || f.Severity != SevError }})
	}

	var wg sync.WaitGroup
	for _, p := range parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.res, p.err = p.run()
		}()
	}
	wg.Wait()

	for _, sec := range ReportSections {
		for _, p := range parts {
			if p.section != sec {
				continue
			}
			if p.err != nil {
				res.Findings = append(res.Findings, engine.Finding{Severity: SevWarn, Title: sec + " could not be checked",
					Explanation: capital(p.err.Error()) + ".", Evidence: map[string]any{"section": sec,
						EvSources: []engine.Source{srcNote("", sec, "dnsview", "The check stopped before it could ask anything: "+p.err.Error())}}})
				continue
			}
			res.Queries = append(res.Queries, p.res.Queries...)
			kept := 0
			var all []engine.Source // what the whole check rested on
			for i, f := range p.res.Findings {
				all = append(all, sourcesIn(f)...)
				if !p.keep(f, i) {
					continue
				}
				ev := map[string]any{"section": sec}
				for k, v := range f.Evidence {
					ev[k] = v
				}
				f.Evidence = ev
				res.Findings = append(res.Findings, f)
				kept++
			}
			// A check that found nothing worth a line still gets one, so
			// the reader knows it ran.
			if kept == 0 && sec == SecEmail {
				res.Findings = append(res.Findings, engine.Finding{Severity: SevOK, Title: fmt.Sprintf("No problems found in the email records of %s", domain),
					Explanation: "SPF, DKIM, DMARC and the other mail records were read and none raised a warning. The Email section has the detail.",
					Evidence:    map[string]any{"section": sec, EvSources: capSources(all)}})
			}
		}
	}
	var skipped []string
	if !req.Subdomains {
		skipped = append(skipped, "the CDN map (crt.sh)")
	}
	if !req.Registration {
		skipped = append(skipped, "registration (the registry)")
	}
	if !req.Web {
		skipped = append(skipped, "the website's headers and certificate (the site itself)")
	}
	if len(skipped) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Severity: SevInfo, Title: "Left out of this report: " + strings.Join(skipped, ", "),
			Explanation: "These contact another service, or the website itself, and were not ticked.", Evidence: map[string]any{"section": "About this report",
				EvSources: []engine.Source{srcNote("", "Nothing was asked", "dnsview", "No request was sent to "+strings.Join(skipped, " or ")+".")}}})
	}
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}
