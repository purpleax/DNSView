package checks

import (
	"fmt"
	"sort"
	"strings"

	"dnsview/engine"
	"dnsview/external"
)

// SecurityRow is one line of a report's security section: a kind of
// protection, the products seen providing it and how sure that is.
type SecurityRow struct {
	// Key is "bots", "firewall", "shield", "mail", "certificates",
	// "browser" or "other".
	Key   string `json:"key"`
	Label string `json:"label"`
	// Products are the products or settings seen.
	Products []string `json:"products"`
	// State is "found", "partial", "none" (nothing shows from outside) or
	// "unknown" (the part that would show it was not run).
	State string `json:"state"`
}

// Products the report's security section files under each kind. The names
// are those of the built-in lists the other checks match against.
var (
	botProducts      = []string{"Akamai Bot Manager", "Cloudflare Bot Management or Bot Fight Mode", "DataDome", "HUMAN (PerimeterX)", "Kasada"}
	firewallProducts = []string{"AWS WAF", "Imperva", "Sucuri", "F5 BIG-IP"}
	mailGateways     = []string{"Proofpoint", "Mimecast", "Barracuda", "Cisco Secure Email", "Symantec Email Security", "Forcepoint"}
	securityVendors  = []string{"KnowBe4", "Wiz", "1Password", "Duo", "Detectify", "Have I Been Pwned", "Jamf"}
	// browserHeaders are the response headers that switch on a browser's
	// own protections, with what each is for.
	browserHeaders = [][2]string{
		{"strict-transport-security", "always use an encrypted connection"},
		{"content-security-policy", "limit where scripts may load from"},
		{"x-content-type-options", "do not guess a file's type"},
		{"x-frame-options", "do not let other sites frame this one"},
	}
)

func inList(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// webHops returns every response the report's website checks received.
func webHops(webs []*engine.Result) []external.WebHop {
	var out []external.WebHop
	for _, r := range webs {
		if len(r.Findings) == 0 {
			continue
		}
		hops, _ := r.Findings[0].Evidence["hops"].([]external.WebHop)
		for _, h := range hops {
			if h.OK() {
				out = append(out, h)
			}
		}
	}
	return out
}

// securityFindings builds the security section of a report from what the
// other checks already read: response headers and cookies, the service the
// site is delivered through, the mail servers, the domain's ownership
// records and its CAA records. It can only name what shows from outside,
// and never says a protection is missing.
func securityFindings(domain string, webRan bool, webs, edges, vendors []*engine.Result, caa engine.Query, caaAsked bool) []engine.Finding {
	hops := webHops(webs)
	notRun := engine.Source{Asked: "The website's response headers", Of: "dnsview", Answer: []string{"The website was not contacted: its box was not ticked."}}
	noSite := engine.Source{Asked: "The website's response headers", Of: "dnsview", Answer: []string{"No response came back from " + domain + " or www." + domain + "."}}
	row := func(key, label, state string, products []string) map[string]any {
		if products == nil {
			products = []string{}
		}
		return map[string]any{"security": SecurityRow{Key: key, Label: label, Products: products, State: state}}
	}
	// seen collects the products of one kind that the responses gave away.
	seen := func(names []string) (products []string, src []engine.Source) {
		for _, h := range hops {
			for _, s := range fingerprint(h) {
				if inList(names, s.Name) {
					products = appendNew(products, s.Name)
					src = append(src, webSrc(s.Name, h, s.Lines...))
				}
			}
		}
		return products, src
	}
	webless := func(key, label, what string) (engine.Finding, bool) {
		switch {
		case !webRan:
			return engine.Finding{Severity: SevInfo, Title: label + ": not checked",
				Explanation: "This is read from the website's response headers and cookies, and the website was not contacted.",
				Plain:       fmt.Sprintf("Whether the site uses %s was not checked, because the website part of the report was switched off.", what),
				Evidence:    withSources(row(key, label, "unknown", nil), notRun)}, true
		case len(hops) == 0:
			return engine.Finding{Severity: SevInfo, Title: label + ": the website did not answer",
				Explanation: "This is read from the website's response headers and cookies, and no response came back.",
				Plain:       fmt.Sprintf("Whether the site uses %s could not be checked, because the website did not answer.", what),
				Evidence:    withSources(row(key, label, "unknown", nil), noSite)}, true
		}
		return engine.Finding{}, false
	}
	all := func(what string) []engine.Source {
		var out []engine.Source
		for _, h := range hops {
			out = append(out, webSrc(what, h))
		}
		return capSources(out)
	}
	var out []engine.Finding

	// Bot management.
	if f, stop := webless("bots", "Bot management", "a service that blocks automated visitors"); stop {
		out = append(out, f)
	} else if products, src := seen(botProducts); len(products) > 0 {
		out = append(out, engine.Finding{Severity: SevOK, Title: "Bot management: " + join(products),
			Explanation: "The website's response carries headers or cookies that this product sets. They show the product is in the path of the request, not how it is configured.",
			Plain:       fmt.Sprintf("The site uses %s to tell automated visitors from people and block the unwanted ones.", join(products)),
			Evidence:    withSources(row("bots", "Bot management", "found", products), src...)})
	} else {
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Bot management: none visible from outside",
			Explanation: "None of the response headers or cookies matched a bot-management product dnsview knows. A product that marks only suspicious requests, or none at all, would not show here.",
			Plain:       "No bot-blocking service shows itself on the site. One may still be in use: some only show up when they challenge a visitor.",
			Evidence:    withSources(row("bots", "Bot management", "none", nil), all("")...)})
	}

	// Web firewall: a product seen in the response, or a firewall service
	// the site is delivered through.
	fwProducts, fwSrc := seen(firewallProducts)
	var cdns []string
	var cdnSrc []engine.Source
	for _, r := range edges {
		for _, f := range r.Findings {
			svc, _ := f.Evidence["service"].(string)
			kind, _ := f.Evidence["kind"].(string)
			if id, _ := f.Evidence["identified"].(bool); !id || svc == "" {
				continue
			}
			if inList(firewallProducts, svc) {
				fwProducts = appendNew(fwProducts, svc)
				fwSrc = append(fwSrc, sourcesIn(f)...)
			}
			if kind == "cdn" {
				cdns = appendNew(cdns, svc)
				cdnSrc = append(cdnSrc, sourcesIn(f)...)
			}
		}
	}
	// Every product the website's responses name counts, not only the
	// first: a site can sit behind more than one.
	for _, h := range hops {
		for _, s := range fingerprint(h) {
			if s.Kind == "cdn" && !inList(firewallProducts, s.Name) {
				before := len(cdns)
				if cdns = appendNew(cdns, s.Name); len(cdns) > before {
					cdnSrc = append(cdnSrc, webSrc(s.Name, h, s.Lines...))
				}
			}
		}
	}
	switch {
	case len(fwProducts) > 0:
		out = append(out, engine.Finding{Severity: SevOK, Title: "Web firewall: " + join(fwProducts),
			Explanation: "The response, or the service the site is delivered through, identifies a web application firewall product. It shows the product is in the path, not which rules are switched on.",
			Plain:       fmt.Sprintf("A web firewall, %s, sits in front of the site and filters out malicious requests.", join(fwProducts)),
			Evidence:    withSources(row("firewall", "Web firewall", "found", fwProducts), capSources(fwSrc)...)})
	case !webRan || len(hops) == 0:
		f, _ := webless("firewall", "Web firewall", "a web firewall")
		out = append(out, f)
	default:
		explain := "No response header or cookie matched a web firewall product dnsview knows."
		plain := "No web firewall shows itself on the site."
		if len(cdns) > 0 {
			explain += fmt.Sprintf(" %s offers a firewall, but one that is switched on there leaves no trace in an ordinary response, so this cannot tell either way.", join(cdns))
			plain += fmt.Sprintf(" %s offers one, and it would not be visible from outside if it is switched on.", join(cdns))
		} else {
			plain += " One may still be in use: most leave no trace on an ordinary visit."
		}
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Web firewall: none visible from outside", Explanation: explain, Plain: plain,
			Evidence: withSources(row("firewall", "Web firewall", "none", nil), all("")...)})
	}

	// Attack absorption: a CDN in front of the site.
	if len(cdns) > 0 {
		out = append(out, engine.Finding{Severity: SevOK, Title: "Attack absorption: delivered through " + join(cdns),
			Explanation: "Visitors reach the site through this network and not the site's own servers, so a flood of traffic meets the network first. This is read from where the site's names and addresses lead.",
			Plain:       fmt.Sprintf("The site is delivered through %s, a large network that can absorb floods of traffic aimed at knocking the site offline.", join(cdns)),
			Evidence:    withSources(row("shield", "Attack absorption", "found", cdns), capSources(cdnSrc)...)})
	} else {
		var src []engine.Source
		for _, r := range edges {
			for _, f := range r.Findings {
				if _, ok := f.Evidence["identified"]; ok {
					src = append(src, sourcesIn(f)...)
				}
			}
		}
		if len(src) == 0 {
			src = []engine.Source{srcNote("", "Which service is behind "+domain, "The Hosting section of this report", "No delivery network was identified.")}
		}
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Attack absorption: no delivery network identified",
			Explanation: "Neither the site's aliases nor its addresses lead to a CDN dnsview knows, so nothing shows a network standing between visitors and the site's own servers.",
			Plain:       "The site does not appear to sit behind a delivery network, so a flood of traffic would reach its own servers directly.",
			Evidence:    withSources(row("shield", "Attack absorption", "none", nil), capSources(src)...)})
	}

	// Email filtering and other security services, from the vendors check.
	var found []Vendor
	for _, r := range vendors {
		if len(r.Findings) > 0 {
			list, _ := r.Findings[0].Evidence["vendors"].([]Vendor)
			found = append(found, list...)
		}
	}
	var gateways, others []string
	var gwSrc, otherSrc []engine.Source
	for _, v := range found {
		switch {
		case v.Role == "mail" && inList(mailGateways, v.Service):
			gateways = appendNew(gateways, v.Service)
			gwSrc = append(gwSrc, srcNote(v.Service, "Who receives mail for "+domain, "The domain's mail records", v.Records...))
		case inList(securityVendors, v.Service):
			others = appendNew(others, v.Service)
			otherSrc = append(otherSrc, srcNote(v.Service, "Ownership records of "+domain, "The domain's records", v.Records...))
		}
	}
	if len(gateways) > 0 {
		out = append(out, engine.Finding{Severity: SevOK, Title: "Email filtering: " + join(gateways),
			Explanation: "The domain's mail is delivered first to this filtering service, which is named by the mail records.",
			Plain:       fmt.Sprintf("Incoming email passes through %s, which scans it for spam and threats before it reaches anyone.", join(gateways)),
			Evidence:    withSources(row("mail", "Email filtering", "found", gateways), gwSrc...)})
	} else if len(vendors) > 0 {
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Email filtering: no separate filtering service",
			Explanation: "The domain's mail records do not lead to a filtering service dnsview knows. Mail providers filter mail themselves, so this does not mean mail is unfiltered.",
			Plain:       "No separate email-filtering service is in front of the mailboxes. The mail provider's own filtering still applies.",
			Evidence: withSources(row("mail", "Email filtering", "none", nil),
				srcNote("", "Who receives mail for "+domain, "The Services in use section of this report", "No mail server belongs to a filtering service on the built-in list."))})
	}

	// Certificate control: the CAA records.
	if caaAsked {
		var issuers []string
		for _, rec := range caa.Answers {
			if f := strings.Fields(rec.Data); rec.Type == "CAA" && len(f) >= 3 && strings.HasPrefix(strings.ToLower(f[1]), "issue") {
				if ca := strings.Trim(strings.SplitN(strings.Join(f[2:], " "), ";", 2)[0], `" `); ca != "" {
					issuers = appendNew(issuers, ca)
				}
			}
		}
		sort.Strings(issuers)
		switch {
		case caa.Error != "":
			out = append(out, engine.Finding{Severity: SevInfo, Title: "Certificate control: could not be read",
				Explanation: "The lookup of the domain's CAA records failed: " + caa.Error,
				Plain:       "It could not be checked whether the domain limits who may issue security certificates for it.",
				Evidence:    withSources(row("certificates", "Certificate control", "unknown", nil), src(caa))})
		case len(issuers) > 0:
			out = append(out, engine.Finding{Severity: SevOK, Title: fmt.Sprintf("Certificate control: %s may issue", plural(len(issuers), "authority", "authorities")),
				Explanation: fmt.Sprintf("The CAA records at %s name %s. Certificate authorities must refuse a request for this domain from anyone else.", domain, join(issuers)),
				Plain:       fmt.Sprintf("Only %s may issue security certificates for this domain, which makes it harder for someone else to get one.", plural(len(issuers), "named authority", "named authorities")),
				Evidence:    withSources(row("certificates", "Certificate control", "found", issuers), src(caa))})
		default:
			out = append(out, engine.Finding{Severity: SevInfo, Title: "Certificate control: any authority may issue",
				Explanation: fmt.Sprintf("%s publishes no CAA record that names an issuer, so any certificate authority may issue a certificate for it. Most domains are set up this way; naming the authorities is an optional hardening step.", domain),
				Plain:       "The domain does not limit which authorities may issue security certificates for it. That is common, and naming them is an optional extra safeguard.",
				Evidence:    withSources(row("certificates", "Certificate control", "none", nil), src(caa))})
		}
	}

	// Browser protections: the security headers on the last response.
	if f, stop := webless("browser", "Browser protections", "the browser's own protections"); stop {
		out = append(out, f)
	} else {
		last := hops[len(hops)-1]
		var set, lines, missing []string
		for _, bh := range browserHeaders {
			v := last.Headers[bh[0]]
			// A content security policy can forbid framing in place of
			// the older header.
			if len(v) == 0 && bh[0] == "x-frame-options" && strings.Contains(strings.ToLower(strings.Join(last.Headers["content-security-policy"], " ")), "frame-ancestors") {
				v = []string{"(set through the content security policy's frame-ancestors)"}
			}
			if len(v) == 0 {
				missing = append(missing, bh[0]+" ("+bh[1]+")")
				lines = append(lines, bh[0]+": not sent")
				continue
			}
			set = append(set, bh[0])
			lines = append(lines, bh[0]+": "+strings.Join(v, ", "))
		}
		n, of := len(set), len(browserHeaders)
		f := engine.Finding{Severity: SevOK, Title: fmt.Sprintf("Browser protections: %d of %d headers set", n, of),
			Explanation: fmt.Sprintf("The response from %s sets every header checked: %s.", last.Host, join(set)),
			Plain:       "The site switches on all four of the browser protections checked, which guard visitors against common tricks.",
			Evidence:    withSources(row("browser", "Browser protections", "found", set), webSrc("", last, lines...))}
		if n < of {
			f.Severity = SevInfo
			f.Explanation = fmt.Sprintf("The response from %s does not send: %s. These are instructions to the visitor's browser; whether each matters depends on the site.", last.Host, join(missing))
			f.Plain = fmt.Sprintf("The site switches on %d of the %d browser protections checked. The rest are optional hardening that a web developer can add.", n, of)
			f.Evidence = withSources(row("browser", "Browser protections", "partial", set), webSrc("", last, lines...))
		}
		if n == 0 {
			f.Severity = SevWarn
			f.Evidence = withSources(row("browser", "Browser protections", "none", set), webSrc("", last, lines...))
			f.Plain = "The site switches on none of the four browser protections checked. A web developer can add them to guard visitors against common tricks."
		}
		out = append(out, f)
	}

	if len(others) > 0 {
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Other security services: " + join(others),
			Explanation: "The domain has proved its ownership to these services with a record. That shows an account was set up, not that it is still used.",
			Plain:       fmt.Sprintf("The domain is also registered with %s: %s.", plural(len(others), "other security service", "other security services"), join(others)),
			Evidence:    withSources(row("other", "Other security services", "found", others), otherSrc...)})
	}
	return out
}
