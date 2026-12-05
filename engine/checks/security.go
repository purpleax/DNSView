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
	"dnsview/external"
)

// SecurityRow is one line of a report's security section: a kind of
// protection, the products seen providing it and how sure that is.
type SecurityRow struct {
	// Key is "bots", "firewall", "shield", "mail", "forgery", "dnssec",
	// "certificates", "encryption", "browser", "cookies", "captcha",
	// "botscripts", "reporting", "loginpages", "signin", "contact" or
	// "other".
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
	botProducts      = []string{"Akamai Bot Manager", "Cloudflare Bot Management or Bot Fight Mode", "DataDome", "HUMAN (PerimeterX)", "Kasada", "Fastly Bot Management", "Radware Bot Manager", "Cloudflare challenge"}
	firewallProducts = []string{"AWS WAF", "Imperva", "Sucuri", "F5 BIG-IP", "Alibaba Cloud WAF", "NetScaler WAF", "Imunify360", "Variti", "Radware Cloud WAF", "Barracuda WAF-as-a-Service", "FortiWeb Cloud", "Qrator", "DDoS-Guard", "Link11", "Myra Security"}
	mailGateways     = []string{"Proofpoint", "Mimecast", "Barracuda", "Cisco Secure Email", "Symantec Email Security", "Forcepoint", "Trend Micro Email Security", "Sophos Email", "Hornetsecurity", "SpamTitan", "Trustwave MailMarshal", "Vade", "Cloudflare Email Security", "MailRoute", "SpamExperts", "Mailprotector", "Egress Defend"}
	securityVendors  = []string{"KnowBe4", "Wiz", "1Password", "Duo", "Detectify", "Have I Been Pwned", "Jamf", "Netskope"}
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

// securityInput is what the security rows are worked out from: the results
// of the other checks, and the few lookups made for this alone.
type securityInput struct {
	domain string
	// webRan says whether the website was contacted at all.
	webRan                       bool
	webs, edges, vendors, dnssec []*engine.Result
	caa, dmarc                   engine.Query
	caaAsked, dmarcAsked         bool
	// signin holds the lookups of the usual sign-in subdomains.
	signin []engine.Query
	// contact is the fetch of security.txt, nil when the website was not
	// contacted.
	contact *external.WebHop
	// logins are the addresses tried as sign-in pages, and loginElsewhere
	// the other sites the home page's sign-in links lead to.
	logins         []loginProbe
	loginElsewhere []string
	// loginFront is the address the home page ended at.
	loginFront string
	// loginRefused is the site's refusal of an ordinary request for an
	// address that does not exist, when it refused it.
	loginRefused *external.WebHop
}

// signinNames are the subdomains a sign-in page usually lives at.
var signinNames = []string{"login", "sso", "auth", "id", "accounts", "identity", "signin", "idp"}

// TagSecurity marks the lookups made for the security rows alone.
const TagSecurity = "security"

// securityLookups makes the lookups only the security rows need: who may
// issue certificates, the forged-mail policy, where the usual sign-in
// subdomains lead and, when the website may be contacted, its security.txt.
func securityLookups(ctx context.Context, e *engine.Engine, ext *external.Client, domain string, web bool, emit func(engine.Query), in *securityInput) []engine.Query {
	system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	if err != nil {
		return nil
	}
	r := &edgeRun{ctx: ctx, e: e, c: &collector{emit: emit}, system: system}
	var wg sync.WaitGroup
	in.signin = make([]engine.Query, len(signinNames))
	for i, label := range signinNames {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in.signin[i] = r.sys(canon(label+"."+domain), dns.TypeA, TagSecurity)
		}()
	}
	wg.Add(2)
	go func() { defer wg.Done(); in.caa = r.sys(canon(domain), dns.TypeCAA, TagSecurity) }()
	go func() { defer wg.Done(); in.dmarc = r.sys(canon("_dmarc."+domain), dns.TypeTXT, TagSecurity) }()
	if web && ext != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if u, err := external.ParseWebURL("https://" + domain + "/.well-known/security.txt"); err == nil {
				hop := ext.FetchText(ctx, u)
				in.contact = &hop
			}
		}()
	}
	wg.Wait()
	in.caaAsked, in.dmarcAsked = true, true
	if web && ext != nil {
		in.logins, in.loginElsewhere, in.loginFront, in.loginRefused = findLogins(ctx, ext, domain, in.signin)
	}
	return r.c.qs
}

// SecurityRequest asks what protects a domain, as far as can be seen from
// outside.
type SecurityRequest struct {
	Name string `json:"name"`
	// Web reads the website's response headers, certificate and
	// security.txt, which connects to the website itself.
	Web bool `json:"web"`
	// Owner places hosts by their network as well as their aliases, which
	// asks Team Cymru, a third party.
	Owner bool `json:"owner"`
}

// ValidateSecurity checks the input; nothing is sent until it passes.
func ValidateSecurity(req SecurityRequest) error {
	_, err := subdomainTarget(req.Name)
	return err
}

// Security reports the protections of a domain that show from outside: the
// products in front of its website, its email defences, who may issue its
// certificates, whether its DNS answers are signed, where its sign-in pages
// lead and how to report a problem to it. It runs the hosting, vendor and
// DNSSEC checks, and the web check when asked, and adds a few lookups of
// its own. It never sends a request that looks like an attack, so it names
// what it sees and does not say a protection is missing.
func Security(ctx context.Context, e *engine.Engine, ext *external.Client, req SecurityRequest, emit func(engine.Query)) (*engine.Result, error) {
	domain, err := subdomainTarget(req.Name)
	if err != nil {
		return nil, err
	}
	if org := bare(registeredDomain(domain)); org != "" {
		domain = org
	}
	res := &engine.Result{Feature: "security", Target: domain, Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()
	in := securityInput{domain: domain, webRan: req.Web && ext != nil}
	type job struct {
		into *[]*engine.Result
		run  func() (*engine.Result, error)
	}
	jobs := []job{
		{&in.edges, func() (*engine.Result, error) {
			return Edge(ctx, e, EdgeRequest{Name: "www." + domain, Owner: req.Owner && ext != nil}, emit)
		}},
		{&in.edges, func() (*engine.Result, error) {
			return Edge(ctx, e, EdgeRequest{Name: domain, Owner: req.Owner && ext != nil}, emit)
		}},
		{&in.vendors, func() (*engine.Result, error) { return Vendors(ctx, e, VendorsRequest{Name: domain}, emit) }},
		{&in.dnssec, func() (*engine.Result, error) { return DNSSEC(ctx, e, DNSSECRequest{Name: domain}, emit) }},
	}
	if in.webRan {
		for _, name := range []string{domain, "www." + domain} {
			jobs = append(jobs, job{&in.webs, func() (*engine.Result, error) { return Web(ctx, ext, WebRequest{Name: name}, emit) }})
		}
	}
	got := make([]*engine.Result, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := j.run(); err == nil {
				got[i] = r
			}
		}()
	}
	var own []engine.Query
	wg.Add(1)
	go func() { defer wg.Done(); own = securityLookups(ctx, e, ext, domain, in.webRan, emit, &in) }()
	wg.Wait()
	res.Queries = append(res.Queries, own...)
	for i, j := range jobs {
		if got[i] != nil {
			*j.into = append(*j.into, got[i])
			res.Queries = append(res.Queries, got[i].Queries...)
		}
	}
	rows := securityFindings(in)
	var seen, products []string
	var based []engine.Source
	for _, f := range rows {
		row, _ := f.Evidence["security"].(SecurityRow)
		if row.State == "found" || row.State == "partial" {
			seen = append(seen, strings.ToLower(row.Label))
			based = append(based, srcNote(row.Label, "What shows of "+strings.ToLower(row.Label), "The rows below", f.Title))
		}
		switch row.Key {
		case "bots", "firewall", "shield", "mail", "signin", "other":
			for _, p := range row.Products {
				products = appendNew(products, p)
			}
		}
	}
	head := engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("%s visible at %s", capital(plural(len(seen), "kind of protection", "kinds of protection")), domain),
		Explanation: "Each row below is one kind of protection, with the products or settings seen and what they were read from. Only what shows from outside is listed: a product that leaves no trace on an ordinary visit or in the domain's records is not, so an empty row does not mean the protection is absent.",
		Plain:       fmt.Sprintf("Looking from outside, %s can be seen protecting %s.", plural(len(seen), "kind of protection", "kinds of protection"), domain),
		Evidence:    map[string]any{"domain": domain, "products": products, "web": in.webRan}}
	if len(products) > 0 {
		head.Plain += fmt.Sprintf(" The security %s named %s %s.", map[bool]string{true: "product", false: "products"}[len(products) == 1], map[bool]string{true: "is", false: "are"}[len(products) == 1], join(products))
	}
	if !in.webRan {
		head.Plain += " The website itself was not contacted, so what its responses would show is not included."
	}
	if len(based) == 0 {
		based = []engine.Source{srcNote("", "What shows of the protections of "+domain, "The rows below", "Nothing was identified.")}
	}
	head.Evidence[EvSources] = capSources(based)
	if in.webRan && ext != nil {
		// The requests are listed once, on the headline.
		var sent []external.Sent
		for _, w := range in.webs {
			if len(w.Findings) > 0 {
				if s, ok := w.Findings[0].Evidence["requests"].([]external.Sent); ok {
					sent = append(sent, s...)
				}
			}
		}
		head.Evidence["requests"] = sent
	}
	res.Findings = append([]engine.Finding{head}, rows...)
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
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
func securityFindings(in securityInput) []engine.Finding {
	domain, webRan, webs, edges, vendors, caa, caaAsked := in.domain, in.webRan, in.webs, in.edges, in.vendors, in.caa, in.caaAsked
	hops := webHops(webs)
	// What the sign-in pages gave away counts with the front page: bot
	// defence is often switched on only there.
	pages := loginPages(in.logins, in.loginFront)
	home := len(hops)
	for _, p := range pages {
		for _, h := range p.Hops {
			if h.OK() {
				hops = append(hops, h)
			}
		}
	}
	loginHops, hops := hops[home:], hops[:home:home]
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
		for _, h := range append(append([]external.WebHop{}, hops...), loginHops...) {
			for _, s := range fingerprint(h) {
				if inList(names, s.Name) {
					products = appendNew(products, s.Name)
					src = append(src, webSrc(s.Name, h, s.Lines...))
				}
			}
		}
		return products, capSources(src)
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

	// Sign-in pages: where they are, and so where bot defence was looked for.
	var pageNames []string
	var pageSrc []engine.Source
	for _, p := range pages {
		last := p.Hops[len(p.Hops)-1]
		pageNames = append(pageNames, strings.TrimSuffix(strings.SplitN(strings.TrimPrefix(last.URL, "https://"), "?", 2)[0], "/"))
		pageSrc = append(pageSrc, webSrc("", last, last.Proto+" "+last.StatusText, "Found as "+p.From+": "+p.URL))
	}
	checkedToo := ""
	if len(pages) > 0 {
		checkedToo = fmt.Sprintf(" The front page and %s were checked.", plural(len(pages), "sign-in page", "sign-in pages"))
	}

	// Bot management.
	if f, stop := webless("bots", "Bot management", "a service that blocks automated visitors"); stop {
		out = append(out, f)
	} else if products, src := seen(botProducts); len(products) > 0 {
		// Say so when a product shows only where people sign in.
		var front []string
		for _, h := range hops {
			for _, s := range fingerprint(h) {
				if inList(botProducts, s.Name) {
					front = appendNew(front, s.Name)
				}
			}
		}
		where := ""
		if len(front) == 0 {
			where = " It shows on the sign-in page, not on the front page."
		} else if len(front) < len(products) {
			where = " Some of this shows only on the sign-in page."
		}
		out = append(out, engine.Finding{Severity: SevOK, Title: "Bot management: " + join(products),
			Explanation: "A response from the website carries headers or cookies that this product sets. They show the product is in the path of the request, not how it is configured." + checkedToo,
			Plain:       fmt.Sprintf("The site uses %s to tell automated visitors from people and block the unwanted ones.%s", join(products), where),
			Evidence:    withSources(row("bots", "Bot management", "found", products), src...)})
	} else if r := in.loginRefused; r != nil {
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Bot management: requests refused, product not named",
			Explanation: fmt.Sprintf("%s answered %s to a plain request for a page that does not exist, where a site without such a rule answers 404. Refusing a client that is not a browser is usually a bot-management or firewall rule; nothing in the response names the product."+checkedToo, r.Host, r.StatusText),
			Plain:       "The site turned away dnsview's own request, as it would an automated visitor. That is usually a bot-blocking or firewall rule at work, though nothing shows which product it is.",
			Evidence:    withSources(row("bots", "Bot management", "partial", nil), capSources(append([]engine.Source{webSrc("", *r)}, pageSrc...))...)})
	} else {
		plain := "No bot-blocking service shows itself on the site. One may still be in use: some only show up when they challenge a visitor."
		if len(pages) > 0 {
			plain = fmt.Sprintf("No bot-blocking service shows itself on the front page or on the %s found. One may still be in use: some only show up when they challenge a visitor.", plural(len(pages), "sign-in page", "sign-in pages"))
		}
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Bot management: none visible from outside",
			Explanation: "None of the response headers or cookies matched a bot-management product dnsview knows. A product that marks only suspicious requests, or none at all, would not show here." + checkedToo,
			Plain:       plain,
			Evidence:    withSources(row("bots", "Bot management", "none", nil), capSources(append(all(""), pageSrc...))...)})
	}
	if webRan && len(hops) > 0 {
		const label = "Sign-in pages checked"
		if len(pages) > 0 {
			out = append(out, engine.Finding{Severity: SevOK, Title: fmt.Sprintf("%s: %d found", label, len(pages)),
				Explanation: "Bot defence is often switched on only where people sign in, so these pages were requested as well as the front page. They were found from the sign-in link on the home page, the usual sign-in addresses and the sign-in subdomains that exist. Only the status, headers and certificate of each were read.",
				Plain:       fmt.Sprintf("%s found and checked for bot defence, since that is where it is usually switched on.", capital(plural(len(pages), "sign-in page was", "sign-in pages were"))),
				Evidence:    withSources(row("loginpages", label, "found", capLines(pageNames, 6)), capSources(pageSrc)...)})
		} else {
			var tried []string
			for _, p := range in.logins {
				tried = append(tried, p.URL)
			}
			out = append(out, engine.Finding{Severity: SevInfo, Title: label + ": none found",
				Explanation: "No sign-in link was found on the home page, and none of the usual sign-in addresses or sign-in subdomains answered with a page. A sign-in page at an unusual address, or one a script adds to the page, would not be found.",
				Plain:       "No sign-in page was found for the site, so bot defence could only be looked for on the front page.",
				Evidence: withSources(row("loginpages", label, "none", nil),
					srcNote("", "Sign-in pages of "+domain, "The home page's links and the usual addresses", append([]string{fmt.Sprintf("%d addresses tried, none a sign-in page.", len(tried))}, capLines(tried, 14)...)...))})
		}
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
			plain += fmt.Sprintf(" %s, and it would not be visible from outside if it is switched on.", join(cdns)+map[bool]string{true: " offers one", false: " each offer one"}[len(cdns) == 1])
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
			Plain:       fmt.Sprintf("The site is delivered through %s, %s that can absorb floods of traffic aimed at knocking the site offline.", join(cdns), map[bool]string{true: "a large network", false: "large networks"}[len(cdns) == 1]),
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
		// Further hardening headers are listed, and do not change the count.
		var extra []string
		for _, name := range extraBrowserHeaders {
			if v := last.Headers[name]; len(v) > 0 {
				extra = append(extra, name)
				lines = append(lines, name+": "+strings.Join(v, ", "))
			}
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
		if len(extra) > 0 {
			f.Explanation += " It also sets these further hardening headers: " + join(extra) + "."
		}
		if n == 0 {
			f.Severity = SevWarn
			f.Evidence = withSources(row("browser", "Browser protections", "none", set), webSrc("", last, lines...))
			f.Plain = "The site switches on none of the four browser protections checked. A web developer can add them to guard visitors against common tricks."
		}
		out = append(out, f)
	}

	// The content policy is read from the front page and each sign-in page.
	finals := append([]external.WebHop{}, hops...)
	for _, p := range pages {
		finals = append(finals, p.Hops[len(p.Hops)-1])
	}
	out = append(out, moreSecurityRows(in, hops, finals, row)...)

	if len(others) > 0 {
		out = append(out, engine.Finding{Severity: SevInfo, Title: "Other security services: " + join(others),
			Explanation: "The domain has proved its ownership to these services with a record. That shows an account was set up, not that it is still used.",
			Plain:       fmt.Sprintf("The domain is also registered with %s: %s.", plural(len(others), "other security service", "other security services"), join(others)),
			Evidence:    withSources(row("other", "Other security services", "found", others), otherSrc...)})
	}
	return out
}
