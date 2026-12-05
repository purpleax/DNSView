package checks

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"dnsview/engine"
	"dnsview/external"
)

// extraBrowserHeaders are further response headers that harden a browser;
// they are listed when set but do not count towards the four checked.
var extraBrowserHeaders = []string{"referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy", "cross-origin-embedder-policy"}

// dmarcTag returns one tag of a DMARC record, lower-cased.
func dmarcTag(record, tag string) string {
	for _, part := range strings.Split(record, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), tag) {
			return strings.ToLower(strings.TrimSpace(kv[1]))
		}
	}
	return ""
}

// mailtoDomains returns the domains of the report addresses in a DMARC
// rua or ruf tag.
func mailtoDomains(tag string) []string {
	var out []string
	for _, addr := range strings.Split(tag, ",") {
		addr = strings.TrimPrefix(strings.TrimSpace(addr), "mailto:")
		addr = strings.SplitN(addr, "!", 2)[0]
		if at := strings.LastIndex(addr, "@"); at >= 0 && at < len(addr)-1 {
			out = appendNew(out, addr[at+1:])
		}
	}
	return out
}

// moreSecurityRows are the rows read from the lookups made for the security
// section alone, and from parts of the website's response the other rows do
// not use.
func moreSecurityRows(in securityInput, hops, finals []external.WebHop, row func(key, label, state string, products []string) map[string]any) []engine.Finding {
	var out []engine.Finding
	domain := in.domain

	// Forged-mail policy: the DMARC record, and who its reports go to.
	if in.dmarcAsked {
		record := ""
		for _, rec := range in.dmarc.Answers {
			if t := strings.ReplaceAll(strings.Trim(rec.Data, `"`), `" "`, ""); rec.Type == "TXT" && strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
				record = t
			}
		}
		const label = "Forged-mail policy"
		var processors []string
		for _, d := range append(mailtoDomains(dmarcTag(record, "rua")), mailtoDomains(dmarcTag(record, "ruf"))...) {
			if name := ruleBySuffix(dmarcProcessors, d); name != "" {
				processors = appendNew(processors, name)
			}
		}
		watched := ""
		if len(processors) > 0 {
			watched = fmt.Sprintf(" Reports about mail sent in its name go to %s, a service that watches for misuse.", join(processors))
		}
		switch policy := dmarcTag(record, "p"); {
		case in.dmarc.Error != "":
			out = append(out, engine.Finding{Severity: SevInfo, Title: label + ": could not be read",
				Explanation: "The lookup of the domain's DMARC record failed: " + in.dmarc.Error,
				Plain:       "It could not be checked whether the domain tells mail systems to reject email that fakes its name.",
				Evidence:    withSources(row("forgery", label, "unknown", nil), src(in.dmarc))})
		case record == "":
			out = append(out, engine.Finding{Severity: SevInfo, Title: label + ": none published",
				Explanation: fmt.Sprintf("_dmarc.%s has no DMARC record, so receiving mail systems are given no instruction about mail that fails its checks. The Email section judges this.", domain),
				Plain:       "The domain does not tell mail systems what to do with email that fakes its name, so forged messages may be delivered.",
				Evidence:    withSources(row("forgery", label, "none", nil), src(in.dmarc))})
		case policy == "reject" || policy == "quarantine":
			does := map[string]string{"reject": "refuse", "quarantine": "set aside as spam"}[policy]
			out = append(out, engine.Finding{Severity: SevOK, Title: fmt.Sprintf("%s: %s", label, policy),
				Explanation: fmt.Sprintf("The DMARC record at _dmarc.%s sets p=%s, so receivers are asked to %s mail that fails SPF and DKIM for this domain.", domain, policy, does),
				Plain:       fmt.Sprintf("The domain tells mail systems to %s email that fakes its name.%s", does, watched),
				Evidence:    withSources(row("forgery", label, "found", append([]string{"p=" + policy}, processors...)), src(in.dmarc))})
		default:
			out = append(out, engine.Finding{Severity: SevInfo, Title: label + ": monitoring only",
				Explanation: fmt.Sprintf("The DMARC record at _dmarc.%s sets p=%s, which asks receivers to report mail that fails its checks but still deliver it. The Email section judges this.", domain, orNone([]string{policy})),
				Plain:       "The domain asks to be told about email that fakes its name but does not ask for it to be blocked." + watched,
				Evidence:    withSources(row("forgery", label, "partial", append([]string{"p=" + policy}, processors...)), src(in.dmarc))})
		}
	}

	// Signed DNS answers, from the DNSSEC check's verdict.
	for _, r := range in.dnssec {
		if len(r.Findings) == 0 {
			continue
		}
		const label = "Signed DNS answers"
		f := r.Findings[0]
		state, sev := "found", SevOK
		plain := "The domain's DNS answers are signed (DNSSEC), so a visitor cannot be sent to a fake copy of the site by a forged answer."
		if _, unsigned := f.Evidence["unsigned_at"]; unsigned {
			state, sev = "none", SevInfo
			plain = "The domain's DNS answers are not signed. That is common; signing (DNSSEC) is an optional protection against forged answers."
		} else if f.Severity != SevOK {
			state, sev = "partial", SevInfo
			plain = "The domain's DNS answers are meant to be signed, but the check did not pass. The DNS section has the detail."
		}
		out = append(out, engine.Finding{Severity: sev, Title: label + ": " + f.Title,
			Explanation: "This is the verdict of the DNSSEC check, which the DNS section shows in full with every key and signature it read.",
			Plain:       plain,
			Evidence:    withSources(row("dnssec", label, state, nil), capTo(sourcesIn(f), 6)...)})
		break
	}

	// Encryption: the protocol version and certificate of the last response.
	if len(hops) > 0 {
		last := hops[len(hops)-1]
		if last.TLS != "" && last.Cert != nil {
			const label = "Encryption"
			c := last.Cert
			days := int(time.Until(c.NotAfter).Hours() / 24)
			lines := []string{"Protocol: " + last.TLS, "Certificate issued by: " + c.Issuer, "Key: " + c.Key, "Valid until: " + ExpiryText(c.NotAfter)}
			f := engine.Finding{Severity: SevOK, Title: fmt.Sprintf("%s: %s, certificate from %s", label, last.TLS, issuerName(c.Issuer)),
				Explanation: fmt.Sprintf("%s negotiated %s and presented a certificate with a %s key, valid until %s.", last.Host, last.TLS, c.Key, ExpiryText(c.NotAfter)),
				Plain:       fmt.Sprintf("Connections to the site are encrypted with a current standard, and its security certificate is valid for another %s.", plural(days, "day", "days")),
				Evidence:    withSources(row("encryption", label, "found", []string{last.TLS, issuerName(c.Issuer)}), webSrc("", last, lines...))}
			old := last.TLS == "TLS 1.0" || last.TLS == "TLS 1.1" || strings.HasPrefix(last.TLS, "SSL")
			switch {
			case last.CertProblem != "":
				f.Severity = SevWarn
				f.Title = label + ": the certificate would be refused"
				f.Explanation = "A browser would not accept the certificate: " + last.CertProblem
				f.Plain = "The site's security certificate has a problem that makes browsers warn visitors away. The Website section has the detail."
				f.Evidence = withSources(row("encryption", label, "partial", []string{last.TLS}), webSrc("", last, append(lines, "Problem: "+last.CertProblem)...))
			case old:
				f.Severity = SevWarn
				f.Plain = fmt.Sprintf("Connections to the site use an outdated encryption standard (%s) that modern browsers are dropping. The web server should be updated.", last.TLS)
				f.Evidence = withSources(row("encryption", label, "partial", []string{last.TLS}), webSrc("", last, lines...))
			}
			out = append(out, f)
		}

		// Cookie flags on every response.
		var names, weak []string
		var lines []string
		for _, h := range hops {
			for _, v := range h.Headers["set-cookie"] {
				name := strings.TrimSpace(strings.SplitN(v, "=", 2)[0])
				if name == "" || inList(names, name) {
					continue
				}
				names = append(names, name)
				low := strings.ToLower(v)
				var flags, lacks []string
				for _, fl := range []string{"secure", "httponly", "samesite"} {
					if strings.Contains(low, "; "+fl) || strings.Contains(low, ";"+fl) {
						flags = append(flags, fl)
					} else if fl != "samesite" {
						lacks = append(lacks, fl)
					}
				}
				if len(lacks) > 0 {
					weak = append(weak, name)
				}
				lines = append(lines, fmt.Sprintf("%s: %s", name, orNone(flags)))
			}
		}
		if len(names) > 0 {
			const label = "Cookie protections"
			sort.Strings(lines)
			f := engine.Finding{Severity: SevOK, Title: fmt.Sprintf("%s: all %d cookies are marked Secure and HttpOnly", label, len(names)),
				Explanation: "Every cookie the site set on this visit carries the Secure and HttpOnly flags, so it is sent only over an encrypted connection and cannot be read by a script on the page.",
				Plain:       fmt.Sprintf("The %s the site set on this visit are all protected against being read in transit or by scripts.", plural(len(names), "cookie", "cookies")),
				Evidence:    withSources(row("cookies", label, "found", nil), webSrc("", last, lines...))}
			if len(weak) > 0 {
				f.Severity = SevInfo
				f.Title = fmt.Sprintf("%s: %d of %d cookies lack Secure or HttpOnly", label, len(weak), len(names))
				f.Explanation = fmt.Sprintf("These cookies were set without one of the two flags: %s. That is fine for a cookie a script is meant to read or that holds nothing private; it matters for a cookie that keeps someone signed in.", join(weak))
				f.Plain = fmt.Sprintf("Some cookies the site set on this visit (%d of %d) lack a protective setting. That only matters for cookies that keep someone signed in, which a web developer can check.", len(weak), len(names))
				f.Evidence = withSources(row("cookies", label, "partial", nil), webSrc("", last, lines...))
			}
			out = append(out, f)
		}
	}

	if len(hops) > 0 {
		out = append(out, policyRows(append([]external.WebHop{hops[len(hops)-1]}, finals[len(hops):]...), row)...)
	}

	// Sign-in: where the usual sign-in subdomains lead.
	if len(in.signin) > 0 {
		const label = "Sign-in provider"
		var providers, live []string
		var srcsFound, srcsAll []engine.Source
		for _, q := range in.signin {
			name := strings.SplitN(q.Question, " ", 2)[0]
			named := ""
			for _, rec := range q.Answers {
				if rec.Type == "CNAME" {
					if n := ruleBySuffix(identityHosts, rec.Data); n != "" {
						named = n
					}
				}
			}
			if len(q.Answers) > 0 {
				live = append(live, bare(name))
				srcsAll = append(srcsAll, src(q))
			}
			if named != "" {
				providers = appendNew(providers, named)
				srcsFound = append(srcsFound, srcFor(named, q))
			}
		}
		// A sign-in link on the home page that leaves the domain names
		// the provider directly.
		for _, host := range in.loginElsewhere {
			if named := ruleBySuffix(identityHosts, host); named != "" {
				providers = appendNew(providers, named)
				srcsFound = append(srcsFound, srcNote(named, "Where the home page's sign-in link leads", "The home page of "+domain, host))
			}
		}
		switch {
		case len(providers) > 0:
			out = append(out, engine.Finding{Severity: SevOK, Title: label + ": " + join(providers),
				Explanation: "A sign-in subdomain of the domain is an alias to this identity provider's service, or the home page's sign-in link leads to it.",
				Plain:       fmt.Sprintf("Sign-in for the domain is handled by %s, which %s in identity.", join(providers), map[bool]string{true: "specialises", false: "specialise"}[len(providers) == 1]),
				Evidence:    withSources(row("signin", label, "found", providers), srcsFound...)})
		case len(live) > 0:
			out = append(out, engine.Finding{Severity: SevInfo, Title: label + ": none recognised",
				Explanation: fmt.Sprintf("These sign-in names exist but do not lead to an identity provider dnsview knows: %s. The sign-in may be the site's own, or a provider used without a custom domain.", join(live)),
				Plain:       "The domain has sign-in pages, but they do not point at a specialist identity service that can be recognised from outside.",
				Evidence:    withSources(row("signin", label, "none", nil), capTo(srcsAll, 8)...)})
		default:
			out = append(out, engine.Finding{Severity: SevInfo, Title: label + ": no sign-in subdomain found",
				Explanation: fmt.Sprintf("None of the usual names exists under %s: %s. A sign-in page under another name, or on the main site, would not show here.", domain, strings.Join(signinNames, ", ")),
				Plain:       "No separate sign-in address was found for the domain under the usual names, so nothing can be said about who handles its sign-in.",
				Evidence: withSources(row("signin", label, "none", nil),
					srcNote("", strings.Join(signinNames, ", ")+" under "+domain, "The system resolver", "None of these names has an address."))})
		}
	}

	// Security contact: security.txt.
	if in.contact != nil {
		const label = "Security contact"
		h := *in.contact
		var contacts, kept []string
		expires := ""
		for _, line := range strings.Split(h.Text, "\n") {
			line = strings.TrimSpace(line)
			low := strings.ToLower(line)
			switch {
			case strings.HasPrefix(low, "contact:"):
				contacts = append(contacts, strings.TrimSpace(line[len("contact:"):]))
				kept = append(kept, line)
			case strings.HasPrefix(low, "expires:"):
				expires = strings.TrimSpace(line[len("expires:"):])
				kept = append(kept, line)
			case strings.HasPrefix(low, "policy:"), strings.HasPrefix(low, "hiring:"), strings.HasPrefix(low, "acknowledgments:"), strings.HasPrefix(low, "encryption:"), strings.HasPrefix(low, "preferred-languages:"), strings.HasPrefix(low, "canonical:"):
				kept = append(kept, line)
			}
		}
		// A page that is not a security.txt, such as a site's "not found"
		// page served with a 200, has no Contact line.
		if h.OK() && h.Status == 200 && len(contacts) > 0 {
			f := engine.Finding{Severity: SevOK, Title: fmt.Sprintf("%s: security.txt lists %s", label, plural(len(contacts), "contact", "contacts")),
				Explanation: fmt.Sprintf("%s publishes a security.txt file, the standard place to say how to report a security problem.", h.Host),
				Plain:       "The site publishes how to report a security problem to it, which helps researchers reach the right people.",
				Evidence:    withSources(row("contact", label, "found", capLines(contacts, 4)), webSrc("", h, capLines(kept, 12)...))}
			if when, err := time.Parse(time.RFC3339, expires); err == nil && when.Before(time.Now()) {
				f.Severity = SevInfo
				f.Title = label + ": security.txt has expired"
				f.Plain = "The site publishes how to report a security problem, but the notice is past its own expiry date and should be refreshed."
				f.Evidence = withSources(row("contact", label, "partial", capLines(contacts, 4)), webSrc("", h, capLines(kept, 12)...))
			}
			out = append(out, f)
		} else {
			answer := "No response: " + h.Error
			if h.OK() {
				answer = h.Proto + " " + h.StatusText
				if h.Status == 200 {
					answer += ", but the file has no Contact line"
				}
			}
			out = append(out, engine.Finding{Severity: SevInfo, Title: label + ": no security.txt",
				Explanation: fmt.Sprintf("%s does not publish a security.txt file at the standard address. The file is optional; it tells someone who finds a security problem where to report it.", domain),
				Plain:       "The site does not publish a standard notice saying how to report a security problem. Adding one is optional and quick.",
				Evidence:    withSources(row("contact", label, "none", nil), webSrc("", h, answer))})
		}
	}
	return out
}

// policyRows reads the site's content security policy, and the addresses
// its browser reports go to, for the services they name.
func policyRows(hops []external.WebHop, row func(key, label, state string, products []string) map[string]any) []engine.Finding {
	last := hops[0]
	found := map[string][]string{}
	lines := map[string][]string{}
	for _, page := range hops {
		for _, name := range []string{"content-security-policy", "content-security-policy-report-only", "report-to", "reporting-endpoints", "nel"} {
			for _, v := range page.Headers[name] {
				policyMarks(page, name, v, found, lines)
			}
		}
	}
	return policyFindings(last, found, lines, row)
}

// policyMarks files the services one header value names.
func policyMarks(page external.WebHop, name, v string, found, lines map[string][]string) {
	low := strings.ToLower(v)
	for _, p := range policyHosts {
		kind := p.Kind
		if kind == "identity" {
			kind = "captcha"
		}
		// A reporting service counts only where reports are sent.
		if p.Kind == "reporting" && strings.HasPrefix(name, "content-security-policy") && !strings.Contains(low, "report-uri") && !strings.Contains(low, "report-to") {
			continue
		}
		for _, m := range p.Marks {
			if i := strings.Index(low, m); i >= 0 && (i == 0 || strings.ContainsRune("./ \"'=", rune(low[i-1]))) {
				found[kind] = appendNew(found[kind], p.Name)
				lines[kind] = appendNew(lines[kind], fmt.Sprintf("%s: %s names %s", page.URL, name, m))
				break
			}
		}
	}
}

func policyFindings(last external.WebHop, found, lines map[string][]string, row func(key, label, state string, products []string) map[string]any) []engine.Finding {
	var out []engine.Finding
	if names := found["captcha"]; len(names) > 0 {
		const label = "Human and identity checks"
		out = append(out, engine.Finding{Severity: SevOK, Title: label + ": " + join(names),
			Explanation: "The site's content security policy allows the browser to load from these services, which a site does only when its pages use them. Which pages use them does not show.",
			Plain:       fmt.Sprintf("The site uses %s to check that a visitor is a real person, for example on a sign-in or checkout form.", join(names)),
			Evidence:    withSources(row("captcha", label, "found", names), webSrc("", last, lines["captcha"]...))})
	}
	if names := found["bots"]; len(names) > 0 {
		const label = "Bot defence scripts"
		out = append(out, engine.Finding{Severity: SevOK, Title: label + ": " + join(names),
			Explanation: "The site's content security policy allows the browser to load from these bot-defence services, which a site does only when its pages run their script.",
			Plain:       fmt.Sprintf("The site's pages are set up to load %s, a service that tells automated visitors from real ones.", join(names)),
			Evidence:    withSources(row("botscripts", label, "found", names), webSrc("", last, lines["bots"]...))})
	}
	if names := found["reporting"]; len(names) > 0 {
		const label = "Browser-policy monitoring"
		out = append(out, engine.Finding{Severity: SevOK, Title: label + ": " + join(names),
			Explanation: "The site asks browsers to send reports of policy violations and connection errors to this service, so its owner hears when something a visitor's browser blocked.",
			Plain:       fmt.Sprintf("The site has browsers report blocked or suspicious activity to %s, so its owner is told about problems visitors hit.", join(names)),
			Evidence:    withSources(row("reporting", label, "found", names), webSrc("", last, lines["reporting"]...))})
	}
	return out
}
