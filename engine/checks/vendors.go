package checks

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// TagVendor marks the lookups of the vendor footprint.
const TagVendor = "vendor"

// VendorsRequest asks which companies a domain depends on, as far as its
// public DNS records show.
type VendorsRequest struct {
	Name string `json:"name"`
}

// Vendor is one company found, and the record that gave it away.
type Vendor struct {
	Service string `json:"service"`
	// Role is "dns", "mail" (receives the domain's mail), "sender" (allowed
	// to send mail as the domain) or "verified" (the domain proved its
	// ownership to the service).
	Role string `json:"role"`
	// Records are the DNS records that gave it away, as published.
	Records []string `json:"records"`
}

type vendorRule struct {
	Name  string
	Marks []string
}

// mailHosts maps the domains mail providers run their MX hosts under. This
// list, senders and verifiers were checked against the vendors'
// documentation on 5 December 2026. Many vendors show their TXT value only
// inside their own console, so most of verifiers could not be confirmed
// that way; nothing found contradicted an entry that was kept. Mailchimp,
// Help Scout and Shopify no longer ask for an SPF include, and stay in
// senders because old records still carry one.
var mailHosts = []vendorRule{
	{"Google Workspace", []string{"google.com", "googlemail.com"}},
	{"Microsoft 365", []string{"outlook.com", "mx.microsoft"}},
	{"Proofpoint", []string{"pphosted.com", "ppe-hosted.com"}},
	{"Mimecast", []string{"mimecast.com", "mimecast.co.za", "mimecast-offshore.com"}},
	{"Barracuda", []string{"barracudanetworks.com"}},
	{"Cisco Secure Email", []string{"iphmx.com"}},
	{"Symantec Email Security", []string{"messagelabs.com"}},
	{"Forcepoint", []string{"mailcontrol.com"}},
	{"Trend Micro Email Security", []string{"tmes.trendmicro.com", "tmes.trendmicro.eu", "tmes-anz.trendmicro.com", "tmes-sg.trendmicro.com", "tmes-in.trendmicro.com", "tmes-uae.trendmicro.com", "tmes-uk.trendmicro.com", "tmes-ca.trendmicro.com", "tmes-za.trendmicro.com", "tmes-id.trendmicro.com", "tmems-jp.trendmicro.com"}},
	{"Sophos Email", []string{"prod.hydra.sophos.com", "ctr.sophos.com"}},
	{"Hornetsecurity", []string{"hornetsecurity.com"}},
	{"SpamTitan", []string{"spamtitan.com"}},
	{"Trustwave MailMarshal", []string{"mailmarshal.cloud"}},
	{"Vade", []string{"cloud.vadesecure.com"}},
	{"Cloudflare Email Security", []string{"mxrecord.io", "mxrecord.mx", "area1.cloudflare.net"}},
	{"MailRoute", []string{"mailroute.net"}},
	{"SpamExperts", []string{"spamexperts.com", "spamexperts.eu", "spamexperts.net", "antispamcloud.com"}},
	{"Mailprotector", []string{"inbound.emailservice.io", "inbound.emailservice.co", "inbound.emailservice.cc"}},
	{"Zoho Mail", []string{"zoho.com", "zoho.eu"}},
	{"Fastmail", []string{"messagingengine.com"}},
	{"Proton Mail", []string{"protonmail.ch"}},
	{"iCloud Mail", []string{"icloud.com"}},
	{"Amazon SES", []string{"amazonaws.com"}},
	{"Mailgun", []string{"mailgun.org"}},
	{"Cloudflare Email Routing", []string{"mx.cloudflare.net"}},
	{"Porkbun", []string{"porkbun.com"}},
	{"Namecheap", []string{"privateemail.com", "registrar-servers.com"}},
	{"GoDaddy", []string{"secureserver.net"}},
	{"Rackspace Email", []string{"emailsrvr.com"}},
	{"Yandex Mail", []string{"yandex.net", "yandex.ru"}},
	{"IONOS", []string{"ionos.com", "kundenserver.de"}},
	{"OVHcloud", []string{"ovh.net", "ovh.ca"}},
	{"Gandi", []string{"gandi.net"}},
	{"Migadu", []string{"migadu.com"}},
}

// senders maps the domains named in SPF includes to the service that
// sends mail from them.
var senders = []vendorRule{
	{"Google Workspace", []string{"_spf.google.com"}},
	{"Microsoft 365", []string{"spf.protection.outlook.com"}},
	{"Amazon SES", []string{"amazonses.com"}},
	{"SendGrid", []string{"sendgrid.net"}},
	{"Mailgun", []string{"mailgun.org"}},
	{"Mailchimp", []string{"servers.mcsv.net"}},
	{"Mailchimp Transactional", []string{"mandrillapp.com"}},
	{"Salesforce", []string{"_spf.salesforce.com"}},
	{"Salesforce Marketing Cloud", []string{"exacttarget.com"}},
	{"Pardot", []string{"pardot.com"}},
	{"Marketo", []string{"mktomail.com"}},
	{"HubSpot", []string{"hubspotemail.net", "hubspot.com"}},
	{"Zendesk", []string{"zendesk.com"}},
	{"Freshdesk", []string{"freshdesk.com", "freshemail.io"}},
	{"Help Scout", []string{"helpscoutemail.com"}},
	{"Postmark", []string{"mtasv.net"}},
	{"SparkPost", []string{"sparkpostmail.com"}},
	{"Mailjet", []string{"mailjet.com"}},
	{"Brevo", []string{"sendinblue.com", "brevo.com"}},
	{"Zoho Mail", []string{"zoho.com", "zoho.eu", "zohomail.com"}},
	{"Proofpoint", []string{"pphosted.com", "ppe-hosted.com"}},
	{"Mimecast", []string{"mimecast.com"}},
	{"Atlassian", []string{"atlassian.net"}},
	{"Shopify", []string{"shopify.com"}},
	{"DocuSign", []string{"docusign.net"}},
	{"Qualtrics", []string{"qualtrics.com"}},
	{"Firebase", []string{"firebasemail.com"}},
	{"Fastmail", []string{"messagingengine.com"}},
	{"Proton Mail", []string{"protonmail.ch"}},
	{"iCloud Mail", []string{"icloud.com"}},
	{"GoDaddy", []string{"secureserver.net"}},
	{"Rackspace Email", []string{"emailsrvr.com"}},
	{"Migadu", []string{"migadu.com"}},
	{"Cloudflare Email Routing", []string{"_spf.mx.cloudflare.net"}},
	{"Namecheap", []string{"privateemail.com"}},
	{"Porkbun", []string{"_spf.porkbun.com"}},
	{"IONOS", []string{"ionos.com"}},
	{"Gandi", []string{"_mailcust.gandi.net"}},
	{"Barracuda", []string{"barracudanetworks.com"}},
	{"Trend Micro Email Security", []string{"tmes.trendmicro.com", "tmes.trendmicro.eu", "tmes-anz.trendmicro.com", "tmes-sg.trendmicro.com", "tmes-in.trendmicro.com", "tmes-uae.trendmicro.com", "tmes-uk.trendmicro.com", "tmes-ca.trendmicro.com", "tmes-za.trendmicro.com", "tmes-id.trendmicro.com", "tmems-jp.trendmicro.com"}},
	{"Sophos Email", []string{"prod.hydra.sophos.com", "ctr.sophos.com"}},
	{"Hornetsecurity", []string{"spf.hornetsecurity.com"}},
	{"Trustwave MailMarshal", []string{"mailmarshal.cloud"}},
	{"Vade", []string{"spf.cloud.vadesecure.com"}},
	{"MailRoute", []string{"spf.mailroute.net"}},
	{"Mailprotector", []string{"emailservice.io"}},
	{"Symantec Email Security", []string{"spf.messagelabs.com"}},
	{"Egress Defend", []string{"defend.egress.com"}},
}

// verifiers maps the start of a TXT record to the service a domain proves
// its ownership to with it. Matching ignores case.
var verifiers = []vendorRule{
	{"Google", []string{"google-site-verification="}},
	{"Microsoft 365", []string{"ms="}},
	{"Meta", []string{"facebook-domain-verification="}},
	{"Apple", []string{"apple-domain-verification="}},
	{"Atlassian", []string{"atlassian-domain-verification=", "atlassian-sending-domain-verification="}},
	{"Atlassian Statuspage", []string{"status-page-domain-verification="}},
	{"Adobe", []string{"adobe-idp-site-verification="}},
	{"DocuSign", []string{"docusign="}},
	{"Stripe", []string{"stripe-verification="}},
	{"Zoom", []string{"zoom-domain-verification=", "zoom_verify_"}},
	{"Slack", []string{"slack-domain-verification="}},
	{"HubSpot", []string{"hubspot-developer-verification="}},
	{"OneTrust", []string{"onetrust-domain-verification="}},
	{"Miro", []string{"miro-verification="}},
	{"OpenAI", []string{"openai-domain-verification="}},
	{"Anthropic", []string{"anthropic-domain-verification"}},
	{"Dropbox", []string{"dropbox-domain-verification="}},
	{"Box", []string{"box-domain-verification="}},
	{"Cisco Webex", []string{"cisco-ci-domain-verification=", "webexdomainverification."}},
	{"Have I Been Pwned", []string{"have-i-been-pwned-verification="}},
	{"GlobalSign", []string{"globalsign-domain-verification=", "_globalsign-domain-verification="}},
	{"Yandex", []string{"yandex-verification:"}},
	{"MongoDB", []string{"mongodb-site-verification="}},
	{"TeamViewer", []string{"teamviewer-sso-verification="}},
	{"Canva", []string{"canva-site-verification="}},
	{"Pinterest", []string{"pinterest-site-verification="}},
	{"KnowBe4", []string{"knowbe4-site-verification="}},
	{"Citrix", []string{"citrix-verification-code="}},
	{"Fastly", []string{"fastly-domain-delegation"}},
	{"Shopify", []string{"shopify-verification-code="}},
	{"Zapier", []string{"zapier-domain-verification-challenge="}},
	{"Airtable", []string{"airtable-verification="}},
	{"Ahrefs", []string{"ahrefs-site-verification_"}},
	{"Detectify", []string{"detectify-verification="}},
	{"Wiz", []string{"wiz-domain-verification="}},
	{"1Password", []string{"1password-site-verification="}},
	{"Jamf", []string{"jamf-site-verification="}},
	{"Duo", []string{"duo_sso_verification="}},
	{"Netskope", []string{"netskope-domain-verification="}},
	{"Cisco Webex", []string{"cisco-ci-domain-verification="}},
	{"Mail.ru", []string{"mailru-domain:"}},
	{"Proton", []string{"protonmail-verification="}},
	{"Brevo", []string{"brevo-code:"}},
	{"Mailchimp Transactional", []string{"mandrill_verify."}},
}

// mailHost names the provider an MX host belongs to. Amazon SES receives
// mail at inbound-smtp.<region>.amazonaws.com; any other name under
// amazonaws.com is a customer's own server, not SES.
func mailHost(host string) string {
	name := ruleBySuffix(mailHosts, host)
	if name == "Amazon SES" && !strings.HasPrefix(strings.ToLower(bare(host)), "inbound-smtp.") {
		return ""
	}
	return name
}

func ruleBySuffix(rules []vendorRule, host string) string {
	host = strings.ToLower(bare(host))
	for _, r := range rules {
		for _, s := range r.Marks {
			if host == s || strings.HasSuffix(host, "."+s) {
				return r.Name
			}
		}
	}
	return ""
}

// spfIncludes returns the domains an SPF record hands over to.
func spfIncludes(record string) []string {
	var out []string
	for _, term := range strings.Fields(record) {
		t := strings.ToLower(strings.TrimLeft(term, "+-~?"))
		for _, p := range []string{"include:", "redirect="} {
			if strings.HasPrefix(t, p) && len(t) > len(p) {
				out = append(out, strings.TrimSuffix(t[len(p):], "."))
			}
		}
	}
	return out
}

// ValidateVendors checks the input; nothing is sent until it passes.
func ValidateVendors(req VendorsRequest) error {
	_, err := subdomainTarget(req.Name)
	return err
}

// Vendors reads a domain's NS, MX and TXT records through the system
// resolver and names the companies they point to: who runs its DNS, who
// receives its mail, who may send mail as it, and which services it has
// proved its ownership to. The lists it matches against are built in.
// A name below a registered domain is read at the registered domain, where
// these records live.
func Vendors(ctx context.Context, e *engine.Engine, req VendorsRequest, emit func(engine.Query)) (*engine.Result, error) {
	domain, err := subdomainTarget(req.Name)
	if err != nil {
		return nil, err
	}
	entered := domain
	if org := bare(registeredDomain(domain)); org != "" {
		domain = org
	}
	system, err := e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem})
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "vendors", Target: entered, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	r := &edgeRun{ctx: ctx, e: e, c: &collector{emit: emit}, system: system}
	fqdn := canon(domain)

	var found []Vendor
	seen := map[string]int{}
	// proofs holds, for each company found, the question and the answer
	// record it was recognised from.
	proofs := map[int][]engine.Source{}
	add := func(service, role, record string, q engine.Query, hint, answer string) {
		if service == "" {
			return
		}
		i, ok := seen[role+"\x00"+service]
		if !ok {
			i = len(found)
			seen[role+"\x00"+service] = i
			found = append(found, Vendor{Service: service, Role: role})
		}
		found[i].Records = append(found[i].Records, record)
		what := service
		if hint != "" {
			what += " (" + hint + ")"
		}
		proofs[i] = append(proofs[i], engine.Source{For: what, Asked: q.Question, Of: askedOf(q), Answer: []string{answer}})
	}
	failed := 0

	ns := r.sys(fqdn, dns.TypeNS, TagVendor)
	var nsHosts []string
	for _, rec := range ns.Answers {
		if rec.Type == "NS" {
			nsHosts = append(nsHosts, bare(rec.Data))
			add(dnsHostOf(rec.Data), "dns", domain+" NS "+bare(rec.Data), ns, "", recordText(rec))
		}
	}
	mx := r.sys(fqdn, dns.TypeMX, TagVendor)
	var mxHosts []string
	for _, rec := range mx.Answers {
		if rec.Type != "MX" {
			continue
		}
		f := strings.Fields(rec.Data)
		host := bare(f[len(f)-1])
		if host == "" {
			continue // a null MX: the domain takes no mail
		}
		mxHosts = append(mxHosts, host)
		add(mailHost(host), "mail", domain+" MX "+strings.TrimSuffix(rec.Data, "."), mx, "", recordText(rec))
	}
	tx := r.sys(fqdn, dns.TypeTXT, TagVendor)
	var includes, unknownTXT, unknownFull []string
	if m := tx.Message(); m != nil {
		for _, rr := range m.Answer {
			t, ok := rr.(*dns.TXT)
			if !ok {
				continue
			}
			text := strings.TrimSpace(strings.Join(t.Txt, ""))
			full := fmt.Sprintf("%s %d TXT %s", t.Hdr.Name, t.Hdr.TTL, strconv.Quote(text))
			low := strings.ToLower(text)
			if strings.HasPrefix(low, "v=spf1") {
				for _, inc := range spfIncludes(text) {
					includes = append(includes, inc)
					add(ruleBySuffix(senders, inc), "sender", "include:"+inc+" in "+domain+" TXT "+strconv.Quote(text), tx, "include:"+inc, full)
				}
				continue
			}
			matched := false
			for _, v := range verifiers {
				for _, p := range v.Marks {
					if strings.HasPrefix(low, p) {
						add(v.Name, "verified", domain+" TXT "+strconv.Quote(text), tx, "", full)
						matched = true
					}
				}
			}
			if !matched && !strings.HasPrefix(low, "v=") {
				unknownTXT = append(unknownTXT, domain+" TXT "+strconv.Quote(text))
				unknownFull = append(unknownFull, full)
			}
		}
	}
	for _, q := range []engine.Query{ns, mx, tx} {
		if !q.OK() {
			failed++
		}
	}
	res.Queries = r.c.qs
	res.DurationMS = time.Since(start).Milliseconds()

	by := func(role string) []string {
		var out []string
		for _, v := range found {
			if v.Role == role {
				out = append(out, v.Service)
			}
		}
		return out
	}
	// proof lists, for one role, the record behind each company. With no
	// company recognised it is the whole answer the role was read from.
	proof := func(role string, q engine.Query) []engine.Source {
		var out []engine.Source
		for i, v := range found {
			if v.Role == role {
				out = append(out, proofs[i]...)
			}
		}
		if out == nil {
			out = srcs(q)
		}
		return out
	}
	names := map[string]bool{}
	for _, v := range found {
		names[v.Service] = true
	}
	if found == nil {
		found = []Vendor{}
	}
	sort.Strings(unknownTXT)
	ev := map[string]any{"domain": domain, "entered": entered, "vendors": found, "nameservers": nsHosts, "mail_servers": mxHosts,
		"spf_includes": includes, "other_txt": unknownTXT}
	head := engine.Finding{Severity: SevInfo, Evidence: withSources(ev, srcs(ns, mx, tx)...),
		Title: fmt.Sprintf("%s found in the DNS records of %s", capital(plural(len(names), "company", "companies")), domain),
		Explanation: "These are the companies the domain's public records point to. The records show a relationship exists, not how much it is used: a verification record can outlive the account it was made for. " +
			"Companies are recognised from a list built into dnsview, so one it does not know is not named."}
	head.Plain = fmt.Sprintf("%s uses %s for things such as its website address book, email and online accounts. The lines below say which company does what.", domain, plural(len(names), "outside company", "outside companies"))
	if len(names) == 0 {
		head.Plain = fmt.Sprintf("No outside company could be recognised from the public records of %s. Companies not on the built-in list are not named.", domain)
	}
	if entered != domain {
		head.Explanation += fmt.Sprintf(" These records live at the registered domain, so %s was read and not %s.", domain, entered)
	}
	if failed == 3 {
		head.Severity, head.Title = SevError, fmt.Sprintf("Could not read the DNS records of %s", domain)
		head.Explanation = "None of the three lookups (NS, MX and TXT) got an answer from the system resolver: " + ns.Error
		head.Plain = fmt.Sprintf("The public records of %s could not be read this time, so no companies could be listed. Run the check again; if it keeps failing, this Mac's network connection may be the cause.", domain)
	}
	res.Findings = append(res.Findings, head)
	if failed == 3 {
		return res, nil
	}

	plainFor := map[string][3]string{
		"dns":    {"The domain's address book, which tells the internet where its website and email live, is run by %s.", "The domain's address book is run by a company this check does not recognise.", "No company running the domain's address book could be found."},
		"mail":   {"Incoming email for the domain is handled by %s.", "Incoming email for the domain is handled by a company this check does not recognise.", "Nothing is set up to receive email for the domain."},
		"sender": {"These services are allowed to send email in the domain's name: %s.", "The domain allows other services to send email in its name, but none is one this check recognises.", "No outside service is allowed to send email in the domain's name."},
	}
	line := func(role, title, none string, raw []string, rawWhat string, q engine.Query) {
		got := by(role)
		f := engine.Finding{Code: "vendors." + role, Severity: SevInfo, Evidence: map[string]any{EvSources: proof(role, q), "records": raw}}
		switch {
		case len(got) > 0:
			f.Severity = SevOK
			f.Title = title + ": " + strings.Join(got, ", ")
			f.Explanation = fmt.Sprintf("Recognised from %s.", plural(len(raw), rawWhat, rawWhat+"s"))
			f.Plain = fmt.Sprintf(plainFor[role][0], join(got))
		case len(raw) > 0:
			f.Title = title + ": not recognised"
			f.Explanation = fmt.Sprintf("The domain has %s, but none belongs to a company dnsview knows: %s.", plural(len(raw), rawWhat, rawWhat+"s"), strings.Join(raw, ", "))
			f.Plain = plainFor[role][1]
		default:
			f.Title = title + ": " + none
			f.Explanation = fmt.Sprintf("%s has no %s.", domain, rawWhat)
			f.Plain = plainFor[role][2]
		}
		if raw == nil {
			f.Evidence["records"] = []string{}
		}
		res.Findings = append(res.Findings, f)
	}
	line("dns", "DNS hosting", "none found", nsHosts, "nameserver", ns)
	line("mail", "Receives mail", "nothing does", mxHosts, "mail server", mx)
	line("sender", "May send mail as the domain", "nobody else", includes, "SPF include", tx)
	if got := by("verified"); len(got) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Code: "vendors.verified", Severity: SevOK,
			Title:       "Ownership proved to: " + strings.Join(got, ", "),
			Plain:       fmt.Sprintf("The domain's owner has linked it to %s: %s. A link can remain after an account is closed, so this shows a relationship existed, not that it is still in use.", plural(len(got), "service", "services"), join(got)),
			Explanation: "Each of these services asks for a TXT record to prove the domain's owner controls it, which is done when signing up or linking an account. The evidence shows the record published for each; a lookup of the domain's TXT records will show the same.",
			Evidence:    map[string]any{EvSources: proof("verified", tx)}})
	}
	if len(unknownTXT) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Code: "vendors.unknown", Severity: SevInfo,
			Title:       fmt.Sprintf("%s dnsview does not recognise", capital(plural(len(unknownTXT), "other TXT record", "other TXT records"))),
			Explanation: "These may belong to services not on dnsview's list. They are shown as published.",
			Plain:       fmt.Sprintf("The domain also publishes %s that this check could not match to a company. They may belong to services not on the built-in list.", plural(len(unknownTXT), "other note", "other notes")),
			Evidence:    map[string]any{"records": unknownTXT, EvSources: []engine.Source{{Asked: tx.Question, Of: askedOf(tx), Answer: unknownFull}}}})
	}
	return res, nil
}
