package checks

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"dnsview/engine"
)

// A service is a company that serves or hosts websites for others and can
// be recognised from DNS: by the names its customers alias to, or by the
// networks its addresses are in. The list is built in; nothing is fetched.
// It was checked on 5 December 2026: the alias names against each
// service's documentation, and the network numbers against the regional
// registries' records. Some entries are wider than the product they name:
// Google's and Microsoft's network numbers cover the whole company, and
// googlehosted.com also serves Google Sites.
type service struct {
	Name string
	// Kind is "cdn", "platform" (a website builder or app host) or "cloud"
	// (general hosting, where the customer runs the servers).
	Kind string
	// Suffixes are the domains its customers' aliases end in.
	Suffixes []string
	// ASNs are the numbers of the networks it runs.
	ASNs []string
}

var services = []service{
	{Name: "Fastly", Kind: "cdn", Suffixes: []string{"fastly.net", "fastlylb.net"}, ASNs: []string{"54113"}},
	{Name: "Cloudflare", Kind: "cdn", Suffixes: []string{"cloudflare.net", "cloudflare.com", "pages.dev", "workers.dev", "cfargotunnel.com"}, ASNs: []string{"13335", "209242"}},
	{Name: "Akamai", Kind: "cdn", Suffixes: []string{"akamai.net", "akamaiedge.net", "edgekey.net", "edgesuite.net", "akamaized.net", "akamaihd.net"}, ASNs: []string{"20940", "16625", "21342"}},
	{Name: "Amazon CloudFront", Kind: "cdn", Suffixes: []string{"cloudfront.net"}},
	{Name: "Azure Front Door or CDN", Kind: "cdn", Suffixes: []string{"azurefd.net", "tm-azurefd.net", "azureedge.net", "t-msedge.net", "p-msedge.net"}},
	{Name: "Bunny", Kind: "cdn", Suffixes: []string{"b-cdn.net"}},
	{Name: "KeyCDN", Kind: "cdn", Suffixes: []string{"kxcdn.com"}},
	{Name: "CDN77", Kind: "cdn", Suffixes: []string{"cdn77.org"}, ASNs: []string{"60068"}},
	{Name: "Gcore", Kind: "cdn", Suffixes: []string{"gcdn.co"}, ASNs: []string{"199524"}},
	{Name: "Imperva", Kind: "cdn", Suffixes: []string{"incapdns.net", "impervadns.net"}, ASNs: []string{"19551"}},
	{Name: "Sucuri", Kind: "cdn", Suffixes: []string{"sucuri.net"}, ASNs: []string{"30148"}},
	{Name: "Radware Cloud WAF", Kind: "cdn", Suffixes: []string{"radwarecloud.com"}, ASNs: []string{"48851", "198949", "15823", "25773", "213232"}},
	{Name: "Barracuda WAF-as-a-Service", Kind: "cdn", Suffixes: []string{"cudawaas.com"}},
	{Name: "FortiWeb Cloud", Kind: "cdn", Suffixes: []string{"fortiwebcloud.net"}},
	{Name: "Qrator", Kind: "cdn", ASNs: []string{"200449", "209671", "211112"}},
	{Name: "DDoS-Guard", Kind: "cdn", ASNs: []string{"57724"}},
	{Name: "Link11", Kind: "cdn", ASNs: []string{"34309"}},
	{Name: "Myra Security", Kind: "cdn", ASNs: []string{"41179"}},

	{Name: "Vercel", Kind: "platform", Suffixes: []string{"vercel-dns.com", "vercel.app"}},
	{Name: "Netlify", Kind: "platform", Suffixes: []string{"netlify.app", "netlify.com", "netlifyglobalcdn.com"}},
	{Name: "GitHub Pages", Kind: "platform", Suffixes: []string{"github.io"}},
	{Name: "Shopify", Kind: "platform", Suffixes: []string{"myshopify.com"}},
	{Name: "Squarespace", Kind: "platform", Suffixes: []string{"squarespace.com"}, ASNs: []string{"53831"}},
	{Name: "Wix", Kind: "platform", Suffixes: []string{"wixdns.net"}, ASNs: []string{"58182"}},
	{Name: "Webflow", Kind: "platform", Suffixes: []string{"webflow.com", "webflow.io"}},
	{Name: "WordPress.com", Kind: "platform", Suffixes: []string{"wordpress.com"}, ASNs: []string{"2635"}},
	{Name: "WP Engine", Kind: "platform", Suffixes: []string{"wpengine.com", "wpenginepowered.com", "wpewaf.com"}},
	{Name: "Heroku", Kind: "platform", Suffixes: []string{"herokudns.com", "herokuapp.com"}},
	{Name: "Render", Kind: "platform", Suffixes: []string{"onrender.com"}, ASNs: []string{"397273"}},
	{Name: "Fly.io", Kind: "platform", Suffixes: []string{"fly.dev"}, ASNs: []string{"40509"}},
	{Name: "Firebase", Kind: "platform", Suffixes: []string{"web.app", "firebaseapp.com"}},

	{Name: "Amazon Web Services", Kind: "cloud", Suffixes: []string{"amazonaws.com", "awsglobalaccelerator.com", "amplifyapp.com", "elasticbeanstalk.com", "awsapprunner.com"}, ASNs: []string{"16509", "14618"}},
	{Name: "Google Cloud", Kind: "cloud", Suffixes: []string{"googlehosted.com", "googleusercontent.com", "appspot.com", "run.app"}, ASNs: []string{"15169", "396982"}},
	{Name: "Microsoft Azure", Kind: "cloud", Suffixes: []string{"azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "windows.net"}, ASNs: []string{"8075"}},
	{Name: "DigitalOcean", Kind: "cloud", Suffixes: []string{"ondigitalocean.app"}, ASNs: []string{"14061"}},
	{Name: "Linode (Akamai)", Kind: "cloud", ASNs: []string{"63949"}},
	{Name: "OVHcloud", Kind: "cloud", ASNs: []string{"16276"}},
	{Name: "Hetzner", Kind: "cloud", ASNs: []string{"24940"}},
}

// serviceByAlias returns the service whose customers alias to host.
func serviceByAlias(host string) *service {
	host = strings.ToLower(bare(host))
	// Vercel hands out numbered domains, such as cname.vercel-dns-0.com
	// and x.vercel-dns-017.com, that no single suffix covers.
	if labels := strings.Split(host, "."); len(labels) >= 2 && labels[len(labels)-1] == "com" && strings.HasPrefix(labels[len(labels)-2], "vercel-dns-") {
		return serviceNamed("Vercel")
	}
	for i := range services {
		for _, s := range services[i].Suffixes {
			if host == s || strings.HasSuffix(host, "."+s) {
				return &services[i]
			}
		}
	}
	return nil
}

// serviceByASN returns the service that runs the network numbered asn.
func serviceByASN(asn string) *service {
	for i := range services {
		for _, a := range services[i].ASNs {
			if a == asn {
				return &services[i]
			}
		}
	}
	return nil
}

func kindWords(kind string) string {
	switch kind {
	case "cdn":
		return "a content delivery network (CDN)"
	case "platform":
		return "a website hosting platform"
	}
	return "a cloud hosting company"
}

// whoServes names the CDN or host behind a name, from the alias chain and,
// when the owner lookup ran, the networks its addresses are in. ownerRan
// says whether that lookup was asked for; asns and ownerNames are what it
// found.
func whoServes(host string, steps []AliasStep, ownerRan bool, asns, ownerNames []string) engine.Finding {
	var byAlias []*service
	var aliasOf []string
	for _, s := range steps {
		if m := serviceByAlias(s.To); m != nil && (len(byAlias) == 0 || byAlias[len(byAlias)-1] != m) {
			byAlias = append(byAlias, m)
			aliasOf = append(aliasOf, bare(s.To))
		}
	}
	var byNet []*service
	for _, a := range asns {
		if m := serviceByASN(a); m != nil {
			dup := false
			for _, x := range byNet {
				dup = dup || x == m
			}
			if !dup {
				byNet = append(byNet, m)
			}
		}
	}

	// A CDN counts for more than the platform or cloud it sits in front of
	// or runs on; among equals the alias nearest the addresses wins.
	var best *service
	how := ""
	pick := func(list []*service, why func(i int) string, kind string) {
		for i := len(list) - 1; i >= 0 && best == nil; i-- {
			if list[i].Kind == kind {
				best, how = list[i], why(i)
			}
		}
	}
	aliasWhy := func(i int) string { return "its alias " + aliasOf[i] + " belongs to " + byAlias[i].Name }
	netWhy := func(i int) string { return "its addresses are in " + byNet[i].Name + "'s network" }
	for _, kind := range []string{"cdn", "platform", "cloud"} {
		pick(byAlias, aliasWhy, kind)
		pick(byNet, netWhy, kind)
	}

	ev := map[string]any{"identified": best != nil, "owner_lookup": ownerRan}
	if best == nil {
		ev["service"] = ""
		switch {
		case !ownerRan:
			return engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("Could not tell which service is behind %s", host),
				Explanation: "Its aliases do not match a CDN or hosting service dnsview knows. Tick the network-owner box and run again to identify it from the network its addresses are in.",
				Plain:       fmt.Sprintf("It is not clear from its name records which company delivers or hosts %s. Ticking the network-owner box and running again may name it.", host), Evidence: ev}
		case len(ownerNames) > 0:
			ev["network_owner"] = strings.Join(ownerNames, "; ")
			return engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("%s does not use a CDN dnsview recognises", host),
				Explanation: fmt.Sprintf("Its addresses are in a network run by %s, which is not one of the CDNs or hosting services dnsview knows. That usually means the site is served straight from its own host.", strings.Join(ownerNames, "; ")),
				Plain:       fmt.Sprintf("%s does not appear to sit behind a delivery network. Its servers are in a network run by %s, so it is probably served straight from its own host.", host, strings.Join(ownerNames, "; ")), Evidence: ev}
		}
		return engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("Could not tell which service is behind %s", host),
			Explanation: "Neither its aliases nor the network-owner lookup pointed to a CDN or hosting service dnsview knows.",
			Plain:       fmt.Sprintf("It is not clear which company delivers or hosts %s: nothing about it matched a service dnsview knows.", host), Evidence: ev}
	}

	ev["service"], ev["kind"], ev["how"] = best.Name, best.Kind, how
	var also []string
	for _, m := range append(append([]*service{}, byAlias...), byNet...) {
		dup := m == best
		for _, x := range also {
			dup = dup || x == m.Name
		}
		if !dup {
			also = append(also, m.Name)
		}
	}
	ev["also"] = also
	title := fmt.Sprintf("%s is served through %s", host, best.Name)
	if best.Kind != "cdn" {
		title = fmt.Sprintf("%s is hosted at %s", host, best.Name)
	}
	expl := fmt.Sprintf("%s is %s. dnsview can tell because %s.", best.Name, kindWords(best.Kind), how)
	if best.Kind == "cdn" {
		expl += " Visitors connect to the CDN, which fetches the site from wherever it is really hosted; DNS does not show that place."
	} else if !ownerRan && best.Kind == "cloud" {
		expl += " No CDN showed in its aliases."
	} else if best.Kind == "cloud" {
		expl += " No CDN was found in front of it."
	}
	if len(also) > 0 {
		expl += fmt.Sprintf(" Also involved: %s.", strings.Join(also, ", "))
	}
	plain := fmt.Sprintf("Visitors to %s are served by %s, a delivery network that sits in front of the site. Where the site itself is hosted cannot be seen from outside.", host, best.Name)
	switch best.Kind {
	case "platform":
		plain = fmt.Sprintf("%s is built and hosted on %s.", host, best.Name)
	case "cloud":
		plain = fmt.Sprintf("%s runs on servers at %s, with no delivery network seen in front of it.", host, best.Name)
	}
	if len(also) > 0 {
		plain += fmt.Sprintf(" %s also plays a part.", strings.Join(also, ", "))
	}
	return engine.Finding{Severity: SevOK, Title: title, Explanation: expl, Plain: plain, Evidence: ev}
}

// dnsHosts maps the domains DNS hosting companies run their nameservers
// under to the company. Like the service list it is built in.
var dnsHosts = []struct {
	Name     string
	Suffixes []string
}{
	{"Cloudflare", []string{"ns.cloudflare.com", "foundationdns.com", "foundationdns.net", "foundationdns.org"}},
	{"Amazon Route 53", []string{"awsdns"}},
	{"Google Cloud DNS", []string{"googledomains.com"}},
	{"Azure DNS", []string{"azure-dns.com", "azure-dns.net", "azure-dns.org", "azure-dns.info"}},
	{"NS1", []string{"nsone.net"}},
	{"Akamai Edge DNS", []string{"akam.net"}},
	{"UltraDNS", []string{"ultradns.com", "ultradns.net", "ultradns.org", "ultradns.biz", "ultradns.info", "ultradns.co.uk", "ultradns2.com", "ultradns2.org"}},
	{"Oracle Cloud DNS", []string{"dns.oraclecloud.net", "dynect.net"}},
	{"DNSimple", []string{"dnsimple.com", "dnsimple-edge.com", "dnsimple-edge.net", "dnsimple-edge.org", "dnsimple-edge.io"}},
	{"DNS Made Easy", []string{"dnsmadeeasy.com"}},
	{"Constellix", []string{"constellix.com", "constellix.net"}},
	{"GoDaddy", []string{"domaincontrol.com"}},
	{"Namecheap", []string{"registrar-servers.com"}},
	{"Porkbun", []string{"porkbun.com"}},
	{"Gandi", []string{"gandi.net"}},
	{"Name.com", []string{"name.com"}},
	{"Network Solutions", []string{"worldnic.com"}},
	{"IONOS", []string{"ui-dns.com", "ui-dns.de", "ui-dns.org", "ui-dns.biz"}},
	{"DigitalOcean", []string{"digitalocean.com"}},
	{"Linode (Akamai)", []string{"linode.com"}},
	{"Hetzner", []string{"hetzner.com", "hetzner.de", "second-ns.com", "second-ns.de", "first-ns.de"}},
	{"OVHcloud", []string{"ovh.net", "ovh.ca", "anycast.me"}},
	{"Hurricane Electric", []string{"he.net"}},
	{"Vercel", []string{"vercel-dns.com"}},
	{"Wix", []string{"wixdns.net"}},
	{"easyDNS", []string{"easydns.com", "easydns.net", "easydns.org", "easydns.info", "easydns.ca"}},
	{"Bunny DNS", []string{"bunny.net"}},
	{"deSEC", []string{"desec.io", "desec.org"}},
}

// dnsHostOf names the company that runs one nameserver, or "".
func dnsHostOf(host string) string {
	host = strings.ToLower(bare(host))
	for _, p := range dnsHosts {
		for _, s := range p.Suffixes {
			// Route 53 names look like ns-123.awsdns-45.org: the label
			// starts with the marker instead of the name ending in it.
			if s == "awsdns" {
				if strings.Contains(host, ".awsdns-") {
					return p.Name
				}
				continue
			}
			if host == s || strings.HasSuffix(host, "."+s) {
				return p.Name
			}
		}
	}
	return ""
}

// dnsHostsOf names the companies that run a zone's nameservers, in the
// order first seen. Nameservers nobody on the list runs are left out, and
// unknown reports how many those are.
func dnsHostsOf(hosts []string) (names []string, unknown int) {
	for _, h := range hosts {
		n := dnsHostOf(h)
		if n == "" {
			unknown++
			continue
		}
		dup := false
		for _, x := range names {
			dup = dup || x == n
		}
		if !dup {
			names = append(names, n)
		}
	}
	return names, unknown
}

// trafficManagers are services that decide, answer by answer, which CDN
// or host a visitor is sent to. Their names show up in an alias chain.
var trafficManagers = []vendorRule{
	{"Azure Traffic Manager", []string{"trafficmanager.net"}},
	{"Akamai Global Traffic Management", []string{"akadns.net"}},
	{"Citrix Intelligent Traffic Management (Cedexis)", []string{"cedexis.net"}},
}

// steerSamples is how many times the name's own nameservers are asked when
// looking for answers that alternate between services.
const steerSamples = 5

// TagSteer marks the repeated questions of the multi-CDN check.
const TagSteer = "steer"

// steering asks the name's own nameservers several times, following the
// aliases at each zone's nameservers so no resolver's cache is in the way,
// and reports whether the answers move between CDNs or pass through a
// traffic manager. It returns false when there is nothing to say.
func (r *edgeRun) steering(name string) (engine.Finding, bool) {
	host := bare(name)
	r.tag = TagSteer
	defer func() { r.tag = "" }()
	type sample struct {
		Chain    []string `json:"chain"`
		Answers  []string `json:"answers"`
		Services []string `json:"services"`
	}
	var samples []sample
	cdns := map[string]int{}
	managers := map[string]bool{}
	answered := 0
	var from []engine.Source
	for i := 0; i < steerSamples && r.ctx.Err() == nil; i++ {
		at := r.mark()
		row := r.askWithSubnet(name, netip.Prefix{})
		for _, q := range r.since(at, TagSteer) {
			from = append(from, srcFor(fmt.Sprintf("Ask %d of %d", i+1, steerSamples), q))
		}
		if row.Problem != "" && len(row.Chain) == 0 {
			continue
		}
		answered++
		s := sample{Chain: []string{}, Answers: row.Answers, Services: []string{}}
		in := map[string]bool{}
		for _, step := range row.Chain {
			s.Chain = append(s.Chain, bare(step.To))
			if m := ruleBySuffix(trafficManagers, step.To); m != "" {
				managers[m] = true
			}
			if svc := serviceByAlias(step.To); svc != nil && svc.Kind == "cdn" && !in[svc.Name] {
				in[svc.Name] = true
				s.Services = append(s.Services, svc.Name)
				cdns[svc.Name]++
			}
		}
		samples = append(samples, s)
	}
	if answered == 0 || (len(cdns) == 0 && len(managers) == 0) {
		return engine.Finding{}, false
	}
	names := keys(cdns)
	sort.Strings(names)
	mgr := keys(managers)
	sort.Strings(mgr)
	ev := map[string]any{"samples": samples, "asked": answered, "cdns": names, "traffic_managers": mgr, EvSources: capSources(from)}
	how := fmt.Sprintf("dnsview asked the name's own nameservers %s, following the aliases at each zone's nameservers so that no resolver's cache hid a change.", plural(answered, "time", "times"))
	switch {
	case len(names) > 1:
		var parts []string
		for _, n := range names {
			parts = append(parts, fmt.Sprintf("%s in %d of %d", n, cdns[n], answered))
		}
		expl := how + " The answers named more than one CDN: " + strings.Join(parts, ", ") + ". The site splits its visitors between them."
		if len(mgr) > 0 {
			expl += " The split is made by " + strings.Join(mgr, " and ") + "."
		}
		return engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("%s uses more than one CDN: %s", host, strings.Join(names, " and ")), Explanation: expl,
			Plain: fmt.Sprintf("%s shares its visitors between %s delivery networks: %s.", host, fmt.Sprint(len(names)), strings.Join(names, " and ")), Evidence: ev}, true
	case len(mgr) > 0:
		expl := how + " The aliases pass through " + strings.Join(mgr, " and ") + ", which chooses a destination for each visitor, by location, load or a set share."
		if len(names) == 1 {
			expl += fmt.Sprintf(" Every answer this time led to %s; other visitors may be sent elsewhere.", names[0])
		} else {
			expl += " Where it sends other visitors cannot be seen from here."
		}
		return engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("Traffic for %s is steered by %s", host, strings.Join(mgr, " and ")), Explanation: expl,
			Plain: fmt.Sprintf("A traffic-steering service, %s, decides where each visitor to %s is sent, so different visitors may reach different providers.", strings.Join(mgr, " and "), host), Evidence: ev}, true
	}
	return engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("No sign of a second CDN for %s", host),
		Explanation: how + fmt.Sprintf(" Every answer led to %s, and no traffic manager is in the aliases. A split made by visitor location would not show from one place; enter client subnets to test that.", names[0]),
		Plain:       fmt.Sprintf("%s uses one delivery network, %s. No second one showed from here.", host, names[0]),
		Evidence:    ev}, true
}

// whoNote says which entry of the built-in list a "served by" finding
// matched, or that none did. It sits beside the answers that were matched.
func whoNote(f engine.Finding) engine.Source {
	const list = "dnsview's built-in list of CDNs and hosting services"
	name, _ := f.Evidence["service"].(string)
	how, _ := f.Evidence["how"].(string)
	if name == "" {
		return srcNote("Match against the list", "Which service do these aliases and networks belong to?", list, "No entry matches.")
	}
	return srcNote(name, "Which service do these aliases and networks belong to?", list, capital(how)+".")
}
