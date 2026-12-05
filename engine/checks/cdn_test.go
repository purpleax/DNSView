package checks

import (
	"strings"
	"testing"

	"dnsview/external"
)

func TestWhoServes(t *testing.T) {
	alias := func(names ...string) []AliasStep {
		var out []AliasStep
		for i := 0; i+1 < len(names); i++ {
			out = append(out, AliasStep{From: names[i], To: names[i+1]})
		}
		return out
	}
	for _, c := range []struct {
		what     string
		steps    []AliasStep
		ownerRan bool
		asns     []string
		owners   []string
		service  string
		title    string
		expl     string
	}{
		{what: "alias to a CDN", steps: alias("www.example.test", "x.sni.global.fastly.net."),
			service: "Fastly", title: "www.example.test is served through Fastly", expl: "its alias x.sni.global.fastly.net belongs to Fastly"},
		{what: "no alias, CDN network", ownerRan: true, asns: []string{"54113"}, owners: []string{"AS54113 FASTLY"},
			service: "Fastly", title: "www.example.test is served through Fastly", expl: "its addresses are in Fastly's network"},
		{what: "platform in front of a CDN", steps: alias("www.example.test", "shops.myshopify.com"), ownerRan: true, asns: []string{"13335"},
			service: "Cloudflare", title: "www.example.test is served through Cloudflare", expl: "Also involved: Shopify."},
		{what: "CDN alias wins over the cloud it runs on", steps: alias("www.example.test", "d111.cloudfront.net"), ownerRan: true, asns: []string{"16509"},
			service: "Amazon CloudFront", title: "www.example.test is served through Amazon CloudFront", expl: "Also involved: Amazon Web Services."},
		{what: "cloud host only", ownerRan: true, asns: []string{"14061"},
			service: "DigitalOcean", title: "www.example.test is hosted at DigitalOcean", expl: "No CDN was found in front of it."},
		{what: "platform", steps: alias("www.example.test", "example.netlify.app"),
			service: "Netlify", title: "www.example.test is hosted at Netlify", expl: "a website hosting platform"},
		{what: "a look-alike suffix is not a match", steps: alias("www.example.test", "notfastly.net"),
			title: "Could not tell which service is behind www.example.test", expl: "Tick the network-owner box"},
		{what: "unknown network", ownerRan: true, asns: []string{"64500"}, owners: []string{"AS64500 EXAMPLE"},
			title: "www.example.test does not use a CDN dnsview recognises", expl: "AS64500 EXAMPLE"},
		{what: "owner lookup found nothing", ownerRan: true,
			title: "Could not tell which service is behind www.example.test", expl: "Neither its aliases nor"},
	} {
		f := whoServes("www.example.test", c.steps, c.ownerRan, c.asns, c.owners)
		if f.Title != c.title || !strings.Contains(f.Explanation, c.expl) || f.Evidence["service"] != c.service || f.Evidence["identified"] != (c.service != "") {
			t.Errorf("%s: %q, %q, %v", c.what, f.Title, f.Explanation, f.Evidence)
		}
	}
}

// No service may be listed twice under one alias suffix or network number,
// or the first one listed would hide the other.
func TestServiceListHasNoDuplicates(t *testing.T) {
	seen := map[string]string{}
	for _, s := range services {
		for _, k := range append(append([]string{}, s.Suffixes...), s.ASNs...) {
			if other, ok := seen[k]; ok {
				t.Errorf("%s is listed for both %s and %s", k, other, s.Name)
			}
			seen[k] = s.Name
		}
	}
}

func TestDNSHostsOf(t *testing.T) {
	for _, c := range []struct {
		hosts   []string
		want    string
		unknown int
	}{
		{[]string{"ada.ns.cloudflare.com.", "bob.ns.cloudflare.com."}, "Cloudflare", 0},
		{[]string{"ns-12.awsdns-34.org", "ns-56.awsdns-07.co.uk"}, "Amazon Route 53", 0},
		{[]string{"curitiba.ns.porkbun.com", "ns1.example.test"}, "Porkbun", 1},
		{[]string{"dns1.p01.nsone.net", "ns1-01.azure-dns.com"}, "NS1, Azure DNS", 0},
		{[]string{"ns1.example.test", "notporkbun.com"}, "", 2},
	} {
		got, unknown := dnsHostsOf(c.hosts)
		if strings.Join(got, ", ") != c.want || unknown != c.unknown {
			t.Errorf("%v: %v, %d unknown", c.hosts, got, unknown)
		}
	}
}

func TestVendorRules(t *testing.T) {
	if got := spfIncludes("v=spf1 include:_spf.google.com ~include:Servers.MCSV.net. ip4:192.0.2.1 redirect=_spf.example.test -all"); strings.Join(got, " ") != "_spf.google.com servers.mcsv.net _spf.example.test" {
		t.Errorf("spfIncludes: %v", got)
	}
	if got := ruleBySuffix(mailHosts, "ASPMX.L.GOOGLE.COM."); got != "Google Workspace" {
		t.Errorf("mail host: %q", got)
	}
	if got := mailHost("inbound-smtp.us-east-1.amazonaws.com."); got != "Amazon SES" {
		t.Errorf("SES inbound host = %q", got)
	}
	if got := mailHost("ec2-203-0-113-9.compute-1.amazonaws.com."); got != "" {
		t.Errorf("a server on EC2 was named %q", got)
	}
	if got := mailHost("example-com.o-v1.mx.microsoft."); got != "Microsoft 365" {
		t.Errorf("mx.microsoft host = %q", got)
	}
	hop := external.WebHop{Headers: map[string][]string{"set-cookie": {"session=abc_pxts01; Path=/", "TS01abc=1"}, "x-fd-healthprobe": {"1"}}}
	seen := fingerprint(hop)
	if len(seen) != 1 || seen[0].Name != "F5 BIG-IP" || len(seen[0].Lines) != 1 {
		t.Errorf("cookies are matched by name only: %+v", seen)
	}
	for host, want := range map[string]string{"cname.vercel-dns-0.com.": "Vercel", "d1d4.vercel-dns-017.com": "Vercel", "x.ng.impervadns.net": "Imperva", "a.tm-azurefd.net": "Azure Front Door or CDN"} {
		if svc := serviceByAlias(host); svc == nil || svc.Name != want {
			t.Errorf("serviceByAlias(%s) = %v, want %s", host, svc, want)
		}
	}
	if svc := serviceByAlias("www.example.com.akadns.net"); svc != nil {
		t.Errorf("a traffic manager's name was taken for the CDN %s", svc.Name)
	}
	if got := dnsHostOf("ns1.dnsimple-edge.com."); got != "DNSimple" {
		t.Errorf("dnsHostOf = %q", got)
	}
	if got := ruleBySuffix(mailHosts, "notgoogle.com"); got != "" {
		t.Errorf("look-alike mail host matched %q", got)
	}
}

// A cutover watch counts a place as moved when its answer leads to the
// destination: through an alias of the provider, to the hostname given, or
// to an address in the network given.
func TestCutoverWatchJudgesByDestination(t *testing.T) {
	point := func(aliases []string, answer ...string) *RegionalPoint {
		return &RegionalPoint{answered: true, aliases: aliases, Answer: answer}
	}
	for _, c := range []struct {
		to   string
		p    *RegionalPoint
		want string
	}{
		{"Fastly", point([]string{"shop.map.fastly.net"}, "192.0.2.80"), PointNew},
		{"Fastly", point([]string{"shop.example.cdn.cloudflare.net"}, "192.0.2.80"), PointOld},
		{"Fastly", point(nil, "CNAME shop.map.fastly.net."), PointNew},
		{"Fastly", point(nil, "192.0.2.80"), PointOld},
		{"shop.map.fastly.net.", point([]string{"shop.map.fastly.net"}, "192.0.2.80"), PointNew},
		{"shop.map.fastly.net", point([]string{"other.map.fastly.net"}, "192.0.2.80"), PointOld},
		{"192.0.2.0/24", point(nil, "192.0.2.80"), PointNew},
		{"192.0.2.0/24", point(nil, "198.51.100.1"), PointOld},
		{"192.0.2.80", point(nil, "192.0.2.80"), PointNew},
	} {
		ref, err := movedReference(c.to)
		if err != nil {
			t.Fatal(err)
		}
		judge(c.p, "A", ref)
		if c.p.State != c.want {
			t.Errorf("moved to %s, answer %v via %v: %s, want %s", c.to, c.p.Answer, c.p.aliases, c.p.State, c.want)
		}
	}
}
