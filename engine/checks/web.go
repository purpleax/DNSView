package checks

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"dnsview/engine"
	"dnsview/external"
)

// WebRequest asks for a site's response headers and certificate. Name is a
// hostname or a full http or https address.
type WebRequest struct {
	Name string `json:"name"`
}

// HostsRequest asks for the same address to be fetched from the host its
// DNS points at and from another one, and the two compared.
type HostsRequest struct {
	Name string `json:"name"`
	// New is the address or hostname of the other host to connect to.
	New string `json:"new"`
}

// hostSamples is how many times each host is asked when two are compared,
// so one slow answer does not decide the timing.
const hostSamples = 3

// A webMark recognises a product from response headers. Header is matched
// by name; Has, when set, must appear in its value, ignoring case.
type webMark struct {
	Header string
	Has    string
}

type webRule struct {
	Name string
	// Kind is "cdn", "platform", "security" or "server".
	Kind  string
	Marks []webMark
}

// webRules is built in, like the lists DNS answers are matched against.
// Cookies are matched through set-cookie: Has must start the cookie's name.
// The rules were checked against the vendors' documentation on 5 December
// 2026. Marks no vendor documents are kept where the header name is the
// vendor's own; headers a vendor only sends to the origin, or only when
// asked with a debug header, were removed.
var webRules = []webRule{
	{"Fastly", "cdn", []webMark{{"x-served-by", "cache-"}, {"x-timer", ",vs"}, {"x-fastly-request-id", ""}, {"fastly-restarts", ""}}},
	{"Cloudflare", "cdn", []webMark{{"cf-ray", ""}, {"server", "cloudflare"}, {"cf-cache-status", ""}}},
	{"Akamai", "cdn", []webMark{{"server", "akamaighost"}, {"server", "akamainetstorage"}, {"x-akamai-transformed", ""}, {"akamai-grn", ""}, {"x-akamai-request-id", ""}, {"x-cache", "akamai"}, {"server-timing", "ak_p"}}},
	{"Amazon CloudFront", "cdn", []webMark{{"x-amz-cf-id", ""}, {"x-amz-cf-pop", ""}, {"via", "cloudfront"}}},
	{"Azure Front Door or CDN", "cdn", []webMark{{"x-azure-ref", ""}}},
	{"Google Cloud", "platform", []webMark{{"via", "1.1 google"}, {"server", "google frontend"}}},
	{"Bunny", "cdn", []webMark{{"cdn-pullzone", ""}, {"server", "bunnycdn"}, {"cdn-requestid", ""}}},
	{"KeyCDN", "cdn", []webMark{{"server", "keycdn"}}},
	{"CDN77", "cdn", []webMark{{"x-77-", ""}, {"server", "cdn77"}}},
	{"Gcore", "cdn", []webMark{{"server", "gcore"}}},
	{"Imperva", "cdn", []webMark{{"x-iinfo", ""}, {"x-cdn", "imperva"}, {"x-cdn", "incapsula"}, {"set-cookie", "incap_ses"}, {"set-cookie", "visid_incap"}}},
	{"Sucuri", "cdn", []webMark{{"x-sucuri-id", ""}, {"server", "sucuri"}, {"x-sucuri-cache", ""}}},
	{"DDoS-Guard", "cdn", []webMark{{"server", "ddos-guard"}}},
	{"Tencent EdgeOne", "cdn", []webMark{{"eo-log-uuid", ""}, {"eo-cache-status", ""}, {"server", "tencentedgeone"}}},

	{"Vercel", "platform", []webMark{{"x-vercel-id", ""}, {"server", "vercel"}}},
	{"Netlify", "platform", []webMark{{"x-nf-request-id", ""}, {"server", "netlify"}}},
	{"GitHub", "platform", []webMark{{"x-github-request-id", ""}, {"server", "github.com"}}},
	{"Shopify", "platform", []webMark{{"x-shopid", ""}, {"x-shardid", ""}, {"powered-by", "shopify"}, {"x-shopify-stage", ""}}},
	{"Squarespace", "platform", []webMark{{"server", "squarespace"}}},
	{"Wix", "platform", []webMark{{"x-wix-request-id", ""}, {"server", "pepyaka"}}},
	{"Webflow", "platform", []webMark{{"x-wf-region", ""}, {"server", "webflow"}}},
	{"WordPress.com", "platform", []webMark{{"x-ac", ""}, {"host-header", "wordpress.com"}}},
	{"WP Engine", "platform", []webMark{{"x-powered-by", "wp engine"}, {"wpe-backend", ""}}},
	{"Heroku", "platform", []webMark{{"via", "vegur"}, {"via", "heroku-router"}, {"server", "heroku"}}},
	{"Render", "platform", []webMark{{"x-render-origin-server", ""}, {"rndr-id", ""}}},
	{"Fly.io", "platform", []webMark{{"fly-request-id", ""}, {"server", "fly/"}}},
	{"Firebase", "platform", []webMark{{"x-served-by", "firebase"}, {"server", "firebase"}}},

	{"AWS WAF", "security", []webMark{{"x-amzn-waf-action", ""}, {"set-cookie", "aws-waf-token"}}},
	{"Akamai Bot Manager", "security", []webMark{{"set-cookie", "bm_sv"}, {"set-cookie", "_abck"}, {"set-cookie", "ak_bmsc"}, {"set-cookie", "bm_sz"}}},
	{"Fastly Bot Management", "security", []webMark{{"set-cookie", "_fs_ch_"}, {"set-cookie", "_fs_cd_cp_"}}},
	{"Radware Bot Manager", "security", []webMark{{"set-cookie", "__uzm"}}},
	{"Alibaba Cloud WAF", "security", []webMark{{"set-cookie", "acw_tc"}, {"set-cookie", "acw_sc__"}}},
	{"NetScaler WAF", "security", []webMark{{"set-cookie", "citrix_ns_id"}}},
	{"Imunify360", "security", []webMark{{"server", "imunify360"}}},
	{"Variti", "security", []webMark{{"x-variti-ccr", ""}}},
	{"Cloudflare Bot Management or Bot Fight Mode", "security", []webMark{{"set-cookie", "__cf_bm"}}},
	{"Cloudflare challenge", "security", []webMark{{"cf-mitigated", "challenge"}}},
	{"DataDome", "security", []webMark{{"x-datadome", ""}, {"set-cookie", "datadome"}, {"x-dd-b", ""}}},
	{"HUMAN (PerimeterX)", "security", []webMark{{"set-cookie", "_px"}, {"x-px-", ""}}},
	{"F5 BIG-IP", "security", []webMark{{"set-cookie", "bigipserver"}, {"set-cookie", "ts01"}, {"server", "bigip"}}},
	{"Kasada", "security", []webMark{{"x-kpsdk-ct", ""}, {"x-kpsdk-cd", ""}}},

	{"Varnish", "server", []webMark{{"via", "varnish"}, {"x-varnish", ""}}},
	{"nginx", "server", []webMark{{"server", "nginx"}}},
	{"Apache", "server", []webMark{{"server", "apache"}}},
	{"Microsoft IIS", "server", []webMark{{"server", "microsoft-iis"}}},
	{"Envoy", "server", []webMark{{"server", "envoy"}, {"x-envoy-upstream-service-time", ""}}},
	{"Amazon S3", "server", []webMark{{"server", "amazons3"}, {"x-amz-request-id", ""}}},
	{"Amazon load balancer", "server", []webMark{{"server", "awselb"}, {"set-cookie", "awsalb"}}},
	{"OpenResty", "server", []webMark{{"server", "openresty"}}},
	{"LiteSpeed", "server", []webMark{{"server", "litespeed"}}},
	{"Caddy", "server", []webMark{{"server", "caddy"}}},
}

// WebSeen is a product recognised in a response, with the header lines
// that gave it away.
type WebSeen struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Lines []string `json:"lines"`
}

// fingerprint matches a hop's headers against the built-in rules.
func fingerprint(h external.WebHop) []WebSeen {
	var out []WebSeen
	for _, rule := range webRules {
		var lines []string
		for _, m := range rule.Marks {
			for name, values := range h.Headers {
				// A mark ending in "-" matches a family of header names.
				if name != m.Header && !(strings.HasSuffix(m.Header, "-") && strings.HasPrefix(name, m.Header)) {
					continue
				}
				for _, v := range values {
					hit := m.Has == "" || strings.Contains(strings.ToLower(v), m.Has)
					if name == "set-cookie" && m.Has != "" {
						hit = strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), m.Has)
					}
					if hit {
						line := name + ": " + v
						if name == "set-cookie" {
							// A cookie's name is enough; its value is the visitor's.
							line = name + ": " + strings.SplitN(v, "=", 2)[0] + "=…"
						}
						lines = append(lines, line)
					}
				}
			}
		}
		if len(lines) > 0 {
			sort.Strings(lines)
			out = append(out, WebSeen{rule.Name, rule.Kind, dedupe(lines)})
		}
	}
	// Varnish under Fastly is Fastly itself, not a second layer.
	hasFastly := false
	for _, s := range out {
		hasFastly = hasFastly || s.Name == "Fastly"
	}
	if hasFastly {
		kept := out[:0]
		for _, s := range out {
			if s.Name != "Varnish" {
				kept = append(kept, s)
			}
		}
		out = kept
	}
	return out
}

func dedupe(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func namesOfKind(seen []WebSeen, kinds ...string) []string {
	var out []string
	for _, s := range seen {
		for _, k := range kinds {
			if s.Kind == k {
				out = append(out, s.Name)
			}
		}
	}
	return out
}

// webOf names who a hop was put to, for a source.
func webOf(h external.WebHop) string {
	who := h.Host
	if h.Via != "" {
		who += " at " + h.Via
	}
	if h.Addr != "" && (h.Via == "" || !strings.HasPrefix(strings.Trim(h.Addr, "[]"), strings.Trim(h.Via, "[]"))) {
		who += " " + h.Addr
	} else if h.Via != "" {
		// The address is the one connected to; only its port is new.
		if _, port, err := net.SplitHostPort(h.Addr); err == nil {
			who += " port " + port
		}
	}
	scheme := "https"
	if strings.HasPrefix(h.URL, "http://") {
		scheme = "http"
	}
	return who + " (" + scheme + ")"
}

// webSrc is a hop as a source, with the lines of the reply a finding used.
func webSrc(what string, h external.WebHop, lines ...string) engine.Source {
	if len(lines) == 0 {
		if h.OK() {
			lines = append([]string{h.Proto + " " + h.StatusText}, h.HeaderLines()...)
		} else {
			lines = []string{"No response: " + h.Error}
		}
	}
	return engine.Source{For: what, Asked: "GET " + h.URL, Of: webOf(h), Answer: lines}
}

func certLines(c *external.WebCert) []string {
	return []string{"subject: " + c.Subject, "issuer: " + c.Issuer, "valid for: " + strings.Join(c.Names, ", "),
		"not before: " + c.NotBefore.Format(time.RFC3339), "not after: " + c.NotAfter.Format(time.RFC3339), "key: " + c.Key, "serial: " + c.Serial}
}

// issuerName is the organisation that issued a certificate, or its common
// name when it gives no organisation.
func issuerName(issuer string) string {
	var o, cn string
	for _, part := range strings.Split(issuer, ",") {
		part = strings.TrimSpace(part)
		if v, ok := strings.CutPrefix(part, "O="); ok {
			o = v
		}
		if v, ok := strings.CutPrefix(part, "CN="); ok {
			cn = v
		}
	}
	switch {
	case o != "" && cn != "":
		return o + " (" + cn + ")"
	case o != "":
		return o
	case cn != "":
		return cn
	}
	return issuer
}

// certFinding judges the certificate one hop presented.
func certFinding(h external.WebHop, now time.Time) engine.Finding {
	c := h.Cert
	left := c.NotAfter.Sub(now)
	days := int(left.Hours() / 24)
	f := engine.Finding{Severity: SevOK, Evidence: map[string]any{"host": h.Host, "cert": c, "days_left": days, "tls": h.TLS,
		EvSources: []engine.Source{{Asked: "TLS handshake with " + h.Host, Of: webOf(h), Answer: append(certLines(c), "protocol: "+h.TLS)}}}}
	until := c.NotAfter.Format("2 January 2006")
	switch {
	case left <= 0:
		f.Severity = SevError
		f.Title = fmt.Sprintf("The certificate of %s expired on %s", h.Host, until)
		f.Explanation = "Browsers refuse an expired certificate and show visitors a warning in place of the site."
		f.Plain = fmt.Sprintf("The security certificate of %s ran out on %s, so visitors see a warning in place of the site. It needs renewing now.", h.Host, until)
	case h.CertProblem != "":
		f.Severity = SevError
		f.Title = fmt.Sprintf("Browsers would refuse the certificate of %s", h.Host)
		f.Explanation = fmt.Sprintf("Checked as a browser checks it, the certificate fails: %s. It was issued by %s for %s.", h.CertProblem, issuerName(c.Issuer), orNoNames(c.Names))
		f.Plain = fmt.Sprintf("Browsers would not trust the security certificate of %s, so visitors would see a warning in place of the site. It needs replacing with one that covers this name.", h.Host)
	case days < 14:
		f.Severity = SevWarn
		f.Title = fmt.Sprintf("The certificate of %s expires in %s, on %s", h.Host, plural(days, "day", "days"), until)
		f.Explanation = fmt.Sprintf("It was issued by %s. Certificates renewed automatically are usually replaced well before this; one this close to expiry suggests the renewal is not working.", issuerName(c.Issuer))
		f.Plain = fmt.Sprintf("The security certificate of %s runs out in %s, on %s. Check that its renewal is working, or visitors will soon see a warning.", h.Host, plural(days, "day", "days"), until)
	default:
		f.Title = fmt.Sprintf("The certificate of %s is valid until %s, issued by %s", h.Host, until, issuerName(c.Issuer))
		f.Explanation = fmt.Sprintf("It has %s left and covers %s. The connection used %s.", plural(days, "day", "days"), orNoNames(c.Names), h.TLS)
		f.Plain = fmt.Sprintf("The security certificate of %s is in order, with %s left before it needs renewing.", h.Host, plural(days, "day", "days"))
	}
	return f
}

func orNoNames(names []string) string {
	if len(names) == 0 {
		return "no names"
	}
	if len(names) > 6 {
		return strings.Join(names[:6], ", ") + fmt.Sprintf(" and %d more", len(names)-6)
	}
	return strings.Join(names, ", ")
}

// servedFinding says which products a hop's headers give away.
func servedFinding(h external.WebHop) (engine.Finding, []WebSeen) {
	seen := fingerprint(h)
	front := namesOfKind(seen, "cdn", "platform")
	guard := namesOfKind(seen, "security")
	software := namesOfKind(seen, "server")
	f := engine.Finding{Severity: SevOK, Evidence: map[string]any{"host": h.Host, "seen": seen}}
	var srcs []engine.Source
	for _, s := range seen {
		srcs = append(srcs, webSrc(s.Name, h, s.Lines...))
	}
	switch {
	case len(front) > 1:
		f.Severity = SevInfo
		f.Title = fmt.Sprintf("%s answers through more than one layer: %s", h.Host, join(front))
		f.Explanation = "Its response carries headers from each of them, so a request passes through one on its way to the other. DNS shows only the outermost."
		f.Plain = fmt.Sprintf("The website at %s passes through more than one service before it reaches visitors: %s.", h.Host, join(front))
	case len(front) == 1:
		f.Title = fmt.Sprintf("%s answers through %s", h.Host, front[0])
		f.Explanation = fmt.Sprintf("Its response carries headers only %s adds. This confirms what the DNS records suggest by looking at the answer itself.", front[0])
		f.Plain = fmt.Sprintf("The website at %s is delivered to visitors by %s; its own response confirms it.", h.Host, front[0])
	case len(software) > 0:
		f.Severity = SevInfo
		f.Title = fmt.Sprintf("%s shows no CDN in its headers; the server is %s", h.Host, join(software))
		f.Explanation = "None of the headers matches a CDN or hosting platform on dnsview's built-in list. Either the site is served directly, or what is in front of it does not mark its responses."
		f.Plain = fmt.Sprintf("The website at %s shows no delivery network in front of it. It appears to be served directly, by %s.", h.Host, join(software))
	default:
		f.Severity = SevInfo
		f.Title = fmt.Sprintf("%s gives nothing away in its headers", h.Host)
		f.Explanation = "None of the headers matches a CDN, platform or server on dnsview's built-in list."
		f.Plain = fmt.Sprintf("The website at %s does not reveal which service or software delivers it.", h.Host)
		srcs = append(srcs, webSrc("", h))
	}
	if len(front) > 0 && len(software) > 0 {
		f.Explanation += fmt.Sprintf(" Server software named: %s.", join(software))
	}
	if len(guard) > 0 {
		f.Explanation += fmt.Sprintf(" Security products seen: %s.", join(guard))
		f.Plain += fmt.Sprintf(" Security tools seen in front of it: %s.", join(guard))
	}
	var cache []string
	for _, k := range []string{"x-cache", "cf-cache-status", "x-cache-hits", "age", "cache-control", "x-served-by", "via"} {
		if v := h.Header(k); v != "" {
			cache = append(cache, k+": "+v)
		}
	}
	if len(cache) > 0 {
		f.Evidence["cache"] = cache
		srcs = append(srcs, webSrc("Caching", h, cache...))
	}
	f.Evidence[EvSources] = srcs
	return f, seen
}

// ValidateWeb checks the input; nothing is sent until it passes.
func ValidateWeb(req WebRequest) error {
	_, err := external.ParseWebURL(req.Name)
	return err
}

// Web fetches a site once, following up to five redirects, and reports
// what its response headers and certificate show: the CDN or platform that
// answered, any second layer or security product, and whether the
// certificate is valid and for how long. Only the headers are read.
func Web(ctx context.Context, ext *external.Client, req WebRequest, emit func(engine.Query)) (*engine.Result, error) {
	u, err := external.ParseWebURL(req.Name)
	if err != nil {
		return nil, err
	}
	rec := &external.Recorder{}
	ctx = rec.Attach(ctx)
	res := &engine.Result{Feature: "web", Target: strings.TrimSuffix(u.String(), "/"), Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	if u.Path == "/" && u.RawQuery == "" && u.Scheme == "https" {
		res.Target = u.Host
	}
	start := time.Now()
	hops := ext.Fetch(ctx, u)
	res.Findings = webFindings(hops, time.Now())
	res.Findings[0].Evidence["hops"] = hops
	res.Findings[0].Evidence["requests"] = rec.Sent()
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// webFindings turns the hops of one fetch into findings, headline first.
func webFindings(hops []external.WebHop, now time.Time) []engine.Finding {
	first, last := hops[0], hops[len(hops)-1]
	var all []engine.Source
	for i, h := range hops {
		what := ""
		if len(hops) > 1 {
			what = fmt.Sprintf("Request %d", i+1)
		}
		all = append(all, webSrc(what, h))
	}
	head := engine.Finding{Severity: SevOK, Evidence: map[string]any{EvSources: all}}
	switch {
	case !last.OK() && len(hops) == 1:
		head.Severity = SevError
		head.Title = fmt.Sprintf("%s did not answer", first.Host)
		head.Explanation = capital(last.Error) + "."
		head.Plain = fmt.Sprintf("The website at %s could not be reached from this Mac. If it should be online, check that its server is running.", first.Host)
		return []engine.Finding{head}
	case !last.OK():
		head.Severity = SevError
		head.Title = fmt.Sprintf("%s redirects to %s, which did not answer", first.Host, last.Host)
		head.Explanation = capital(last.Error) + "."
		head.Plain = fmt.Sprintf("Visitors to %s are sent on to %s, which could not be reached. Check where the site forwards to.", first.Host, last.Host)
	case last.Location != "":
		head.Severity = SevWarn
		head.Title = fmt.Sprintf("%s is still redirecting after %d requests", first.Host, len(hops))
		head.Explanation = fmt.Sprintf("dnsview follows at most %d redirects. The last one pointed at %s.", external.MaxRedirects, last.Location)
		head.Plain = fmt.Sprintf("Visitors to %s are forwarded from one address to another more than %d times without arriving at a page. The forwarding needs untangling.", first.Host, external.MaxRedirects)
	case last.Status >= 500:
		head.Severity = SevError
		head.Title = fmt.Sprintf("%s answered %s", last.Host, last.StatusText)
		head.Explanation = "A status in the 500s means the server, or something in front of it, failed to produce the page."
		head.Plain = fmt.Sprintf("The website at %s answered with an error, so visitors are not getting the page. The server or the service in front of it needs attention.", last.Host)
	case last.Status >= 400:
		head.Severity = SevWarn
		head.Title = fmt.Sprintf("%s answered %s", last.Host, last.StatusText)
		head.Explanation = "A status in the 400s means the server refused or could not find what was asked for. Some sites answer this way to anything that is not a browser."
		head.Plain = fmt.Sprintf("The website at %s turned the request away. Some sites do this to anything that is not a browser, so check it in a browser before treating it as a fault.", last.Host)
	default:
		head.Title = fmt.Sprintf("%s answered %s over %s", last.Host, last.StatusText, last.Proto)
		head.Explanation = fmt.Sprintf("The first byte of the answer came %.0f ms after the request was sent, on a connection that took %.0f ms to open and %.0f ms to secure. Only the headers of the response were read, not the page.", last.FirstByteMS, last.ConnectMS, last.TLSMS)
		head.Plain = fmt.Sprintf("The website at %s is up and answering normally.", last.Host)
	}
	out := []engine.Finding{head}
	if len(hops) > 1 {
		var path []string
		down := false
		for i, h := range hops {
			path = append(path, h.URL)
			if i > 0 && strings.HasPrefix(hops[i-1].URL, "https://") && strings.HasPrefix(h.URL, "http://") {
				down = true
			}
		}
		head.Explanation = fmt.Sprintf("It took %s to get there. ", plural(len(hops)-1, "redirect", "redirects")) + head.Explanation
		out[0] = head
		f := engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("%s redirects to %s", first.URL, last.URL),
			Explanation: strings.Join(path, " → ") + ". Every address in the chain was contacted and is in the request log.",
			Plain:       fmt.Sprintf("Visitors who go to %s are forwarded to %s.", first.Host, last.URL),
			Evidence:    map[string]any{"chain": path}}
		if down {
			f.Severity = SevWarn
			f.Explanation += " One step goes from https back to http, where the connection is not encrypted."
			f.Plain += " One step of the way is not encrypted, which should be fixed."
		}
		var srcs []engine.Source
		for i, h := range hops[:len(hops)-1] {
			srcs = append(srcs, webSrc(fmt.Sprintf("Request %d", i+1), h, h.Proto+" "+h.StatusText, "location: "+h.Header("location")))
		}
		f.Evidence[EvSources] = srcs
		out = append(out, f)
	}
	if last.OK() {
		f, _ := servedFinding(last)
		out = append(out, f)
	}
	// One certificate finding for each host that presented one.
	done := map[string]bool{}
	for i := len(hops) - 1; i >= 0; i-- {
		h := hops[i]
		if h.Cert != nil && !done[h.Host] {
			done[h.Host] = true
			out = append(out, certFinding(h, now))
		}
	}
	if last.OK() && strings.HasPrefix(last.URL, "http://") {
		out = append(out, engine.Finding{Code: "web.http", Severity: SevWarn, Title: fmt.Sprintf("%s was answered without encryption", last.Host),
			Explanation: "The final address is plain http, so there is no certificate to read and anyone on the path can read or change the page.",
			Plain:       fmt.Sprintf("The website at %s is served without encryption, so others on the network can read or alter what visitors see. Turn on https.", last.Host),
			Evidence:    map[string]any{EvSources: []engine.Source{webSrc("", last, last.Proto+" "+last.StatusText)}}})
	}
	return out
}

// ValidateHosts checks the input; nothing is sent until it passes.
func ValidateHosts(req HostsRequest) error {
	if _, err := external.ParseWebURL(req.Name); err != nil {
		return err
	}
	_, err := hostsVia(req.New)
	return err
}

// hostsVia checks the other host: an address, or a hostname.
func hostsVia(in string) (string, error) {
	in = strings.TrimSuffix(strings.TrimSpace(in), ".")
	if in == "" {
		return "", fmt.Errorf("enter the new host to compare with: an address, or the hostname the new provider gave you")
	}
	if ip := net.ParseIP(strings.Trim(in, "[]")); ip != nil {
		return ip.String(), nil
	}
	t, err := engine.ParseTarget(in)
	if err != nil || t.IsIP {
		return "", fmt.Errorf("%q is not an address or a hostname", in)
	}
	return strings.TrimSuffix(t.Name, "."), nil
}

// volatile headers differ between any two answers and say nothing about
// whether two hosts serve a site the same way.
var volatile = map[string]bool{"date": true, "age": true, "expires": true, "set-cookie": true, "x-request-id": true, "x-timer": true, "x-served-by": true,
	"cf-ray": true, "x-amz-cf-id": true, "x-amz-cf-pop": true, "x-fastly-request-id": true, "x-vercel-id": true, "x-nf-request-id": true, "x-github-request-id": true,
	"x-azure-ref": true, "x-cache-hits": true, "report-to": true, "nel": true, "server-timing": true, "x-runtime": true, "akamai-grn": true, "x-amz-request-id": true, "x-amz-id-2": true,
	"rndr-id": true, "cdn-requestid": true, "cdn-cache": true, "x-wix-request-id": true, "x-envoy-upstream-service-time": true, "x-77-pop": true, "x-77-cache": true,
	"x-77-age": true, "x-77-nzt-ray": true, "x-vercel-cache": true, "x-sucuri-cache": true, "x-sucuri-id": true, "fly-cache-status": true, "x-edge-location": true,
	"x-cache": true, "cf-cache-status": true, "via": true, "x-varnish": true, "alt-svc": true, "x-iinfo": true, "x-akamai-request-id": true, "fly-request-id": true}

// HeaderDiff is one header as two hosts sent it.
type HeaderDiff struct {
	Name    string `json:"name"`
	Current string `json:"current"`
	New     string `json:"new"`
}

// middle is the median of a few timings, in any order.
func middle(v []float64) float64 {
	s := append([]float64{}, v...)
	sort.Float64s(s)
	return median(s)
}

// Hosts fetches one address from the host its DNS points at and from
// another host, three times each, and compares the status, the headers,
// the certificate and the time to the first byte. Redirects are reported,
// not followed. It shows whether a new CDN or host answers for the site
// correctly before any DNS record is changed.
func Hosts(ctx context.Context, ext *external.Client, req HostsRequest, emit func(engine.Query)) (*engine.Result, error) {
	u, err := external.ParseWebURL(req.Name)
	if err != nil {
		return nil, err
	}
	via, err := hostsVia(req.New)
	if err != nil {
		return nil, err
	}
	rec := &external.Recorder{}
	ctx = rec.Attach(ctx)
	res := &engine.Result{Feature: "hosts", Target: u.Host, Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()

	fetch := func(via string) (external.WebHop, []float64) {
		var first external.WebHop
		var times []float64
		for i := 0; i < hostSamples; i++ {
			h := ext.FetchOnce(ctx, u, via)
			if i == 0 {
				first = h
			}
			if !h.OK() {
				if i == 0 {
					break
				}
				continue
			}
			times = append(times, h.FirstByteMS)
		}
		return first, times
	}
	cur, curTimes := fetch("")
	nw, newTimes := fetch(via)
	host := u.Hostname()

	side := func(h external.WebHop, times []float64) map[string]any {
		return map[string]any{"hop": h, "first_byte_ms": times, "median_ms": middle(times), "seen": fingerprint(h)}
	}
	head := engine.Finding{Severity: SevOK, Evidence: map[string]any{"url": u.String(), "new": via, "current_side": side(cur, curTimes), "new_side": side(nw, newTimes), "requests": rec.Sent(),
		EvSources: []engine.Source{webSrc("Current host", cur), webSrc("New host", nw)}}}
	var body []engine.Finding
	problems, warnings := 0, 0
	add := func(f engine.Finding) {
		switch f.Severity {
		case SevError:
			problems++
		case SevWarn:
			warnings++
		}
		body = append(body, f)
	}

	switch {
	case !nw.OK():
		add(engine.Finding{Severity: SevError, Title: fmt.Sprintf("The new host %s did not answer for %s", via, host),
			Explanation: capital(nw.Error) + ". Pointing the name at it now would take the site off the air.",
			Plain:       fmt.Sprintf("The new host did not answer for %s. Moving the site there now would take it offline, so fix the new host first.", host),
			Evidence:    map[string]any{EvSources: []engine.Source{webSrc("New host", nw)}}})
	case !cur.OK():
		add(engine.Finding{Severity: SevWarn, Title: fmt.Sprintf("The current host did not answer for %s, so there is nothing to compare with", host),
			Explanation: capital(cur.Error) + fmt.Sprintf(". The new host answered %s.", nw.StatusText),
			Plain:       fmt.Sprintf("The host that serves %s today did not answer, so the new host could not be compared with it. The new host did answer.", host),
			Evidence:    map[string]any{EvSources: []engine.Source{webSrc("Current host", cur), webSrc("New host", nw, nw.Proto+" "+nw.StatusText)}}})
	default:
		// Status.
		st := engine.Finding{Severity: SevOK, Title: fmt.Sprintf("Both hosts answer %s", cur.StatusText),
			Explanation: "The new host gives the same status as the one visitors reach today.",
			Plain:       "The new host responds to visitors the same way as the host in use today.",
			Evidence: map[string]any{"current": cur.Status, "new": nw.Status, EvSources: []engine.Source{
				webSrc("Current host", cur, cur.Proto+" "+cur.StatusText, "location: "+cur.Header("location")), webSrc("New host", nw, nw.Proto+" "+nw.StatusText, "location: "+nw.Header("location"))}}}
		switch {
		case cur.Status != nw.Status:
			st.Severity = SevError
			if nw.Status < 400 && cur.Status < 400 {
				st.Severity = SevWarn
			}
			st.Title = fmt.Sprintf("The new host answers %s where the current one answers %s", nw.StatusText, cur.StatusText)
			st.Explanation = "The same request gets a different result on the new host. Check that it is set up for this hostname and can reach the site behind it."
			st.Plain = fmt.Sprintf("The new host responds differently from the host in use today for %s. Check that it is set up for this site before moving.", host)
		case cur.Location != nw.Location:
			st.Severity = SevWarn
			st.Title = "Both hosts redirect, but to different places"
			st.Explanation = fmt.Sprintf("The current host sends visitors to %s; the new one sends them to %s.", cur.Location, nw.Location)
		case cur.Location != "":
			st.Explanation = fmt.Sprintf("Both redirect to %s. To compare the page itself, run this again with that address.", cur.Location)
		}
		add(st)

		// Who answers.
		was, is := namesOfKind(fingerprint(cur), "cdn", "platform"), namesOfKind(fingerprint(nw), "cdn", "platform")
		w := engine.Finding{Severity: SevInfo, Evidence: map[string]any{"current": was, "new": is}}
		name := func(v []string) string {
			if len(v) == 0 {
				return "nothing dnsview recognises"
			}
			return join(v)
		}
		w.Title = fmt.Sprintf("The current host answers through %s; the new one through %s", name(was), name(is))
		w.Explanation = "Read from the headers each response carries, matched against dnsview's built-in list."
		w.Plain = fmt.Sprintf("Today the site is delivered by %s; on the new host it would be delivered by %s.", name(was), name(is))
		var ws []engine.Source
		for _, s := range fingerprint(cur) {
			ws = append(ws, webSrc("Current host: "+s.Name, cur, s.Lines...))
		}
		for _, s := range fingerprint(nw) {
			ws = append(ws, webSrc("New host: "+s.Name, nw, s.Lines...))
		}
		if len(ws) == 0 {
			ws = []engine.Source{webSrc("Current host", cur), webSrc("New host", nw)}
		}
		w.Evidence[EvSources] = ws
		add(w)

		// Headers.
		var diffs []HeaderDiff
		names := map[string]bool{}
		for k := range cur.Headers {
			names[k] = true
		}
		for k := range nw.Headers {
			names[k] = true
		}
		for _, k := range keys(names) {
			if volatile[k] {
				continue
			}
			a, b := strings.Join(cur.Headers[k], " | "), strings.Join(nw.Headers[k], " | ")
			if a != b {
				diffs = append(diffs, HeaderDiff{k, a, b})
			}
		}
		hf := engine.Finding{Severity: SevOK, Title: "The headers that matter are the same on both hosts",
			Explanation: "Headers that change with every request, such as dates, request IDs, cookies and cache markers, are left out of the comparison.",
			Plain:       "The two hosts send browsers the same instructions about the page.",
			Evidence:    map[string]any{"header_diffs": diffs}}
		if len(diffs) > 0 {
			hf.Severity = SevInfo
			var list []string
			var a, b []string
			for _, d := range diffs {
				list = append(list, d.Name)
				a = append(a, d.Name+": "+orAbsent(d.Current))
				b = append(b, d.Name+": "+orAbsent(d.New))
			}
			hf.Title = fmt.Sprintf("%s between the hosts: %s", capital(plural(len(diffs), "header differs", "headers differ")), strings.Join(list, ", "))
			hf.Explanation = "Some difference is expected when the provider changes. Look for ones that change behaviour: content-type, cache-control, content-encoding, strict-transport-security and anything the site's own code relies on. " + hf.Explanation
			hf.Plain = fmt.Sprintf("The two hosts send browsers slightly different instructions about the page, in %s. Some difference is normal when changing provider; someone technical should check none of them matters.", plural(len(diffs), "place", "places"))
			hf.Evidence[EvSources] = []engine.Source{webSrc("Current host", cur, a...), webSrc("New host", nw, b...)}
		} else {
			hf.Evidence[EvSources] = []engine.Source{webSrc("Current host", cur), webSrc("New host", nw)}
		}
		add(hf)
	}

	// The certificate the new host presents for this name.
	if nw.OK() && nw.Cert != nil {
		f := certFinding(nw, time.Now())
		f.Title = strings.Replace(f.Title, "of "+host, "the new host presents for "+host, 1)
		f.Plain = strings.Replace(f.Plain, "of "+host, "the new host presents for "+host, 1)
		if f.Severity == SevError {
			f.Explanation += " After the cutover every visitor would get this certificate."
			f.Plain = fmt.Sprintf("The new host does not have a security certificate browsers would trust for %s. Visitors would see a warning after the move, so fix this first.", host)
		}
		add(f)
	} else if nw.OK() && u.Scheme == "https" {
		add(engine.Finding{Severity: SevError, Title: "The new host presented no certificate", Explanation: "The connection was not secured.",
			Plain:    fmt.Sprintf("The new host has no security certificate for %s, so visitors would see a warning after the move. Set one up first.", host),
			Evidence: map[string]any{EvSources: []engine.Source{webSrc("New host", nw)}}})
	}

	// Time to first byte.
	if len(curTimes) > 0 && len(newTimes) > 0 {
		a, b := middle(curTimes), middle(newTimes)
		f := engine.Finding{Severity: SevInfo, Evidence: map[string]any{"current_ms": curTimes, "new_ms": newTimes}}
		f.Title = fmt.Sprintf("First byte: %.0f ms from the current host, %.0f ms from the new one", a, b)
		f.Explanation = fmt.Sprintf("The middle of %d requests to each, timed by this Mac from sending the request to the first byte of the answer, each on a fresh connection. It reflects this Mac's location and whether each host had the page cached, so treat it as a rough guide.", hostSamples)
		f.Plain = fmt.Sprintf("The host in use today began answering in about %.0f thousandths of a second and the new host in about %.0f, measured from this Mac. Treat it as a rough guide.", a, b)
		line := func(v []float64) []string {
			var out []string
			for i, t := range v {
				out = append(out, fmt.Sprintf("request %d: %.1f ms to first byte", i+1, t))
			}
			return out
		}
		f.Evidence[EvSources] = []engine.Source{webSrc("Current host", cur, line(curTimes)...), webSrc("New host", nw, line(newTimes)...)}
		add(f)
	}

	switch {
	case problems > 0:
		head.Severity = SevError
		head.Title = fmt.Sprintf("The new host %s is not ready to serve %s", via, host)
		head.Explanation = "At least one difference below would break the site for visitors if the name were pointed at the new host now."
		head.Plain = fmt.Sprintf("The new host is not ready for %s. Moving the site there now would break it for visitors.", host)
	case warnings > 0:
		head.Severity = SevWarn
		head.Title = fmt.Sprintf("The new host %s answers for %s, with differences to check", via, host)
		head.Explanation = "Nothing would break outright, but the new host does not answer quite as the current one does."
		head.Plain = fmt.Sprintf("The new host can serve %s, but it does not behave quite like the host in use today. Check the differences before moving.", host)
	default:
		head.Title = fmt.Sprintf("The new host %s answers for %s as the current one does", via, host)
		head.Explanation = "The same request got the same status from both, and the new host presents a certificate browsers accept for this name."
		head.Plain = fmt.Sprintf("The new host serves %s the same way as the host in use today. Nothing was changed to test this.", host)
	}
	head.Explanation += fmt.Sprintf(" dnsview connected to the new host directly while asking for %s by name; no DNS record was changed. Only the headers were read, so the page content itself is not compared.", host)
	res.Findings = append([]engine.Finding{head}, body...)
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

func orAbsent(s string) string {
	if s == "" {
		return "(not sent)"
	}
	return s
}
