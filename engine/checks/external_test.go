package checks_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/internal/testdns"
)

// finding returns the first finding whose title contains part.
func titled(t *testing.T, res *engine.Result, part string) engine.Finding {
	t.Helper()
	for _, f := range res.Findings {
		if strings.Contains(f.Title, part) {
			return f
		}
	}
	var titles []string
	for _, f := range res.Findings {
		titles = append(titles, f.Severity+": "+f.Title)
	}
	t.Fatalf("no finding with %q in its title; got:\n  %s", part, strings.Join(titles, "\n  "))
	return engine.Finding{}
}

// viaJSON round-trips evidence so tests read it as the page does.
func viaJSON(t *testing.T, v any, out any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
}

// registry is a stand-in for the IANA list, an RDAP registry and the WHOIS
// servers, all on loopback.
type registry struct {
	ext      *external.Client
	mu       sync.Mutex
	rdap     map[string]string // domain -> RDAP JSON
	whois    map[string]string // domain -> WHOIS text
	rdapHits int
	whoisQs  []string
}

func newRegistry(t *testing.T, log *engine.RequestLog) *registry {
	t.Helper()
	r := &registry{rdap: map[string]string{}, whois: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if req.URL.Path == "/dns.json" {
			json.NewEncoder(w).Encode(map[string]any{"services": [][][]string{{{"test"}, {"http://" + req.Host + "/rdap/"}}}})
			return
		}
		r.rdapHits++
		body, ok := r.rdap[strings.TrimPrefix(req.URL.Path, "/rdap/domain/")]
		if !ok {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				q := strings.TrimRight(line, "\r\n")
				r.mu.Lock()
				r.whoisQs = append(r.whoisQs, q)
				text, ok := r.whois[q]
				r.mu.Unlock()
				if !ok {
					// The stand-in plays IANA too: every domain is referred to itself.
					text = "refer: whois.registry.test\n"
				}
				fmt.Fprint(conn, text)
			}()
		}
	}()
	r.ext = external.New(external.Options{Log: log, RDAPBootstrap: srv.URL + "/dns.json", AllowHTTP: true,
		WhoisRoot: "whois.root.test", WhoisAddr: func(string) string { return ln.Addr().String() }})
	return r
}

func rdapJSON(registrar, expires string, ns ...string) string {
	var list []string
	for _, n := range ns {
		list = append(list, fmt.Sprintf(`{"ldhName":%q}`, n))
	}
	return fmt.Sprintf(`{"ldhName":"example.test","status":["client transfer prohibited"],
	 "events":[{"eventAction":"registration","eventDate":"2001-02-03T00:00:00Z"},{"eventAction":"expiration","eventDate":%q}],
	 "nameservers":[%s],
	 "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text",%q]]]}]}`, expires, strings.Join(list, ","), registrar)
}

func TestRegistrationOverRDAP(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	reg := newRegistry(t, e.Log())
	expires := time.Now().Add(400 * 24 * time.Hour).UTC().Format(time.RFC3339)
	reg.rdap["example.test"] = rdapJSON("Example Registrar, Inc.", expires, "NS1.EXAMPLE.TEST", "ns2.example.test")

	res, err := checks.Registration(context.Background(), e, reg.ext, checks.RegistrationRequest{Name: "www.Example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "registration" || res.Target != "example.test" {
		t.Errorf("feature %q target %q", res.Feature, res.Target)
	}
	f := titled(t, res, "Registered through Example Registrar, Inc.")
	if f.Severity != checks.SevOK || !strings.Contains(f.Title, "expires on") || f.Evidence["can_watch_expiry"] != true {
		t.Errorf("registration finding: %+v", f)
	}
	if f := titled(t, res, "Registry status"); f.Severity != checks.SevInfo {
		t.Errorf("status finding: %+v", f)
	}
	if f := titled(t, res, "match the live delegation"); f.Severity != checks.SevOK {
		t.Errorf("delegation finding: %+v", f)
	}
	// The findings show the registry's reply and the fields read from it,
	// and the delegation shows the parent zone's answer beside it.
	if got := sourcesText(t, f); !strings.Contains(got, "Registrar: Example Registrar, Inc.") || !strings.Contains(got, "Expires: "+expires[:10]) || !strings.Contains(got, "/domain/example.test") {
		t.Errorf("registration sources:\n%s", got)
	}
	if got := sourcesText(t, titled(t, res, "match the live delegation")); !strings.Contains(got, "Nameserver: ") ||
		!strings.Contains(got, "Live delegation | example.test NS | ") || !strings.Contains(got, "example.test. 300 NS ns1.example.test.") {
		t.Errorf("delegation sources:\n%s", got)
	}
	src := titled(t, res, "Data from")
	if src.Evidence["source"] != "rdap" || !strings.Contains(src.Explanation, "RDAP") {
		t.Errorf("source finding: %+v", src)
	}
	if len(reg.whoisQs) != 0 {
		t.Errorf("WHOIS was asked although RDAP answered: %v", reg.whoisQs)
	}
	// The delegation walk's questions are in the result; the registry calls
	// are in the request log.
	if len(res.Queries) == 0 {
		t.Error("the delegation walk left no queries")
	}
	var https int
	for _, en := range e.Log().Entries() {
		if en.Transport == "https" {
			https++
		}
	}
	if https != 2 {
		t.Errorf("%d https requests in the request log, want 2 (IANA list, registry)", https)
	}
}

func TestRegistrationFallsBackToWhois(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	reg := newRegistry(t, e.Log())
	// example.nordap has no RDAP server in the stand-in IANA list.
	soon := time.Now().Add(10 * 24 * time.Hour).UTC().Format("2006-01-02")
	reg.whois["example.nordap"] = "refer: whois.registry.test\nRegistrar: Whois Registrar Ltd\nRegistry Expiry Date: " + soon + "\nName Server: ns1.elsewhere.test\nDomain Status: clientHold\n"

	res, err := checks.Registration(context.Background(), e, reg.ext, checks.RegistrationRequest{Name: "example.nordap"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := titled(t, res, "Registered through Whois Registrar Ltd")
	if f.Severity != checks.SevWarn || !strings.Contains(f.Title, "expires in") {
		t.Errorf("registration finding: %+v", f)
	}
	if f := titled(t, res, "Registry status: clientHold"); f.Severity != checks.SevWarn {
		t.Errorf("hold finding: %+v", f)
	}
	src := titled(t, res, "Data from whois.registry.test")
	if src.Evidence["source"] != "whois" || !strings.Contains(src.Explanation, "no RDAP server for .nordap") {
		t.Errorf("source finding: %+v", src)
	}
	if reg.rdapHits != 0 {
		t.Errorf("an RDAP registry was asked %d times for a TLD with none", reg.rdapHits)
	}
	// The domain is not in the test DNS tree.
	if f := titled(t, res, "not delegated"); f.Severity != checks.SevWarn {
		t.Errorf("delegation finding: %+v", f)
	}
}

func TestRegistrationFindings(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	reg := newRegistry(t, e.Log())
	run := func(name string) *engine.Result {
		t.Helper()
		res, err := checks.Registration(context.Background(), e, reg.ext, checks.RegistrationRequest{Name: name}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// Expired, and the registry lists a nameserver the parent does not.
	reg.rdap["example.test"] = rdapJSON("R", time.Now().Add(-48*time.Hour).UTC().Format(time.RFC3339), "ns1.example.test", "ns9.other.test")
	res := run("example.test")
	if f := titled(t, res, "expired on"); f.Severity != checks.SevError {
		t.Errorf("expired: %+v", f)
	}
	d := titled(t, res, "differ from the live delegation")
	if d.Severity != checks.SevWarn || !strings.Contains(d.Explanation, "ns9.other.test") || !strings.Contains(d.Explanation, "ns2.example.test") {
		t.Errorf("delegation: %+v", d)
	}

	// Not registered: RDAP says 404, and WHOIS is not asked.
	res = run("nothere.test")
	if f := titled(t, res, "nothere.test is not registered"); f.Severity != checks.SevWarn || len(res.Findings) != 1 {
		t.Errorf("unregistered: %+v", res.Findings)
	}
	if len(reg.whoisQs) != 0 {
		t.Errorf("WHOIS asked after RDAP said the domain does not exist: %v", reg.whoisQs)
	}

	// A broken RDAP answer falls back to WHOIS.
	reg.rdap["broken.test"] = "<html>oops</html>"
	reg.whois["broken.test"] = "refer: whois.registry.test\nRegistrar: Fallback Registrar\n"
	res = run("broken.test")
	if f := titled(t, res, "Registered through Fallback Registrar; the registry gives no expiry date"); f.Severity != checks.SevInfo || f.Evidence["can_watch_expiry"] != false {
		t.Errorf("fallback: %+v", f)
	}

	// Input is validated before anything is sent.
	before := len(e.Log().Entries())
	for _, bad := range []string{"", "192.0.2.1", "com", "bad name.test"} {
		if _, err := checks.Registration(context.Background(), e, reg.ext, checks.RegistrationRequest{Name: bad}, nil); err == nil {
			t.Errorf("Registration(%q) succeeded", bad)
		}
	}
	if len(e.Log().Entries()) != before {
		t.Error("something was sent for invalid input")
	}
}

func TestExpiryWatch(t *testing.T) {
	reg := newRegistry(t, nil)
	reg.rdap["example.test"] = rdapJSON("R", "2027-08-13T04:00:00Z")
	st := checks.ExpiryWatch(context.Background(), reg.ext, "example.test")
	if st.Error != "" || st.Status != "REGISTERED" || len(st.Values) != 1 || st.Values[0] != "expires 2027-08-13" {
		t.Errorf("state: %+v", st)
	}
	if st := checks.ExpiryWatch(context.Background(), reg.ext, "gone.test"); st.Status != "NOT REGISTERED" || st.Error != "" {
		t.Errorf("unregistered: %+v", st)
	}
	reg.whois["example.nordap"] = "refer: whois.registry.test\nRegistrar: X\n"
	if st := checks.ExpiryWatch(context.Background(), reg.ext, "example.nordap"); !strings.Contains(st.Error, "no expiry date") {
		t.Errorf("no expiry: %+v", st)
	}
}

// crtServer is a stand-in for crt.sh.
func crtServer(t *testing.T, log *engine.RequestLog, names ...string) (*external.Client, *int) {
	t.Helper()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if len(names) == 0 {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		var out []map[string]string
		for _, n := range names {
			out = append(out, map[string]string{"name_value": n, "not_before": "2026-01-01T00:00:00", "not_after": "2026-04-01T00:00:00"})
		}
		json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return external.New(external.Options{Log: log, CrtSh: srv.URL, CertPause: time.Millisecond, AllowHTTP: true}), &hits
}

func TestSubdomains(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	srv := testdns.Start(t)
	srv.Set("dangling.example.test.", "dangling.example.test. 300 IN CNAME gone.elsewhere.test.")
	srv.Set("empty.example.test.", `empty.example.test. 300 IN TXT "no address here"`)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}, Timeout: 300 * time.Millisecond, Retries: -1})
	ext, hits := crtServer(t, e.Log(),
		"*.example.test\nexample.test", "www.example.test\nold.example.test", "dangling.example.test", "empty.example.test", "WWW.EXAMPLE.TEST", "other.test")

	// Validation sends nothing.
	if err := checks.ValidateSubdomains(checks.SubdomainsRequest{Name: "192.0.2.1"}); err == nil {
		t.Error("an IP address was accepted")
	}
	if *hits != 0 || len(srv.Seen()) != 0 {
		t.Fatal("something was sent before the run")
	}

	var streamed int
	res, err := checks.Subdomains(context.Background(), e, ext, checks.SubdomainsRequest{Name: "example.test"}, func(engine.Query) { streamed++ })
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
	}
	if *hits != 1 {
		t.Errorf("crt.sh was asked %d times, want 1", *hits)
	}
	head := titled(t, res, "5 names found in certificate logs for example.test")
	var rows []checks.SubdomainRow
	viaJSON(t, head.Evidence["rows"], &rows)
	got := ""
	for _, r := range rows {
		got += fmt.Sprintf("%s=%s%v%v ", r.Name, r.State, r.Addresses, r.Alias)
	}
	want := "dangling.example.test=dangling[][gone.elsewhere.test] empty.example.test=no-address[][] example.test=resolves[192.0.2.10][] " +
		"old.example.test=gone[][] www.example.test=resolves[192.0.2.10][example.test] "
	if got != want {
		t.Errorf("rows:\n got %s\nwant %s", got, want)
	}
	if f := titled(t, res, "1 alias points to a target that does not exist"); f.Severity != checks.SevWarn {
		t.Errorf("dangling finding: %+v", f)
	}
	if f := titled(t, res, "1 name no longer resolves"); f.Severity != checks.SevInfo {
		t.Errorf("gone finding: %+v", f)
	}
	if f := titled(t, res, "1 wildcard certificate name"); !strings.Contains(fmt.Sprint(f.Evidence["names"]), "*.example.test") {
		t.Errorf("wildcard finding: %+v", f)
	}
	if streamed != len(res.Queries) || streamed == 0 {
		t.Errorf("streamed %d of %d queries", streamed, len(res.Queries))
	}
	// The wildcard is never looked up, and no name is guessed: every
	// question is for a name the logs returned or an alias target.
	for _, s := range srv.Seen() {
		name := strings.Fields(s)[0]
		if strings.Contains(name, "*") || !(strings.HasSuffix(name, "example.test.") || name == "gone.elsewhere.test.") {
			t.Errorf("unexpected lookup: %s", s)
		}
	}
}

// The CDN map: each live name is placed by its alias, and by its network
// when the owner lookup is asked for.
func TestSubdomainsMapTheEstate(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	srv := testdns.Start(t)
	srv.Set("shop.example.test.", "shop.example.test. 300 IN CNAME shop.map.fastly.net.")
	srv.Set("shop.map.fastly.net.", "shop.map.fastly.net. 60 IN A 192.0.2.80")
	srv.Set("app.example.test.", "app.example.test. 300 IN A 198.51.100.7")
	srv.Set("api.example.test.", "api.example.test. 300 IN A 198.51.100.9")
	srv.Set("own.example.test.", "own.example.test. 300 IN A 203.0.113.5")
	srv.Set("0.100.51.198.origin.asn.cymru.com.", `0.100.51.198.origin.asn.cymru.com. 300 IN TXT "14061 | 198.51.100.0/24 | US | arin | 2020-01-02"`)
	srv.Set("0.113.0.203.origin.asn.cymru.com.", `0.113.0.203.origin.asn.cymru.com. 300 IN TXT "64500 | 203.0.113.0/24 | ZZ | arin | 2020-01-02"`)
	srv.Set("AS64500.asn.cymru.com.", `AS64500.asn.cymru.com. 300 IN TXT "64500 | ZZ | arin | 2020-01-02 | EXAMPLE-NET - Example Networks, ZZ"`)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}, Timeout: 300 * time.Millisecond, Retries: -1})
	ext, _ := crtServer(t, e.Log(), "shop.example.test", "app.example.test", "api.example.test", "own.example.test")
	cymru := func() int {
		n := 0
		for _, q := range srv.Seen() {
			if strings.Contains(q, "cymru.com") {
				n++
			}
		}
		return n
	}
	place := func(owner bool) (string, engine.Finding) {
		res, err := checks.Subdomains(context.Background(), e, ext, checks.SubdomainsRequest{Name: "example.test", Owner: owner}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			requirePlainFinding(t, f)
		}
		var rows []checks.SubdomainRow
		viaJSON(t, titled(t, res, "4 names found in certificate logs for example.test").Evidence["rows"], &rows)
		got := ""
		for _, r := range rows {
			got += fmt.Sprintf("%s=%s/%s/%s/%s ", strings.TrimSuffix(r.Name, ".example.test"), r.Service, r.Kind, r.By, r.Network)
		}
		for _, f := range res.Findings {
			if _, ok := f.Evidence["estate"]; ok {
				return got, f
			}
		}
		t.Fatalf("no CDN map finding: %+v", res.Findings)
		return "", engine.Finding{}
	}

	got, f := place(false)
	if want := "api=/// app=/// own=/// shop=Fastly/cdn/alias/ "; got != want {
		t.Errorf("by alias only:\n got %s\nwant %s", got, want)
	}
	if f.Title != "4 live names under example.test: 1 on Fastly, 3 not recognised" || cymru() != 0 {
		t.Errorf("by alias only: %q, %d questions to Team Cymru", f.Title, cymru())
	}

	got, f = place(true)
	if want := "api=DigitalOcean/cloud/network/ app=DigitalOcean/cloud/network/ own=///AS64500 EXAMPLE-NET - Example Networks, ZZ shop=Fastly/cdn/alias/ "; got != want {
		t.Errorf("with the owner lookup:\n got %s\nwant %s", got, want)
	}
	if f.Title != "4 live names under example.test: 2 on DigitalOcean, 1 on Fastly, 1 not recognised" {
		t.Errorf("with the owner lookup: %q", f.Title)
	}
	// The map shows the answer that placed each name, and the network-owner
	// answers for the names placed by their network.
	from := sourcesText(t, f)
	for _, want := range []string{
		"shop.example.test: Fastly, by its alias | shop.example.test A | ",
		"shop.example.test. 300 CNAME shop.map.fastly.net.",
		"app.example.test: DigitalOcean, by its network | app.example.test A | ",
		`Network owner (Team Cymru) | 0.100.51.198.origin.asn.cymru.com TXT | `,
		`"14061 | 198.51.100.0/24 | US | arin | 2020-01-02"`,
		"own.example.test: not recognised, network AS64500 EXAMPLE-NET - Example Networks, ZZ | ",
	} {
		if !strings.Contains(from, want) {
			t.Errorf("the CDN map's sources lack %q:\n%s", want, from)
		}
	}
	// One question for each network, one for the unknown operator's name,
	// and none for the name its alias already placed at a CDN.
	if cymru() != 3 {
		t.Errorf("%d questions went to Team Cymru, want 3", cymru())
	}
}

func TestVendors(t *testing.T) {
	srv := testdns.Start(t)
	// The stand-in holds one record type for each call.
	srv.Set("example.test.", "example.test. 300 IN NS ada.ns.cloudflare.com.", "example.test. 300 IN NS bob.ns.cloudflare.com.")
	srv.Set("example.test.", "example.test. 300 IN MX 1 aspmx.l.google.com.", "example.test. 300 IN MX 5 mx.unknown.test.")
	srv.Set("example.test.",
		`example.test. 300 IN TXT "v=spf1 include:_spf.google.com include:sendgrid.net include:spf.unknown.test -all"`,
		`example.test. 300 IN TXT "google-site-verification=SECRETTOKEN"`,
		`example.test. 300 IN TXT "fastly-domain-delegation-abc123=SECRET2"`,
		`example.test. 300 IN TXT "mystery-verification=SECRET3"`)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}, Timeout: 300 * time.Millisecond, Retries: -1})
	res, err := checks.Vendors(context.Background(), e, checks.VendorsRequest{Name: "example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "vendors" || len(res.Queries) != 3 {
		t.Fatalf("feature %q, %d queries", res.Feature, len(res.Queries))
	}
	for _, want := range []string{
		"5 companies found in the DNS records of example.test",
		"DNS hosting: Cloudflare",
		"Receives mail: Google Workspace",
		"May send mail as the domain: Google Workspace, SendGrid",
		"Ownership proved to: Google, Fastly",
		"1 other TXT record dnsview does not recognise",
	} {
		titled(t, res, want)
	}
	// The evidence gives, for each company, the question asked and the
	// record that came back, in full, so the finding can be checked.
	var proof []engine.Source
	show := func() string {
		got := ""
		for _, v := range proof {
			got += v.For + " <- " + v.Asked + ": " + strings.Join(v.Answer, " + ") + "; "
		}
		return got
	}
	viaJSON(t, titled(t, res, "Ownership proved to").Evidence["sources"], &proof)
	if got, want := show(), `Google <- example.test TXT: example.test. 300 TXT "google-site-verification=SECRETTOKEN"; Fastly <- example.test TXT: example.test. 300 TXT "fastly-domain-delegation-abc123=SECRET2"; `; got != want {
		t.Errorf("proof:\n got %s\nwant %s", got, want)
	}
	viaJSON(t, titled(t, res, "DNS hosting").Evidence["sources"], &proof)
	if got, want := show(), `Cloudflare <- example.test NS: example.test. 300 NS ada.ns.cloudflare.com.; Cloudflare <- example.test NS: example.test. 300 NS bob.ns.cloudflare.com.; `; got != want {
		t.Errorf("DNS proof:\n got %s\nwant %s", got, want)
	}
	viaJSON(t, titled(t, res, "May send mail").Evidence["sources"], &proof)
	if len(proof) != 2 || proof[1].For != "SendGrid (include:sendgrid.net)" || !strings.Contains(proof[1].Answer[0], `TXT "v=spf1 `) || proof[1].Of == "" {
		t.Errorf("sender proof: %+v", proof)
	}
	all, _ := json.Marshal(res.Findings)
	if !strings.Contains(string(all), "mystery-verification=SECRET3") {
		t.Error("the unrecognised record is not listed as published")
	}
	if err := checks.ValidateVendors(checks.VendorsRequest{Name: "192.0.2.1"}); err == nil {
		t.Error("an IP address was accepted")
	}
}

func TestSubdomainsWhenCrtShIsDown(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}})
	ext, _ := crtServer(t, e.Log())
	res, err := checks.Subdomains(context.Background(), e, ext, checks.SubdomainsRequest{Name: "example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
	}
	f := titled(t, res, "crt.sh is not answering")
	if f.Severity != checks.SevError || !strings.Contains(f.Explanation, "HTTP 502") || !strings.Contains(f.Explanation, "Try again") {
		t.Errorf("finding: %+v", f)
	}
	if len(srv.Seen()) != 0 {
		t.Error("names were looked up although the search failed")
	}
}

// fakeProvider is a provider held in memory. It counts every call.
type fakeProvider struct {
	records []external.ProviderRecord
	ns      []string
	calls   []string
	err     error
}

func (f *fakeProvider) Name() string { return "Testbun" }
func (f *fakeProvider) Check(context.Context) error {
	f.calls = append(f.calls, "check")
	return f.err
}
func (f *fakeProvider) Zones(context.Context) ([]external.Zone, error) {
	f.calls = append(f.calls, "zones")
	return []external.Zone{{Name: "example.test", Status: "ACTIVE", APIAccess: true}, {Name: "locked.test", Status: "ACTIVE"}}, f.err
}
func (f *fakeProvider) Records(_ context.Context, zone string) ([]external.ProviderRecord, error) {
	f.calls = append(f.calls, "records "+zone)
	return f.records, f.err
}
func (f *fakeProvider) Nameservers(_ context.Context, zone string) ([]string, error) {
	f.calls = append(f.calls, "nameservers "+zone)
	return f.ns, f.err
}

func rec(name, typ, content string, ttl uint32, prio int) external.ProviderRecord {
	return external.ProviderRecord{Name: name, Type: typ, Content: content, TTL: ttl, Priority: prio}
}

func driftEngine(t *testing.T) (*engine.Engine, *testdns.Hierarchy) {
	h := testdns.NewHierarchy(t)
	h.Resolver.Set("example.test", "example.test. 300 IN NS ns1.example.test.", "example.test. 300 IN NS ns2.example.test.")
	return treeEngine(h, h.Resolver), h
}

func TestProviderDrift(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	e, h := driftEngine(t)
	// One nameserver is behind for the mail record.
	h.NS2.Set("example.test", "example.test. 300 IN MX 10 oldmail.example.test.")
	p := &fakeProvider{ns: []string{"ns1.example.test", "ns2.example.test"}, records: []external.ProviderRecord{
		rec("example.test", "A", "192.0.2.10", 300, -1),                          // match
		rec("example.test", "MX", "mail.example.test", 300, 10),                  // one server differs
		rec("example.test", "TXT", "v=spf1 -all", 600, -1),                       // match, TTL differs
		rec("www.example.test", "CNAME", "example.test", 300, -1),                // match
		rec("example.test", "AAAA", "2001:db8::99", 300, -1),                     // deliberately mismatched
		rec("new.example.test", "A", "192.0.2.77", 300, -1),                      // not on the nameservers
		rec("_sip._tcp.example.test", "SRV", "5 5060 sip.example.test", 300, 10), // match
		rec("example.test", "CAA", `0 issue "letsencrypt.org"`, 300, -1),         // match
		rec("example.test", "HTTPS", "1 . alpn=h3", 300, -1),                     // differs, uncertain type
		rec("example.test", "ALIAS", "target.example.net", 300, -1),              // skipped
	}}

	res, err := checks.Provider(context.Background(), e, p, checks.ProviderRequest{Zone: "Example.test."}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Every finding shows what the provider holds beside what was served.
	for _, f := range res.Findings {
		if sourcesText(t, f) == "" {
			t.Errorf("no sources under %q", f.Title)
		}
	}
	drift := sourcesText(t, titled(t, res, "Drift between the provider and the live zone"))
	for _, want := range []string{
		"example.test MX at Testbun | Records held for example.test | Testbun API (https), read with your key | example.test 300 MX 10 mail.example.test",
		"example.test MX as served | example.test MX | ",
		"example.test. 300 MX 10 oldmail.example.test.",
		"new.example.test A as served | new.example.test A | ",
	} {
		if !strings.Contains(drift, want) {
			t.Errorf("the drift finding's sources lack %q:\n%s", want, drift)
		}
	}
	head := res.Findings[0]
	var rows []checks.DriftRow
	viaJSON(t, head.Evidence["rows"], &rows)
	got := ""
	for _, r := range rows {
		got += fmt.Sprintf("%s %s=%s ", r.Name, r.Type, r.State)
	}
	want := "example.test A=match example.test MX=differs example.test TXT=match www.example.test CNAME=match example.test AAAA=differs " +
		"new.example.test A=missing _sip._tcp.example.test SRV=match example.test CAA=match example.test HTTPS=uncertain example.test ALIAS=skipped "
	if got != want {
		t.Errorf("rows:\n got %s\nwant %s", got, want)
	}
	if head.Severity != checks.SevWarn || !strings.Contains(head.Title, "3 of 9 record sets at Testbun are not what the nameservers serve") {
		t.Errorf("headline: %s: %s", head.Severity, head.Title)
	}
	mx := rows[1]
	if len(mx.Differing) != 1 || mx.Differing[0] != "ns2.example.test" || mx.Live[0] != "10 oldmail.example.test." {
		t.Errorf("MX row: %+v", mx)
	}
	if aaaa := rows[4]; aaaa.Live[0] != "2001:db8::10" || aaaa.Provider[0] != "2001:db8::99" || len(aaaa.Differing) != 2 {
		t.Errorf("AAAA row: %+v", aaaa)
	}
	if txt := rows[2]; !txt.TTLDiffers || txt.LiveTTL != 300 || txt.ProviderTTL != 600 {
		t.Errorf("TXT row: %+v", txt)
	}
	d := titled(t, res, "Drift between the provider and the live zone")
	if d.Severity != checks.SevWarn || !strings.Contains(d.Explanation, "example.test AAAA") || !strings.Contains(d.Explanation, "new.example.test A") {
		t.Errorf("drift finding: %+v", d)
	}
	if f := titled(t, res, "nameservers set at Testbun are the ones in use"); f.Severity != checks.SevOK {
		t.Errorf("nameserver finding: %+v", f)
	}
	titled(t, res, "1 record set may differ")
	titled(t, res, "1 record set with a different TTL")
	// The provider was only read: one call for records, one for nameservers.
	if strings.Join(p.calls, ",") != "records example.test,nameservers example.test" {
		t.Errorf("provider calls: %v", p.calls)
	}
	// Each compared record set was asked for at both nameservers, directly.
	if n := len(tagged(res, checks.TagDrift)); n != 18 {
		t.Errorf("%d drift questions, want 18", n)
	}
}

func TestProviderNameserversElsewhere(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	e, _ := driftEngine(t)
	p := &fakeProvider{ns: []string{"ns1.provider.test", "ns2.provider.test"}, records: []external.ProviderRecord{rec("example.test", "A", "192.0.2.10", 300, -1)}}
	res, err := checks.Provider(context.Background(), e, p, checks.ProviderRequest{Zone: "example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Severity != checks.SevOK || !strings.Contains(res.Findings[0].Title, "matches the live answers") {
		t.Errorf("headline: %+v", res.Findings[0].Title)
	}
	f := titled(t, res, "differ from the ones in use")
	if f.Severity != checks.SevWarn || !strings.Contains(f.Explanation, "ns1.provider.test") || !strings.Contains(f.Explanation, "ns1.example.test") {
		t.Errorf("nameserver finding: %+v", f)
	}
}

func TestProviderZonesAndErrors(t *testing.T) {
	e, _ := driftEngine(t)
	p := &fakeProvider{}
	res, err := checks.Provider(context.Background(), e, p, checks.ProviderRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := titled(t, res, "2 domains at Testbun")
	var zones []external.Zone
	viaJSON(t, f.Evidence["zones"], &zones)
	if len(zones) != 2 || !strings.Contains(f.Explanation, "1 domain has API access switched off") || len(res.Queries) != 0 {
		t.Errorf("zones finding: %+v", f)
	}

	p = &fakeProvider{err: fmt.Errorf("Porkbun did not accept the API key")}
	res, _ = checks.Provider(context.Background(), e, p, checks.ProviderRequest{}, nil)
	if f := titled(t, res, "Could not list the domains"); f.Severity != checks.SevError {
		t.Errorf("error finding: %+v", f)
	}
	res, _ = checks.Provider(context.Background(), e, p, checks.ProviderRequest{Zone: "example.test"}, nil)
	if f := titled(t, res, "Could not read the records"); f.Severity != checks.SevError || len(res.Queries) != 0 {
		t.Errorf("error finding: %+v", f)
	}
	for _, bad := range []string{"192.0.2.1", "bad zone", "com", "*.example.test"} {
		if err := checks.ValidateProvider(checks.ProviderRequest{Zone: bad}); err == nil {
			t.Errorf("zone %q was accepted", bad)
		}
	}
}

func TestNormValue(t *testing.T) {
	for _, c := range []struct{ typ, a, b string }{
		{"A", "192.0.2.10", "192.0.2.10"},
		{"AAAA", "2001:DB8:0:0:0:0:0:10", "2001:db8::10"},
		{"CNAME", "Example.TEST.", "example.test"},
		{"MX", "10 Mail.example.test.", "10 mail.example.test"},
		{"SRV", "10 5 5060 sip.example.test.", "10 5 5060 SIP.example.test"},
		{"TXT", `"v=spf1 " "-all"`, "v=spf1 -all"},
		{"TXT", `"say \"hi\" \065"`, `say "hi" A`},
		{"CAA", `0 ISSUE "letsencrypt.org"`, "0 issue letsencrypt.org"},
		{"TLSA", "3 1 1  ABCDEF", "3 1 1 abcdef"},
	} {
		if x, y := checks.NormValue(c.typ, c.a), checks.NormValue(c.typ, c.b); x != y {
			t.Errorf("%s: %q and %q normalise to %q and %q", c.typ, c.a, c.b, x, y)
		}
	}
	if checks.NormValue("TXT", "v=spf1 -all") == checks.NormValue("TXT", "v=spf1 ~all") {
		t.Error("different TXT values compare equal")
	}
}

// globalping is a stand-in for the Globalping API.
type globalping struct {
	mu      sync.Mutex
	posts   int
	tokens  []string
	limited bool
	// answer is what every probe's resolver returns: "A 192.0.2.10 120",
	// "NXDOMAIN" or "FAIL".
	answers    map[string]string // continent -> answer
	fullSample bool              // return every requested probe instead of one per region
}

func (g *globalping) client(t *testing.T, log *engine.RequestLog) *external.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.tokens = append(g.tokens, r.Header.Get("Authorization"))
		continents := []string{"OC", "AS", "EU", "NA", "SA", "AF"}
		if g.fullSample {
			continents = nil
			for _, loc := range checks.RegionalProbes {
				for range loc.Limit {
					continents = append(continents, loc.Continent)
				}
			}
		}
		if r.Method == "POST" {
			g.posts++
			if g.limited {
				w.Header().Set("Retry-After", "600")
				w.WriteHeader(http.StatusTooManyRequests)
				fmt.Fprint(w, `{"error":{"type":"rate_limit_exceeded","message":"You have run out of tests for this hour"}}`)
				return
			}
			w.Header().Set("X-RateLimit-Limit", "250")
			w.Header().Set("X-RateLimit-Remaining", "230")
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"id":"m1","probesCount":%d}`, len(continents))
			return
		}
		var results []string
		for _, c := range continents {
			a := g.answers[c]
			result := `{"status":"finished","statusCodeName":"NXDOMAIN","resolver":"private","answers":[]}`
			switch f := strings.Fields(a); {
			case a == "FAIL":
				result = `{"status":"failed","rawOutput":"timeout"}`
			case len(f) == 3:
				result = fmt.Sprintf(`{"status":"finished","statusCodeName":"NOERROR","resolver":"private","answers":[{"name":"example.test.","type":%q,"ttl":%s,"class":"IN","value":%q}]}`, f[0], f[2], f[1])
			}
			results = append(results, fmt.Sprintf(`{"probe":{"continent":%q,"country":"XX","city":"City %s","network":"Net","latitude":10,"longitude":20},"result":%s}`, c, c, result))
		}
		fmt.Fprintf(w, `{"id":"m1","status":"finished","results":[%s]}`, strings.Join(results, ","))
	}))
	t.Cleanup(srv.Close)
	return external.New(external.Options{Log: log, Globalping: srv.URL, AllowHTTP: true})
}

// regionalEngine sends the three public resolvers to one stand-in.
func regionalEngine(t *testing.T) (*engine.Engine, *testdns.Hierarchy, *testdns.Server) {
	e, h := driftEngine(t)
	public := testdns.Start(t)
	for _, ip := range []string{"8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"} {
		h.Map(ip, public)
	}
	return e, h, public
}

func TestRegionalRound(t *testing.T) {
	defer external.FastPollForTest()()
	e, _, public := regionalEngine(t)
	// The public resolvers still hold the old address, with 200 seconds left.
	public.Set("example.test.", "example.test. 200 IN A 192.0.2.1")
	g := &globalping{answers: map[string]string{"OC": "A 192.0.2.10 300", "AS": "A 192.0.2.10 250", "EU": "A 192.0.2.1 90", "NA": "A 192.0.2.1 3000", "SA": "FAIL", "AF": "A 192.0.2.10 10"}}
	ext := g.client(t, e.Log())

	since := time.Now().Add(-10 * time.Minute)
	res, round, err := checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", Type: "A", Expected: "192.0.2.10", Since: since}, "gp-token", nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if res.Feature != "regional" {
		t.Errorf("feature %q", res.Feature)
	}
	// 3 probes new; 2 probes and 3 resolvers old; 1 probe failed.
	if round.New != 3 || round.Old != 5 || round.Errors != 1 || round.Overall != 37 || round.ProbeAnswered != 5 || round.Done {
		t.Errorf("round: %+v", round)
	}
	if round.Regions["Oceania"] != 100 || round.Regions["Europe"] != 0 || round.Regions[checks.RegionResolvers] != 0 {
		t.Errorf("regions: %v", round.Regions)
	}
	if _, has := round.Regions["South America"]; has {
		t.Errorf("a region with no answers has a percentage: %v", round.Regions)
	}
	head := res.Findings[0]
	if head.Severity != checks.SevInfo || !strings.Contains(head.Title, "3 of 8 vantage points return the new value (37%)") || !strings.Contains(head.Explanation, "3 matched, 1 failed, 14 did not report") {
		t.Errorf("headline: %s / %s", head.Title, head.Explanation)
	}
	var points []checks.RegionalPoint
	viaJSON(t, head.Evidence["points"], &points)
	got := ""
	for _, p := range points {
		got += fmt.Sprintf("%s:%s:%s ", p.Region, p.Kind, p.State)
	}
	want := "Oceania:probe:new Asia:probe:new Europe:probe:old North America:probe:old South America:probe:error Africa:probe:new " +
		"Public resolvers:resolver:old Public resolvers:resolver:old Public resolvers:resolver:old "
	if got != want {
		t.Errorf("points:\n got %s\nwant %s", got, want)
	}
	if p := points[2]; p.TTL != 90 || !p.HasTTL || p.Answer[0] != "192.0.2.1" || !p.HasPos || p.Label != "City EU, XX (Net)" {
		t.Errorf("Europe probe: %+v", p)
	}
	var table []checks.RegionRow
	viaJSON(t, head.Evidence["regions"], &table)
	if len(table) != 7 || table[0].Region != "Oceania" || table[5].Region != "Africa" || table[4].Pct != -1 || table[4].Errors != 1 || table[6].Region != checks.RegionResolvers {
		t.Errorf("table: %+v", table)
	}
	// The reference: both nameservers serve the new value.
	if f := titled(t, res, "authoritative servers all serve the new value"); f.Severity != checks.SevOK {
		t.Errorf("reference: %+v", f)
	}
	// Worst case: the longest old TTL seen is 3000 seconds, from now.
	if round.OldTTL != 3000 || round.WorstCase == nil {
		t.Fatalf("old TTL %d, worst case %v", round.OldTTL, round.WorstCase)
	}
	if d := time.Until(*round.WorstCase); d < 49*time.Minute || d > 51*time.Minute {
		t.Errorf("worst case in %v, want about 50 minutes", d)
	}
	// The worst case rests on the old answers and the TTL left on each; the
	// sample finding on the Globalping requests and every probe's report.
	var from []engine.Source
	viaJSON(t, titled(t, res, "Worst case: fully propagated by").Evidence["sources"], &from)
	if all := fmt.Sprintf("%+v", from); len(from) < 2 || !strings.Contains(all, " 3000 A ") || !strings.Contains(all, "Start of this run") {
		t.Errorf("worst-case sources: %+v", from)
	}
	viaJSON(t, titled(t, res, "A sample of networks, not a census").Evidence["sources"], &from)
	if all := fmt.Sprintf("%+v", from); len(from) < 3 || !strings.Contains(from[0].Answer[0], "Measurement ") || !strings.Contains(all, "Globalping probe, asking its own resolver") {
		t.Errorf("probe sources: %+v", from)
	}
	viaJSON(t, titled(t, res, "authoritative servers all serve the new value").Evidence["sources"], &from)
	if len(from) == 0 || from[0].Asked != "example.test A" || !strings.Contains(from[0].Answer[0], " A 192.0.2.10") {
		t.Errorf("reference sources: %+v", from)
	}
	if f := titled(t, res, "A sample of networks, not a census"); !strings.Contains(f.Explanation, "230 of this hour's 250") {
		t.Errorf("sample finding: %+v", f)
	}
	// The token went to Globalping only, and is nowhere in the result or log.
	blob, _ := json.Marshal(res)
	if strings.Contains(string(blob), "gp-token") {
		t.Error("the token is in the result")
	}
	for _, en := range e.Log().Entries() {
		if strings.Contains(en.Question+en.Destination, "gp-token") {
			t.Errorf("the token is in the request log: %+v", en)
		}
	}
	if g.posts != 1 || g.tokens[0] != "Bearer gp-token" {
		t.Errorf("%d measurements, tokens %v", g.posts, g.tokens)
	}
}

func TestRegionalDoneAndNotPublished(t *testing.T) {
	defer external.FastPollForTest()()
	e, h, public := regionalEngine(t)
	all := map[string]string{"OC": "A 192.0.2.10 300", "AS": "A 192.0.2.10 300", "EU": "A 192.0.2.10 300", "NA": "A 192.0.2.10 300", "SA": "A 192.0.2.10 300", "AF": "FAIL"}
	g := &globalping{answers: all}
	ext := g.client(t, e.Log())
	_ = public // serves 192.0.2.10 for example.test, as the zone does

	res, round, err := checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", Expected: "192.0.2.10"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if !round.Done || round.Overall != 100 || round.WorstCase != nil || round.Errors != 1 {
		t.Errorf("round: %+v", round)
	}
	if res.Findings[0].Severity != checks.SevOK || !strings.Contains(res.Findings[0].Title, "All usable replies match the new value (8 of 23 requested)") {
		t.Errorf("headline: %+v", res.Findings[0])
	}
	for _, tok := range g.tokens {
		if tok != "" {
			t.Errorf("Authorization %q sent with no token", tok)
		}
	}

	// A cutover watch looks for a destination, not one value: here a
	// network the addresses should be in.
	res, round, err = checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", MovedTo: "192.0.2.0/24"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if !round.Done || round.Expected != "an address in 192.0.2.0/24" || round.FromNameservers {
		t.Errorf("moved-to round: %+v", round)
	}
	res, round, _ = checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", MovedTo: "198.51.100.0/24"}, "", nil)
	requireSourced(t, res)
	if round.Done || round.New != 0 || round.Old != 8 {
		t.Errorf("moved-to round, wrong network: %+v", round)
	}
	// The same for a provider: nothing here is an alias into Fastly.
	_, round, _ = checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", MovedTo: "Fastly"}, "", nil)
	if round.Done || round.New != 0 || round.Expected != "an alias that belongs to Fastly" {
		t.Errorf("moved-to round, provider: %+v", round)
	}

	// A value the zone does not serve: nothing can propagate.
	res, round, _ = checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", Expected: "192.0.2.99"}, "", nil)
	requireSourced(t, res)
	if round.Done || round.New != 0 {
		t.Errorf("round: %+v", round)
	}
	if f := titled(t, res, "authoritative servers do not serve the expected value"); f.Severity != checks.SevWarn {
		t.Errorf("reference: %+v", f)
	}

	// A new name: caches hold "no such record" for the zone's negative TTL.
	h.NS1.Set("fresh.example.test.", "fresh.example.test. 300 IN A 192.0.2.50")
	h.NS2.Set("fresh.example.test.", "fresh.example.test. 300 IN A 192.0.2.50")
	g.answers = map[string]string{"OC": "NXDOMAIN", "AS": "A 192.0.2.50 300", "EU": "NXDOMAIN", "NA": "NXDOMAIN", "SA": "NXDOMAIN", "AF": "NXDOMAIN"}
	res, round, _ = checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "fresh.example.test", Expected: "192.0.2.50"}, "", nil)
	requireSourced(t, res)
	if round.OldTTL != 300 || round.WorstCase == nil {
		t.Errorf("negative TTL: old TTL %d worst case %v", round.OldTTL, round.WorstCase)
	}
	titled(t, res, "authoritative servers all serve the new value")
}

// With no expected value, the new value is what the zone's own nameservers
// return, and an alias has propagated wherever a resolver follows it.
func TestRegionalTakesTheNewValueFromTheNameservers(t *testing.T) {
	defer external.FastPollForTest()()
	e, h, public := regionalEngine(t)
	g := &globalping{answers: map[string]string{"OC": "A 192.0.2.10 300", "AS": "A 192.0.2.10 300", "EU": "A 192.0.2.1 90", "NA": "A 192.0.2.10 300", "SA": "A 192.0.2.10 300", "AF": "FAIL"}}
	ext := g.client(t, e.Log())

	res, round, err := checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	// The zone serves 192.0.2.10: 4 probes and 3 resolvers have it, 1 probe does not.
	if round.Expected != "192.0.2.10" || !round.FromNameservers || round.New != 7 || round.Old != 1 || round.Errors != 1 || round.Done {
		t.Errorf("round: %+v", round)
	}
	if ev := res.Findings[0].Evidence; ev["expected"] != "192.0.2.10" || ev["from_nameservers"] != true {
		t.Errorf("evidence: %v %v", ev["expected"], ev["from_nameservers"])
	}
	if f := titled(t, res, "The new value is what the nameservers serve now"); !strings.Contains(f.Explanation, "192.0.2.10") {
		t.Errorf("reference: %+v", f)
	}

	// An alias into another zone: the nameservers return the alias alone.
	alias := "cdn.example.test. 300 IN CNAME edge.other.test."
	h.NS1.Set("cdn.example.test.", alias)
	h.NS2.Set("cdn.example.test.", alias)
	public.Set("cdn.example.test.", alias)
	g.answers = map[string]string{"OC": "CNAME edge.other.test. 60", "AS": "CNAME EDGE.other.test. 60", "EU": "A 192.0.2.1 90", "NA": "CNAME old.other.test. 60", "SA": "NXDOMAIN", "AF": "FAIL"}
	_, round, err = checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "cdn.example.test"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// 2 probes and 3 resolvers follow the alias; 3 probes do not; 1 failed.
	if round.Expected != "CNAME edge.other.test." || round.New != 5 || round.Old != 3 || round.Errors != 1 {
		t.Errorf("alias round: %+v", round)
	}

	// A record that was removed has propagated where it is gone.
	g.answers = map[string]string{"OC": "NXDOMAIN", "AS": "A 192.0.2.1 90", "EU": "NXDOMAIN", "NA": "NXDOMAIN", "SA": "NXDOMAIN", "AF": "NXDOMAIN"}
	_, round, err = checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "gone.example.test"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if round.Expected != "no record" || round.New != 8 || round.Old != 1 {
		t.Errorf("removed round: %+v", round)
	}
}

func TestRegionalAllowanceUsedUp(t *testing.T) {
	defer external.FastPollForTest()()
	e, _, _ := regionalEngine(t)
	g := &globalping{limited: true}
	ext := g.client(t, e.Log())
	res, round, err := checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", Expected: "192.0.2.10"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	f := titled(t, res, "Globalping's allowance is used up")
	if f.Severity != checks.SevError || !strings.Contains(f.Explanation, "run out of tests for this hour.") || !strings.Contains(f.Explanation, "next try is at") {
		t.Errorf("finding: %+v", f)
	}
	if round.Paused == nil || round.ProbesAsked || round.Done {
		t.Fatalf("round: %+v", round)
	}
	if d := time.Until(*round.Paused); d < 9*time.Minute || d > 11*time.Minute {
		t.Errorf("paused for %v, want about 10 minutes", d)
	}
	if !strings.Contains(res.Findings[0].Title, "no regional probe answered") {
		t.Errorf("headline: %s", res.Findings[0].Title)
	}
	// The resolvers asked directly still count.
	if round.New != 3 {
		t.Errorf("round: %+v", round)
	}
	if g.posts != 1 {
		t.Errorf("%d measurements were tried, want 1", g.posts)
	}
}

func TestRegionalValidation(t *testing.T) {
	for _, bad := range []checks.RegionalRequest{
		{Name: "example.test", Type: "A", Expected: "not-an-ip"},
		{Name: "example.test", Type: "A", Expected: "2001:db8::1"},
		{Name: "example.test", Type: "AAAA", Expected: "192.0.2.1"},
		{Name: "example.test", Type: "CAA", Expected: "0 issue x"},
		{Name: "bad name", Expected: "192.0.2.1"},
		{Name: "example.test", Type: "TXT", Expected: "a\nb"},
		// A cutover watch takes a destination in place of a value.
		{Name: "example.test", Type: "A", Expected: "192.0.2.1", MovedTo: "Fastly"},
		{Name: "example.test", Type: "TXT", MovedTo: "Fastly"},
		{Name: "example.test", Type: "A", MovedTo: "Hetzner"},
		{Name: "example.test", Type: "A", MovedTo: "nonsense"},
		{Name: "example.test", Type: "A", MovedTo: "192.0.2.0/99"},
	} {
		if err := checks.ValidateRegional(bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	for _, to := range []string{"fastly", "shop.map.fastly.net.", "192.0.2.0/24", "2001:db8::/32"} {
		if err := checks.ValidateRegional(checks.RegionalRequest{Name: "example.test", Type: "A", MovedTo: to}); err != nil {
			t.Errorf("moved to %q: %v", to, err)
		}
	}
	// No expected value is allowed: the nameservers supply it.
	if err := checks.ValidateRegional(checks.RegionalRequest{Name: "example.test"}); err != nil {
		t.Error(err)
	}
	if err := checks.ValidateRegional(checks.RegionalRequest{Name: "example.test", Type: "TXT", Expected: `"v=spf1 -all"`}); err != nil {
		t.Error(err)
	}
	total := 0
	for _, l := range checks.RegionalProbes {
		total += l.Limit
	}
	// 20 probes every 5 minutes is 240 tests an hour, inside the 250 allowed.
	if perHour := total * int(time.Hour/checks.RegionalInterval); total != 20 || perHour > 250 {
		t.Errorf("%d probes a round, %d tests an hour", total, perHour)
	}
}

func TestRegionalRequiresProbeAnswer(t *testing.T) {
	defer external.FastPollForTest()()
	e, _, public := regionalEngine(t)
	g := &globalping{answers: map[string]string{}}
	ext := g.client(t, e.Log())
	for _, tc := range []struct {
		name        string
		responding  int
		publicFails bool
		done        bool
	}{
		{"only public resolvers", 0, false, false},
		{"no replies", 0, true, false},
		{"one usable probe", 1, false, true},
		{"all returned probes agree", 6, false, true},
		{"full coverage", 20, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.mu.Lock()
			g.fullSample = tc.responding == 20
			for i, c := range []string{"OC", "AS", "EU", "NA", "SA", "AF"} {
				g.answers[c] = "FAIL"
				if i < tc.responding {
					g.answers[c] = "A 192.0.2.10 300"
				}
			}
			g.mu.Unlock()
			public.SetRcode(0)
			want := tc.responding + 3
			if tc.publicFails {
				public.SetRcode(2)
				want -= 3
			}
			res, r, err := checks.Regional(context.Background(), e, ext, checks.RegionalRequest{Name: "example.test", Expected: "192.0.2.10"}, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			requireSourced(t, res)
			head := saved(t, res).Findings[0]
			code := "regional.agreed"
			if want == 0 {
				code = "regional.unavailable"
			} else if tc.responding == 0 {
				code = "regional.no_probes"
			}
			if head.Code != code || head.Coverage == nil || head.Coverage.Unit != "vantage_points" || head.Coverage.Answered != want || head.Coverage.Requested != 23 {
				t.Errorf("finding metadata: %s %+v", head.Code, head.Coverage)
			}
			if r.ProbeAnswered != tc.responding || r.ProbeRequested != 20 || r.Requested != 23 {
				t.Errorf("coverage: %+v", r)
			}
			if r.Done != tc.done || r.New != want || r.Errors != max(9-want, 0) || r.Old != 0 {
				t.Errorf("done=%t, matches=%d, errors=%d, headline=%s", r.Done, r.New, r.Errors, res.Findings[0].Title)
			}
		})
	}
}
