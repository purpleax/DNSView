package external

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsview/engine"
)

// whoisServer is a stand-in WHOIS server on loopback. answers maps a query
// line to the text sent back.
func whoisServer(t *testing.T, answers map[string]string) (addr string, asked func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var seen []string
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
				mu.Lock()
				seen = append(seen, q)
				mu.Unlock()
				fmt.Fprint(conn, answers[q])
			}()
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

const rdapAnswer = `{
  "objectClassName": "domain", "ldhName": "EXAMPLE.TEST",
  "status": ["client transfer prohibited", "active"],
  "events": [
    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
    {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
    {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:39Z"}
  ],
  "nameservers": [{"ldhName": "B.NS.EXAMPLE.TEST"}, {"ldhName": "a.ns.example.test."}],
  "entities": [
    {"roles": ["abuse"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Abuse Desk"]]]},
    {"roles": ["registrar"], "handle": "292",
     "publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}],
     "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, Inc."]]]}
  ],
  "secureDNS": {"delegationSigned": true}
}`

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":          "example.com",
		"www.Example.com.":     "example.com",
		"a.b.example.co.uk":    "example.co.uk",
		"project.github.io":    "github.io",
		"deep.example.test":    "example.test",
		"münchen.example.de":   "example.de",
		"www.denic.de":         "denic.de",
		"x.y.z.example.com.au": "example.com.au",
	} {
		got, err := Registrable(in)
		if err != nil || got != want {
			t.Errorf("Registrable(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "com", "co.uk", "192.0.2.1", "_dmarc.example.com", "*.example.com", "bad name.com"} {
		if got, err := Registrable(bad); err == nil {
			t.Errorf("Registrable(%q) = %q; want an error", bad, got)
		}
	}
}

func TestRDAP(t *testing.T) {
	var paths []string
	var accept string
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		accept = r.Header.Get("Accept")
		switch r.URL.Path {
		case "/rdap/domain/example.test":
			w.Header().Set("Content-Type", "application/rdap+json")
			fmt.Fprint(w, rdapAnswer)
		default:
			http.Error(w, `{"errorCode":404}`, http.StatusNotFound)
		}
	}))
	defer registry.Close()
	boots := 0
	iana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		boots++
		json.NewEncoder(w).Encode(map[string]any{"services": [][][]string{
			{{"other"}, {"http://127.0.0.1:1/"}},
			{{"test"}, {registry.URL + "/rdap/"}},
		}})
	}))
	defer iana.Close()

	log := engine.NewRequestLog(0)
	c := New(Options{Log: log, RDAPBootstrap: iana.URL + "/rdap/dns.json", AllowHTTP: true, Version: "1.2.3"})
	rec := &Recorder{}
	reg, err := c.RDAP(rec.Attach(context.Background()), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if reg.Source != "rdap" || reg.Registrar != "Example Registrar, Inc." || reg.RegistrarID != "292" {
		t.Errorf("registrar: %+v", reg)
	}
	if reg.Expires == nil || reg.Expires.Format("2006-01-02") != "2027-08-13" || reg.Created == nil || reg.Created.Year() != 1995 || reg.Updated == nil {
		t.Errorf("dates: created %v expires %v updated %v", reg.Created, reg.Expires, reg.Updated)
	}
	if strings.Join(reg.Nameservers, ",") != "a.ns.example.test,b.ns.example.test" {
		t.Errorf("nameservers: %v", reg.Nameservers)
	}
	if len(reg.Status) != 2 || reg.Signed == nil || !*reg.Signed {
		t.Errorf("status %v signed %v", reg.Status, reg.Signed)
	}
	if !strings.Contains(accept, "application/rdap+json") {
		t.Errorf("Accept header was %q", accept)
	}
	// Both requests are in the request log and on the run's recorder.
	entries := log.Entries()
	if len(entries) != 2 || entries[0].Question != "GET /rdap/dns.json" || entries[1].Question != "GET /rdap/domain/example.test" || entries[1].Transport != "https" {
		t.Errorf("request log: %+v", entries)
	}
	if len(rec.Sent()) != 2 {
		t.Errorf("recorder holds %d requests, want 2", len(rec.Sent()))
	}

	// A domain the registry does not have.
	if _, err := c.RDAP(context.Background(), "missing.test"); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("missing domain: %v", err)
	}
	// A top-level domain with no RDAP server.
	if _, err := c.RDAP(context.Background(), "example.norap"); !errors.Is(err, ErrNoRDAP) {
		t.Errorf("no RDAP: %v", err)
	}
	// The IANA list is fetched once and kept.
	if boots != 1 {
		t.Errorf("the IANA list was fetched %d times, want 1", boots)
	}
}

func TestRDAPRefusesPlainHTTP(t *testing.T) {
	iana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("asked a plain-HTTP server") }))
	defer iana.Close()
	c := New(Options{RDAPBootstrap: iana.URL})
	if _, err := c.RDAP(context.Background(), "example.test"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("err = %v", err)
	}
}

const whoisICANN = `Domain Name: example.nordap
Registry Domain ID: abc123
Updated Date: 2026-05-01T10:00:00Z
Creation Date: 2010-03-04T00:00:00Z
Registry Expiry Date: 2027-03-04T00:00:00Z
Registrar: Example Registrar Ltd
Registrar IANA ID: 1234
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: ok https://icann.org/epp#ok
Name Server: NS1.EXAMPLE.NET
Name Server: ns2.example.net.
DNSSEC: unsigned
>>> Last update of WHOIS database: 2026-12-04T00:00:00Z <<<
`

func TestWhois(t *testing.T) {
	registryAddr, registryAsked := whoisServer(t, map[string]string{
		"example.nordap": whoisICANN,
		"free.nordap":    "% No match for \"free.nordap\"\n",
	})
	rootAddr, rootAsked := whoisServer(t, map[string]string{
		"example.nordap": "% IANA WHOIS server\n\nrefer:        whois.registry.test\n\ndomain:       NORDAP\nstatus:       ACTIVE\n",
		"free.nordap":    "refer: whois.registry.test\n",
		"example.nowho":  "domain:       NOWHO\nstatus:       ACTIVE\n",
		"example.evil":   "refer: 127.0.0.1\n",
	})
	log := engine.NewRequestLog(0)
	c := New(Options{Log: log, WhoisRoot: "whois.root.test", WhoisAddr: func(host string) string {
		switch host {
		case "whois.root.test":
			return rootAddr
		case "whois.registry.test":
			return registryAddr
		}
		return "127.0.0.1:1"
	}})

	reg, err := c.Whois(context.Background(), "example.nordap")
	if err != nil {
		t.Fatal(err)
	}
	if reg.Source != "whois" || reg.Server != "whois.registry.test" || reg.Registrar != "Example Registrar Ltd" || reg.RegistrarID != "1234" {
		t.Errorf("registration: %+v", reg)
	}
	if reg.Expires == nil || reg.Expires.Format("2006-01-02") != "2027-03-04" || reg.Created == nil || reg.Updated == nil {
		t.Errorf("dates: %v %v %v", reg.Created, reg.Expires, reg.Updated)
	}
	if strings.Join(reg.Status, ",") != "clientTransferProhibited,ok" {
		t.Errorf("status: %v", reg.Status)
	}
	if strings.Join(reg.Nameservers, ",") != "ns1.example.net,ns2.example.net" || reg.Signed == nil || *reg.Signed {
		t.Errorf("nameservers %v signed %v", reg.Nameservers, reg.Signed)
	}
	if got := rootAsked(); len(got) != 1 || got[0] != "example.nordap" {
		t.Errorf("IANA was asked %q", got)
	}
	if got := registryAsked(); len(got) != 1 || got[0] != "example.nordap" {
		t.Errorf("the registry was asked %q", got)
	}
	entries := log.Entries()
	if len(entries) != 2 || entries[0].Destination != "whois.root.test:43" || entries[0].Transport != "whois" || entries[1].Destination != "whois.registry.test:43" {
		t.Errorf("request log: %+v", entries)
	}

	if _, err := c.Whois(context.Background(), "free.nordap"); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("unregistered: %v", err)
	}
	if _, err := c.Whois(context.Background(), "example.nowho"); err == nil || !strings.Contains(err.Error(), "no WHOIS server") {
		t.Errorf("no server: %v", err)
	}
	// A referral to anything but a hostname is not followed.
	if _, err := c.Whois(context.Background(), "example.evil"); err == nil || !strings.Contains(err.Error(), "not a valid hostname") {
		t.Errorf("bad referral: %v", err)
	}
}

func TestWhoisFormats(t *testing.T) {
	// DENIC: nameservers with glue, no registrar and no dates.
	de := parseWhois("denic.de", "whois.denic.de", "Domain: denic.de\nNserver: ns1.denic.de 77.67.63.106 2001:668:1f:11:0:0:0:106\nNserver: ns2.denic.de 81.91.164.6\nDnskey: 257 3 8 AwEA\nStatus: connect\nChanged: 2020-05-13T09:42:04+02:00\n")
	if strings.Join(de.Nameservers, ",") != "ns1.denic.de,ns2.denic.de" || de.Registrar != "" || de.Expires != nil || de.Updated == nil || de.Signed == nil || !*de.Signed {
		t.Errorf("DENIC: %+v", de)
	}
	// Other date forms registries use.
	for in, want := range map[string]string{
		"paid-till: 2027.03.04":                "2027-03-04",
		"Expiry date:  04-Mar-2027":            "2027-03-04",
		"expires: 20270304":                    "2027-03-04",
		"Expiration Date: 2027-03-04 12:00:00": "2027-03-04",
		"Expires On: 2027/03/04":               "2027-03-04",
	} {
		r := parseWhois("x.test", "w", in+"\n")
		if r.Expires == nil || r.Expires.Format("2006-01-02") != want {
			t.Errorf("%q: expires %v", in, r.Expires)
		}
	}
	if r := parseWhois("x.test", "w", "Expiry Date: sometime next year\n"); r.Expires != nil {
		t.Errorf("an unreadable date was read as %v", r.Expires)
	}
}

func TestCertNames(t *testing.T) {
	var query string
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		query = r.URL.RawQuery
		if r.URL.Query().Get("q") == "%.busy.test" && hits < 3 {
			http.Error(w, "<html>502 Bad Gateway</html>", http.StatusBadGateway)
			return
		}
		if r.URL.Query().Get("q") == "%.refused.test" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("q") == "%.down.test" {
			http.Error(w, "<html>502 Bad Gateway</html>", http.StatusBadGateway)
			return
		}
		json.NewEncoder(w).Encode([]map[string]any{
			{"name_value": "*.example.test\nexample.test", "not_before": "2026-01-01T00:00:00", "not_after": "2026-04-01T00:00:00"},
			{"name_value": "WWW.example.test\nmail.example.test", "not_before": "2025-01-01T00:00:00", "not_after": "2025-04-01T00:00:00"},
			{"name_value": "www.example.test", "not_before": "2026-06-01T00:00:00", "not_after": "2026-09-01T00:00:00"},
			{"name_value": "admin@example.test\nnotexample.test\nwww.example.test.evil.test\n<script>.example.test", "not_before": "", "not_after": ""},
		})
	}))
	defer srv.Close()
	log := engine.NewRequestLog(0)
	c := New(Options{Log: log, CrtSh: srv.URL, CertPause: time.Millisecond, AllowHTTP: true})

	got, err := c.CertNames(context.Background(), "Example.TEST.")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, n := range got.Names {
		names = append(names, n.Name)
	}
	if strings.Join(names, ",") != "example.test,mail.example.test,www.example.test" {
		t.Errorf("names: %v", names)
	}
	if len(got.Wildcards) != 1 || got.Wildcards[0].Name != "*.example.test" || got.Entries != 4 {
		t.Errorf("wildcards %v entries %d", got.Wildcards, got.Entries)
	}
	www := got.Names[2]
	if www.Certs != 2 || www.FirstSeen.Year() != 2025 || www.LastExpiry.Format("2006-01-02") != "2026-09-01" {
		t.Errorf("www: %+v", www)
	}
	if hits != 1 || query != "output=json&q=%25.example.test" {
		t.Errorf("%d requests, query %q", hits, query)
	}
	if e := log.Entries(); len(e) != 1 || !strings.HasPrefix(e[0].Question, "GET /?") {
		t.Errorf("request log: %+v", e)
	}

	var down *ErrCertSearchDown
	hits = 0
	if _, err := c.CertNames(context.Background(), "down.test"); !errors.As(err, &down) || !strings.Contains(err.Error(), "502") {
		t.Errorf("service down: %v", err)
	}
	if hits != certTries {
		t.Errorf("a busy service was asked %d times, want %d", hits, certTries)
	}
	// A busy answer is asked again, and the search succeeds once it clears.
	hits = 0
	if got, err := c.CertNames(context.Background(), "busy.test"); err != nil || hits != 3 {
		t.Errorf("busy then fine: %v, %+v, %d requests", err, got, hits)
	}
	// Any other refusal is not asked again.
	hits = 0
	if _, err := c.CertNames(context.Background(), "refused.test"); !errors.As(err, &down) || hits != 1 {
		t.Errorf("refused: %v, %d requests", err, hits)
	}
	// Nothing is sent for input that is not a domain.
	before := hits
	for _, bad := range []string{"", "192.0.2.1", "com", "a b.test", "*.example.test"} {
		if _, err := c.CertNames(context.Background(), bad); err == nil {
			t.Errorf("CertNames(%q) succeeded", bad)
		}
	}
	if hits != before {
		t.Error("a request was sent for invalid input")
	}
}

// gpServer is a stand-in for the Globalping API.
type gpServer struct {
	mu       sync.Mutex
	requests []string
	bodies   []map[string]any
	auth     []string
	polls    int
	limited  bool
}

func (g *gpServer) handler(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requests = append(g.requests, r.Method+" "+r.URL.Path)
	g.auth = append(g.auth, r.Header.Get("Authorization"))
	switch {
	case r.Method == "POST" && r.URL.Path == "/v1/measurements":
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		g.bodies = append(g.bodies, body)
		if g.limited {
			w.Header().Set("Retry-After", "1200")
			w.Header().Set("X-RateLimit-Remaining", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"type":"rate_limit_exceeded","message":"You only have 3 tests remaining."}}`)
			return
		}
		w.Header().Set("X-RateLimit-Limit", "250")
		w.Header().Set("X-RateLimit-Remaining", "230")
		w.Header().Set("X-RateLimit-Reset", "3000")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"id":"m1","probesCount":2}`)
	case r.Method == "GET" && r.URL.Path == "/v1/measurements/m1":
		g.polls++
		if g.polls < 2 {
			fmt.Fprint(w, `{"id":"m1","status":"in-progress","results":[]}`)
			return
		}
		fmt.Fprint(w, `{"id":"m1","status":"finished","results":[
		  {"probe":{"continent":"EU","country":"DE","city":"Falkenstein","asn":24940,"network":"Hetzner","latitude":50.47,"longitude":12.37},
		   "result":{"status":"finished","statusCodeName":"NOERROR","resolver":"private","answers":[{"name":"example.test.","type":"A","ttl":120,"class":"IN","value":"192.0.2.10"}],"timings":{"total":12},"rawOutput":"raw"}},
		  {"probe":{"continent":"OC","country":"AU","city":"Sydney","asn":1,"network":"Net","latitude":-33.8,"longitude":151.2},
		   "result":{"status":"failed","rawOutput":"timeout"}}]}`)
	default:
		http.NotFound(w, r)
	}
}

func TestGlobalping(t *testing.T) {
	old := gpPoll
	gpPoll = 5 * time.Millisecond
	defer func() { gpPoll = old }()

	g := &gpServer{}
	srv := httptest.NewServer(http.HandlerFunc(g.handler))
	defer srv.Close()
	log := engine.NewRequestLog(0)
	c := New(Options{Log: log, Globalping: srv.URL, AllowHTTP: true})

	req := GPRequest{Name: "example.test", Type: "A", Locations: []GPLocation{{"EU", 1}, {"OC", 1}}}
	m, err := c.Globalping(context.Background(), req, "secret-token-value")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Results) != 2 || m.Results[0].City != "Falkenstein" || m.Results[0].Answers[0].Value != "192.0.2.10" || m.Results[0].Answers[0].TTL != 120 {
		t.Errorf("results: %+v", m.Results)
	}
	if m.Results[1].Status != "failed" || m.Results[1].Answers == nil {
		t.Errorf("failed probe: %+v", m.Results[1])
	}
	if !m.Allowance.Known || m.Allowance.Remaining != 230 || m.Allowance.Limit != 250 || m.Allowance.ResetS != 3000 {
		t.Errorf("allowance: %+v", m.Allowance)
	}
	body := g.bodies[0]
	if body["type"] != "dns" || body["target"] != "example.test" || len(body["locations"].([]any)) != 2 ||
		body["measurementOptions"].(map[string]any)["query"].(map[string]any)["type"] != "A" {
		t.Errorf("request body: %v", body)
	}
	if _, has := body["limit"]; has {
		t.Error("a global limit was sent alongside per-location limits")
	}
	for _, a := range g.auth {
		if a != "Bearer secret-token-value" {
			t.Errorf("Authorization header was %q", a)
		}
	}
	// The token never reaches the request log.
	for _, e := range log.Entries() {
		if strings.Contains(e.Question+e.Destination, "secret-token-value") {
			t.Errorf("the token is in the request log: %+v", e)
		}
	}
	if e := log.Entries()[0]; e.Question != "POST /v1/measurements (example.test A from 2 probes)" {
		t.Errorf("logged question: %q", e.Question)
	}

	// Without a token no Authorization header is sent.
	g.auth, g.polls = nil, 0
	if _, err := c.Globalping(context.Background(), req, ""); err != nil {
		t.Fatal(err)
	}
	for _, a := range g.auth {
		if a != "" {
			t.Errorf("Authorization %q sent with no token", a)
		}
	}

	// The allowance is used up.
	g.limited = true
	_, err = c.Globalping(context.Background(), req, "")
	var used *ErrAllowance
	if !errors.As(err, &used) {
		t.Fatalf("err = %v, want ErrAllowance", err)
	}
	if !strings.Contains(used.Message, "3 tests remaining") {
		t.Errorf("message: %q", used.Message)
	}
	if wait := time.Until(used.Reset); wait < 19*time.Minute || wait > 21*time.Minute {
		t.Errorf("reset in %v, want about 20 minutes", wait)
	}
}

// porkbunServer is a stand-in for the Porkbun API that records every call.
type porkbunServer struct {
	mu    sync.Mutex
	calls []string
	keys  []string
	// noAccess is a domain whose API access is switched off.
	noAccess string
}

func (p *porkbunServer) handler(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.calls = append(p.calls, r.Method+" "+r.URL.Path)
	p.keys = append(p.keys, r.Header.Get("X-API-Key")+"/"+r.Header.Get("X-Secret-API-Key"))
	p.mu.Unlock()
	if r.Header.Get("X-API-Key") != "pk1_test" || r.Header.Get("X-Secret-API-Key") != "sk1_test" {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"status":"ERROR","code":"INVALID_API_KEYS_001","message":"Invalid API key."}`)
		return
	}
	switch r.URL.Path {
	case "/api/json/v3/ping":
		fmt.Fprint(w, `{"status":"SUCCESS","yourIp":"192.0.2.1","credentialsValid":true}`)
	case "/api/json/v3/domain/listAll":
		fmt.Fprint(w, `{"status":"SUCCESS","count":2,"domains":[
		 {"domain":"zeta.test","status":"ACTIVE","expireDate":"2027-06-01 12:00:00","autoRenew":"1","apiAccess":1},
		 {"domain":"example.test","status":"ACTIVE","expireDate":"2027-01-02 03:04:05","autoRenew":0,"apiAccess":"0"}]}`)
	case "/api/json/v3/dns/retrieve/example.test":
		fmt.Fprint(w, `{"status":"SUCCESS","cloudflare":"disabled","records":[
		 {"id":"1","name":"example.test","type":"A","content":"192.0.2.10","ttl":"600","prio":"0","notes":""},
		 {"id":2,"name":"example.test","type":"MX","content":"mail.example.test","ttl":600,"prio":"10","notes":null},
		 {"id":"3","name":"www.example.test","type":"CNAME","content":"example.test","ttl":"300","prio":null}]}`)
	case "/api/json/v3/domain/getNs/example.test":
		fmt.Fprint(w, `{"status":"SUCCESS","ns":["NS2.provider.test.","ns1.provider.test"]}`)
	case "/api/json/v3/dns/retrieve/" + p.noAccess:
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"status":"ERROR","code":"API_ACCESS_DISABLED","message":"Domain is not opted in to API access."}`)
	default:
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"status":"ERROR","message":"Unknown call."}`)
	}
}

func TestPorkbunReadsOnly(t *testing.T) {
	p := &porkbunServer{noAccess: "locked.test"}
	srv := httptest.NewServer(http.HandlerFunc(p.handler))
	defer srv.Close()
	log := engine.NewRequestLog(0)
	c := New(Options{Log: log, Porkbun: srv.URL + "/api/json/v3", AllowHTTP: true})
	pb := NewPorkbun(c, "pk1_test", "sk1_test")
	ctx := context.Background()

	if pb.Name() != "Porkbun" {
		t.Errorf("name %q", pb.Name())
	}
	if err := pb.Check(ctx); err != nil {
		t.Fatal(err)
	}
	zones, err := pb.Zones(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 2 || zones[0].Name != "example.test" || zones[0].APIAccess || zones[0].AutoRenew || !zones[1].APIAccess || !zones[1].AutoRenew ||
		zones[0].Expires == nil || zones[0].Expires.Format("2006-01-02") != "2027-01-02" {
		t.Errorf("zones: %+v", zones)
	}
	recs, err := pb.Records(ctx, "Example.TEST")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 || recs[0].TTL != 600 || recs[0].Priority != -1 || recs[1].Type != "MX" || recs[1].Priority != 10 || recs[1].ID != "2" || recs[2].Name != "www.example.test" {
		t.Errorf("records: %+v", recs)
	}
	ns, err := pb.Nameservers(ctx, "example.test")
	if err != nil || strings.Join(ns, ",") != "ns1.provider.test,ns2.provider.test" {
		t.Errorf("nameservers %v, %v", ns, err)
	}
	if _, err := pb.Records(ctx, "locked.test"); err == nil || !strings.Contains(err.Error(), "API access is switched off") {
		t.Errorf("locked domain: %v", err)
	}

	// Every call made through the whole interface was a GET to a read path.
	read := map[string]bool{
		"GET /api/json/v3/ping": true, "GET /api/json/v3/domain/listAll": true,
		"GET /api/json/v3/dns/retrieve/example.test": true, "GET /api/json/v3/dns/retrieve/locked.test": true,
		"GET /api/json/v3/domain/getNs/example.test": true,
	}
	if len(p.calls) != 5 {
		t.Errorf("%d calls, want 5: %v", len(p.calls), p.calls)
	}
	for _, call := range p.calls {
		if !read[call] {
			t.Errorf("unexpected call to the provider: %s", call)
		}
	}
	// The request log shows host and path, and never the key or secret.
	for _, e := range log.Entries() {
		if !strings.HasPrefix(e.Question, "GET /api/json/v3/") || strings.Contains(e.Question+e.Destination, "pk1_test") || strings.Contains(e.Question+e.Destination, "sk1_test") || strings.Contains(e.Question, "?") {
			t.Errorf("request log entry: %+v", e)
		}
	}
	if len(log.Entries()) != 5 {
		t.Errorf("request log has %d entries, want 5", len(log.Entries()))
	}
}

func TestPorkbunCannotWrite(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	c := New(Options{Porkbun: srv.URL + "/api/json/v3", AllowHTTP: true})
	pb := NewPorkbun(c, "k", "s").(*porkbun)
	// Every write call Porkbun documents, and a few shapes that try to
	// escape the allowed paths. None may leave the program.
	for _, path := range []string{
		"/dns/create/example.test", "/dns/edit/example.test/1", "/dns/editByNameType/example.test/A", "/dns/delete/example.test/1",
		"/dns/deleteByNameType/example.test/A", "/domain/updateNs/example.test", "/domain/addUrlForward/example.test",
		"/domain/deleteUrlForward/example.test/1", "/domain/create/example.test", "/domain/updateAutoRenew/example.test",
		"/dns/createDnssecRecord/example.test", "/dns/deleteDnssecRecord/example.test/1", "/domain/createGlue/example.test/ns1",
		"/dns/retrieve/example.test/../../create/example.test", "/dns/retrieve/example.test?x=/dns/create", "/dns/retrieve/", "/ping/extra", "",
	} {
		var out any
		if err := pb.read(context.Background(), path, nil, &out); err == nil || !strings.Contains(err.Error(), "only reads") {
			t.Errorf("read(%q) = %v; want it refused", path, err)
		}
	}
	if hits != 0 {
		t.Errorf("%d requests reached the provider", hits)
	}
	// Zone names that are not domains never become part of a path.
	for _, zone := range []string{"", "../create", "example.test/../x", "a b.test", "192.0.2.1", "*.example.test"} {
		if _, err := pb.Records(context.Background(), zone); err == nil {
			t.Errorf("Records(%q) succeeded", zone)
		}
		if _, err := pb.Nameservers(context.Background(), zone); err == nil {
			t.Errorf("Nameservers(%q) succeeded", zone)
		}
	}
	if hits != 0 {
		t.Errorf("%d requests reached the provider", hits)
	}
}

func TestPorkbunErrorsAndRedirects(t *testing.T) {
	// A redirect is never followed, so the key cannot be sent to another host.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a redirect was followed with X-API-Key %q", r.Header.Get("X-API-Key"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := New(Options{Porkbun: srv.URL + "/api/json/v3", AllowHTTP: true})
	if err := NewPorkbun(c, "pk1_test", "sk1_test").Check(context.Background()); err == nil {
		t.Error("a redirected call succeeded")
	}

	p := &porkbunServer{}
	real := httptest.NewServer(http.HandlerFunc(p.handler))
	defer real.Close()
	c = New(Options{Porkbun: real.URL + "/api/json/v3", AllowHTTP: true})
	err := NewPorkbun(c, "wrong", "wrong").Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "did not accept the API key") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("bad key: %v", err)
	}
}

func TestCredentialsNeverPrint(t *testing.T) {
	var c Credentials
	c.Porkbun.APIKey, c.Porkbun.SecretKey, c.Globalping.Token = "pk1_secret", "sk1_secret", "gp_secret"
	for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%v %+v %#v %s", c, c, c, c), fmt.Sprintf("%v", &c)} {
		if strings.Contains(s, "secret") {
			t.Errorf("credentials printed: %s", s)
		}
	}
	if !c.HasProvider() || (Credentials{}).HasProvider() {
		t.Error("HasProvider is wrong")
	}
}
