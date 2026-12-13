package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsview/engine"
	"dnsview/external"
	"dnsview/internal/testdns"
)

// services stands in for every third party the command line can ask.
type services struct {
	mu    sync.Mutex
	calls []string
	keys  []string
	auth  []string
}

func (s *services) seen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.calls, ",")
}

// useServices points the commands at local stand-ins for the test.
func useServices(t *testing.T) *services {
	t.Helper()
	s := &services{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.calls = append(s.calls, r.Method+" "+r.URL.Path)
		s.keys = append(s.keys, r.Header.Get("X-API-Key")+"/"+r.Header.Get("X-Secret-API-Key"))
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		s.mu.Unlock()
		switch r.URL.Path {
		case "/iana/dns.json":
			json.NewEncoder(w).Encode(map[string]any{"services": [][][]string{{{"test"}, {"http://" + r.Host + "/rdap/"}}}})
		case "/rdap/domain/example.test":
			fmt.Fprint(w, `{"status":["client transfer prohibited"],"events":[{"eventAction":"registration","eventDate":"2001-02-03T00:00:00Z"},{"eventAction":"expiration","eventDate":"2031-02-03T00:00:00Z"}],
			 "nameservers":[{"ldhName":"ns1.example.test"},{"ldhName":"ns2.example.test"}],
			 "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]}`)
		case "/crt/":
			fmt.Fprint(w, `[{"name_value":"www.example.test\nlost.example.test","not_before":"2026-01-01T00:00:00","not_after":"2026-04-01T00:00:00"}]`)
		case "/pb/ping":
			fmt.Fprint(w, `{"status":"SUCCESS","credentialsValid":true}`)
		case "/pb/domain/listAll":
			fmt.Fprint(w, `{"status":"SUCCESS","domains":[{"domain":"example.test","status":"ACTIVE","expireDate":"2031-02-03 00:00:00","autoRenew":"1","apiAccess":"1"}]}`)
		case "/pb/dns/retrieve/example.test":
			fmt.Fprint(w, `{"status":"SUCCESS","records":[{"id":"1","name":"example.test","type":"A","content":"192.0.2.10","ttl":"300"},
			 {"id":"2","name":"example.test","type":"TXT","content":"v=spf1 include:wrong.test -all","ttl":"300"}]}`)
		case "/pb/domain/getNs/example.test":
			fmt.Fprint(w, `{"status":"SUCCESS","ns":["ns1.example.test","ns2.example.test"]}`)
		case "/gp/v1/measurements":
			w.Header().Set("X-RateLimit-Limit", "250")
			w.Header().Set("X-RateLimit-Remaining", "230")
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{"id":"m1"}`)
		case "/gp/v1/measurements/m1":
			fmt.Fprint(w, `{"status":"finished","results":[
			 {"probe":{"continent":"EU","country":"FR","city":"Paris","network":"Net"},"result":{"status":"finished","statusCodeName":"NOERROR","answers":[{"name":"example.test.","type":"A","ttl":90,"value":"192.0.2.10"}]}},
			 {"probe":{"continent":"AS","country":"JP","city":"Tokyo","network":"Net"},"result":{"status":"finished","statusCodeName":"NOERROR","answers":[{"name":"example.test.","type":"A","ttl":250,"value":"192.0.2.1"}]}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := newExternal
	newExternal = func(log *engine.RequestLog) *external.Client {
		return external.New(external.Options{Log: log, AllowHTTP: true, RDAPBootstrap: srv.URL + "/iana/dns.json", CrtSh: srv.URL + "/crt/", CertPause: time.Millisecond,
			Globalping: srv.URL + "/gp", Porkbun: srv.URL + "/pb", WhoisRoot: "whois.root.test", WhoisAddr: func(string) string { return "127.0.0.1:1" }})
	}
	t.Cleanup(func() { newExternal = old })
	t.Cleanup(external.FastPollForTest())
	return s
}

// pipe returns a file that reads text, as standard input fed by a pipe.
func pipe(t *testing.T, text string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString(text)
	w.Close()
	t.Cleanup(func() { r.Close() })
	return r
}

func worldOptions(t *testing.T) engine.Options {
	h := testdns.NewHierarchy(t)
	h.Resolver.Set("example.test", "example.test. 300 IN NS ns1.example.test.", "example.test. 300 IN NS ns2.example.test.")
	h.Resolver.Set("www.example.test", "www.example.test. 300 IN A 192.0.2.10")
	public := testdns.Start(t)
	for _, ip := range []string{"8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"} {
		h.Map(ip, public)
	}
	return treeOptions(h)
}

func TestRegistrationCommand(t *testing.T) {
	s := useServices(t)
	opts := worldOptions(t)
	var out, errb bytes.Buffer
	if code := registration([]string{"www.example.test"}, &out, &errb, opts); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	for _, want := range []string{"Registrar     Example Registrar", "Expires       2031-02-03", "Created       2001-02-03", "ns1.example.test, ns2.example.test",
		"RDAP at 127.0.0.1", "OK  Registered through Example Registrar; expires on 3 February 2031", "OK  Registry nameservers match the live delegation"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if s.seen() != "GET /iana/dns.json,GET /rdap/domain/example.test" {
		t.Errorf("calls: %s", s.seen())
	}
	out.Reset()
	if code := registration([]string{"example.test", "--json"}, &out, &errb, opts); code != 0 {
		t.Fatalf("json: code %d", code)
	}
	var res engine.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.Feature != "registration" {
		t.Errorf("json: %v %q", err, res.Feature)
	}
	for _, bad := range [][]string{{}, {"a.test", "b.test"}, {"192.0.2.1"}, {"example.test", "--nope"}} {
		if code := registration(bad, &out, &errb, opts); code != 2 {
			t.Errorf("%v: code %d, want 2", bad, code)
		}
	}
}

func TestSubdomainsCommand(t *testing.T) {
	s := useServices(t)
	opts := worldOptions(t)
	var out, errb bytes.Buffer
	if code := subdomains([]string{"example.test"}, &out, &errb, opts); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	for _, want := range []string{"lost.example.test  GONE", "www.example.test   resolves  -          192.0.2.10", "2026-04-01", "2 names found in certificate logs for example.test", "1 name no longer resolves"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if s.seen() != "GET /crt/" {
		t.Errorf("calls: %s", s.seen())
	}
	if code := subdomains([]string{"192.0.2.1"}, &out, &errb, opts); code != 2 {
		t.Errorf("IP address: code %d", code)
	}
}

func TestProviderCommand(t *testing.T) {
	s := useServices(t)
	opts := worldOptions(t)
	const creds = `{"porkbun":{"api_key":"pk1_cli_key","secret_key":"sk1_cli_secret"}}`

	// With no key nothing is sent.
	var out, errb bytes.Buffer
	if code := provider(nil, nil, &out, &errb, opts); code != 2 || !strings.Contains(errb.String(), "no provider key") {
		t.Errorf("no stdin: code %d stderr %q", code, errb.String())
	}
	if code := provider(nil, pipe(t, `{"globalping":{"token":"x"}}`), &out, &errb, opts); code != 2 {
		t.Errorf("no provider key in the JSON: code %d", code)
	}
	if s.seen() != "" {
		t.Fatalf("calls made with no key: %s", s.seen())
	}

	out.Reset()
	errb.Reset()
	if code := provider(nil, pipe(t, creds), &out, &errb, opts); code != 0 || errb.Len() != 0 {
		t.Fatalf("zones: code %d stderr %q", code, errb.String())
	}
	for _, want := range []string{"example.test  ACTIVE  2031-02-03  on", "1 domain at Porkbun", "GET /pb/ping", "GET /pb/domain/listAll"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("zones output lacks %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	if code := provider([]string{"example.test"}, pipe(t, creds), &out, &errb, opts); code != 0 || errb.Len() != 0 {
		t.Fatalf("drift: code %d stderr %q", code, errb.String())
	}
	for _, want := range []string{"example.test  A     match", "!   example.test  TXT   DIFFERS  v=spf1 include:wrong.test -all", `"v=spf1 -all"`,
		"WARN  1 of 2 record sets at Porkbun is not what the nameservers serve", "Drift between the provider and the live zone", "(all reads)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("drift output lacks %q:\n%s", want, out.String())
		}
	}
	if s.seen() != "GET /pb/ping,GET /pb/domain/listAll,GET /pb/dns/retrieve/example.test,GET /pb/domain/getNs/example.test" {
		t.Errorf("calls: %s", s.seen())
	}
	// The key went out in headers and is in nothing printed.
	for _, k := range s.keys {
		if k != "pk1_cli_key/sk1_cli_secret" {
			t.Errorf("key headers %q", k)
		}
	}
	if strings.Contains(out.String()+errb.String(), "cli_key") || strings.Contains(out.String()+errb.String(), "cli_secret") {
		t.Error("the key was printed")
	}
	out.Reset()
	provider([]string{"example.test", "--json"}, pipe(t, creds), &out, &errb, opts)
	if strings.Contains(out.String(), "cli_key") || strings.Contains(out.String(), "cli_secret") || !strings.Contains(out.String(), `"feature": "provider"`) {
		t.Errorf("JSON output is wrong or holds the key")
	}
	if code := provider([]string{"bad zone"}, pipe(t, creds), &out, &errb, opts); code != 2 {
		t.Errorf("bad zone: code %d", code)
	}
}

func TestRegionalCommand(t *testing.T) {
	s := useServices(t)
	opts := worldOptions(t)
	var out, errb bytes.Buffer
	args := []string{"example.test", "--regional", "--expect", "192.0.2.10", "-t", "A"}
	if code := propagation(args, pipe(t, `{"globalping":{"token":"gp-cli-token"}}`), &out, &errb, opts); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	for _, want := range []string{"4 of 5 vantage points return the new value (80%)", "5 of 23 requested answered (2 of 20 regional probes, 3 of 3 public resolvers)", "Europe            1    0    0       100%", "Asia              0    1    0       0%",
		"Paris, FR (Net)", "~   Asia              Tokyo, JP (Net)   old     192.0.2.1   250s", "Public resolvers  Google", "Authoritative     ns1.example.test",
		"Worst case: fully propagated by", "A sample of networks, not a census"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if s.seen() != "POST /gp/v1/measurements,GET /gp/v1/measurements/m1" {
		t.Errorf("calls: %s", s.seen())
	}
	if s.auth[0] != "Bearer gp-cli-token" || strings.Contains(out.String(), "gp-cli-token") {
		t.Errorf("token: sent %q, printed %v", s.auth[0], strings.Contains(out.String(), "gp-cli-token"))
	}
	// One round only: the command line does not repeat.
	time.Sleep(30 * time.Millisecond)
	if n := strings.Count(s.seen(), "POST"); n != 1 {
		t.Errorf("%d measurements, want 1", n)
	}
	for _, bad := range [][]string{{"example.test", "--regional", "--expect", "192.0.2.10", "--expect", "192.0.2.11"}, {"--regional", "--expect", "192.0.2.10"}, {"example.test", "--regional", "--expect", "x", "-t", "A"}} {
		if code := propagation(bad, nil, &out, &errb, opts); code != 2 {
			t.Errorf("%v: code %d, want 2", bad, code)
		}
	}
	// Without --regional the command is the per-nameserver check, as before.
	out.Reset()
	if code := propagation([]string{"example.test"}, nil, &out, &errb, opts); code != 0 || !strings.Contains(out.String(), "NAMESERVER") {
		t.Errorf("plain propagation: code %d\n%s", code, out.String())
	}
}

func TestExpiryWatchCommand(t *testing.T) {
	ownDB(t)
	useServices(t)
	opts := worldOptions(t)
	var out, errb bytes.Buffer
	if code := watchCmd([]string{"add", "www.example.test", "-t", "expiry"}, &out, &errb, opts); code != 0 {
		t.Fatalf("add: code %d stderr %q", code, errb.String())
	}
	if !strings.Contains(out.String(), "Watching example.test EXPIRY via registry") {
		t.Errorf("add output: %s", out.String())
	}
	out.Reset()
	if code := watchCmd([]string{"check"}, &out, &errb, opts); code != 0 {
		t.Fatalf("check: code %d stderr %q", code, errb.String())
	}
	out.Reset()
	watchCmd(nil, &out, &errb, opts)
	if !strings.Contains(out.String(), "expires 2031-02-03") {
		t.Errorf("list output: %s", out.String())
	}
}

func TestSnapshotUnreadableComparison(t *testing.T) {
	opts := treeOptions(testdns.NewHierarchy(t))
	file := t.TempDir() + "/before.json"
	data := []byte(`{"feature":"snapshot","target":"refused.example.test","findings":[{"evidence":{"records":[]}}]}`)
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--compare", file}, {"--compare", file, "--json"}} {
		var out, errb bytes.Buffer
		if code := snapshot(args, &out, &errb, opts); code != 1 || !strings.Contains(out.String(), "Unable to compare") {
			t.Errorf("code %d, stderr %s, output %.100s", code, errb.String(), out.String())
		}
	}
}
