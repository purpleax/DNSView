package api_test

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnsview/api"
	"dnsview/engine"
	"dnsview/internal/testdns"
	"dnsview/store"
)

const token = "test-token-0123456789abcdef"

type harness struct {
	base string
	port int
	dns  *testdns.Server
	eng  *engine.Engine
	db   *store.Store
}

func start(t *testing.T) *harness {
	t.Helper()
	return startOn(t, testdns.Start(t), testStore(t))
}

// startOn serves the API over the given test DNS server and database, so a
// test can start a second server on the same database, as a restart would.
func startOn(t *testing.T, dns *testdns.Server, db *store.Store) *harness {
	t.Helper()
	_, dnsPort, _ := net.SplitHostPort(dns.Addr)
	eng := engine.New(engine.Options{Timeout: 300 * time.Millisecond, SystemServers: []string{dns.Addr}, DNSPort: dnsPort})
	ln, err := api.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: api.New(eng, db, token, port, "test").Handler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &harness{base: fmt.Sprintf("http://127.0.0.1:%d", port), port: port, dns: dns, eng: eng, db: db}
}

// do sends a request. Headers given as "Name: value"; a "Host: x" entry sets
// the Host header.
func (h *harness) do(t *testing.T, method, path, body string, headers ...string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, h.base+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	for _, hd := range headers {
		k, v, _ := strings.Cut(hd, ": ")
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

const auth = "Authorization: Bearer " + token
const jsonType = "Content-Type: application/json"

func TestListensOnLoopbackOnly(t *testing.T) {
	ln, err := api.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if ip := ln.Addr().(*net.TCPAddr).IP; !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("listening on %v, want 127.0.0.1", ip)
	}
}

func TestHealth(t *testing.T) {
	h := start(t)
	res, body := h.do(t, "GET", "/api/health", "", auth)
	if res.StatusCode != 200 {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	var got struct {
		Version string `json:"version"`
		Uptime  *int64 `json:"uptime_s"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || got.Version != "test" || got.Uptime == nil {
		t.Errorf("body %s", body)
	}
}

// A request without the token, with a wrong token, with a foreign Origin or
// with a foreign Host is rejected, on every API route.
func TestRejectsUntrustedRequests(t *testing.T) {
	h := start(t)
	lookupBody := `{"name":"example.test"}`
	routes := []struct{ method, path, body string }{
		{"GET", "/api/health", ""},
		{"GET", "/api/log", ""},
		{"GET", "/api/infrastructure?name=example.test", ""},
		{"GET", "/api/reports", ""},
		{"GET", "/api/reports?before=1&after=2", ""},
		{"GET", "/api/dashboard?name=example.test", ""},
		{"GET", "/api/domains", ""},
		{"POST", "/api/domains", `{"action":"add","name":"example.test"}`},
		{"POST", "/api/lookup", lookupBody},
		{"POST", "/api/compare", lookupBody},
		{"GET", "/api/profiles", ""},
		{"POST", "/api/profiles", `{"profiles":[]}`},
		{"GET", "/api/system", ""},
		{"GET", "/api/runs/abc/events", ""},
	}
	cases := []struct {
		name    string
		headers []string
		want    int
	}{
		{"no token", nil, 401},
		{"wrong token", []string{"Authorization: Bearer wrong-token-0123456789abcdef"}, 401},
		{"token without Bearer", []string{"Authorization: " + token}, 401},
		{"empty Bearer", []string{"Authorization: Bearer "}, 401},
		{"foreign Origin with token", []string{auth, "Origin: https://evil.example"}, 403},
		{"other localhost port as Origin", []string{auth, "Origin: http://127.0.0.1:1"}, 403},
		{"null Origin", []string{auth, "Origin: null"}, 403},
		{"foreign Host with token", []string{auth, "Host: evil.example"}, 403},
		{"rebinding Host with our port", []string{auth, fmt.Sprintf("Host: evil.example:%d", h.port)}, 403},
	}
	for _, r := range routes {
		for _, c := range cases {
			hs := append([]string{}, c.headers...)
			if r.body != "" {
				hs = append(hs, jsonType)
			}
			res, body := h.do(t, r.method, r.path, r.body, hs...)
			if res.StatusCode != c.want {
				t.Errorf("%s %s with %s: status %d, want %d (%s)", r.method, r.path, c.name, res.StatusCode, c.want, strings.TrimSpace(body))
			}
			if !strings.Contains(body, `"error"`) {
				t.Errorf("%s %s with %s: body has no error message: %s", r.method, r.path, c.name, body)
			}
		}
	}
	if n := len(h.dns.Seen()); n != 0 {
		t.Errorf("rejected requests still caused %d DNS queries", n)
	}
}

func TestAcceptsOwnOrigin(t *testing.T) {
	h := start(t)
	for _, origin := range []string{h.base, fmt.Sprintf("http://localhost:%d", h.port)} {
		res, body := h.do(t, "GET", "/api/health", "", auth, "Origin: "+origin)
		if res.StatusCode != 200 {
			t.Errorf("origin %s: status %d %s", origin, res.StatusCode, body)
		}
	}
}

// The page is served without a token (it holds no data), with a strict
// Content-Security-Policy and no outside assets, but still not to a foreign Host.
func TestIndexPage(t *testing.T) {
	h := start(t)
	res, body := h.do(t, "GET", "/", "")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("status %d type %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	csp := res.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "connect-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP %q", csp)
	}
	if strings.Contains(body, "__NONCE__") {
		t.Error("nonce placeholder was not replaced")
	}
	if strings.Contains(body, token) {
		t.Error("the page contains the token")
	}
	for _, bad := range []string{"https://", "http://", "//cdn", "<link ", "src="} {
		if strings.Contains(body, bad) {
			t.Errorf("page references an outside asset or URL: found %q", bad)
		}
	}
	res2, body2 := h.do(t, "GET", "/", "")
	if res2.Header.Get("Content-Security-Policy") == csp || body2 == body {
		t.Error("the nonce should differ on every response")
	}
	if res, _ := h.do(t, "GET", "/", "", "Host: evil.example"); res.StatusCode != 403 {
		t.Errorf("foreign Host got the page: %d", res.StatusCode)
	}
	if res, _ := h.do(t, "GET", "/other", ""); res.StatusCode != 404 {
		t.Errorf("unknown path: %d", res.StatusCode)
	}
}

type sse struct{ name, data string }

func (h *harness) events(t *testing.T, id string) []sse {
	t.Helper()
	req, _ := http.NewRequest("GET", h.base+"/api/runs/"+id+"/events", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("events: status %d type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	var out []sse
	var cur sse
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event: "):
			cur.name = line[7:]
		case strings.HasPrefix(line, "data: "):
			cur.data = line[6:]
		case line == "" && cur.name != "":
			out = append(out, cur)
			cur = sse{}
		}
	}
	return out
}

func (h *harness) startLookup(t *testing.T, body string) string {
	t.Helper()
	res, out := h.do(t, "POST", "/api/lookup", body, auth, jsonType)
	if res.StatusCode != 202 {
		t.Fatalf("lookup: status %d: %s", res.StatusCode, out)
	}
	var r struct {
		RunID string `json:"run_id"`
	}
	if json.Unmarshal([]byte(out), &r) != nil || r.RunID == "" {
		t.Fatalf("lookup: body %s", out)
	}
	return r.RunID
}

// A lookup returns a run ID at once and streams one event per query, then
// the whole result in the shared shape, then done.
func TestLookupRunAndEventStream(t *testing.T) {
	h := start(t)
	id := h.startLookup(t, `{"name":"example.test","all":true}`)
	evs := h.events(t, id)
	n := len(engine.CommonTypes)
	if len(evs) != n+3 {
		t.Fatalf("%d events, want %d query + result + saved + done", len(evs), n)
	}
	for _, ev := range evs[:n] {
		if ev.name != "query" {
			t.Errorf("event %q, want query", ev.name)
		}
	}
	if evs[n].name != "result" || evs[n+1].name != "saved" || evs[n+2].name != "done" {
		t.Fatalf("tail events %q %q %q", evs[n].name, evs[n+1].name, evs[n+2].name)
	}
	var res engine.Result
	if err := json.Unmarshal([]byte(evs[n].data), &res); err != nil {
		t.Fatal(err)
	}
	if res.Feature != "lookup" || res.Target != "example.test" || len(res.Queries) != n {
		t.Errorf("result %+v", res)
	}
	// The JSON carries exactly the keys SPEC.md fixes for a result and a query.
	var raw map[string]json.RawMessage
	json.Unmarshal([]byte(evs[n].data), &raw)
	for _, k := range []string{"feature", "target", "started", "duration_ms", "findings", "queries"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("result is missing %q", k)
		}
	}
	var qs []map[string]json.RawMessage
	json.Unmarshal(raw["queries"], &qs)
	for _, k := range []string{"server", "transport", "question", "rcode", "rtt_ms", "answers", "raw"} {
		if _, ok := qs[0][k]; !ok {
			t.Errorf("query is missing %q", k)
		}
	}
	// A late subscriber gets the same events again.
	if again := h.events(t, id); len(again) != len(evs) {
		t.Errorf("replay gave %d events, want %d", len(again), len(evs))
	}
}

func TestLookupFailureIsReportedNotHung(t *testing.T) {
	h := start(t)
	body := fmt.Sprintf(`{"name":"example.test","server":%q}`, testdns.Silent(t))
	start := time.Now()
	evs := h.events(t, h.startLookup(t, body))
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	if len(evs) != 4 || !strings.Contains(evs[0].data, "no response from") {
		t.Errorf("events %+v", evs)
	}
}

func TestLookupRejectsBadInput(t *testing.T) {
	h := start(t)
	for _, body := range []string{
		`{"name":""}`,
		`{"name":"bad name"}`,
		`{"name":"example.test","types":["NOPE"]}`,
		`{"name":"example.test","server":"not an ip"}`,
		`{"name":"example.test","profile":"no-such-resolver"}`,
		`{"name":"example.test","transport":"smoke"}`,
		`{"name":"example.test","unknown_field":1}`,
		`not json`,
	} {
		res, out := h.do(t, "POST", "/api/lookup", body, auth, jsonType)
		if res.StatusCode != 400 || !strings.Contains(out, `"error"`) {
			t.Errorf("%s: status %d %s", body, res.StatusCode, out)
		}
	}
	if res, _ := h.do(t, "POST", "/api/lookup", `{"name":"example.test"}`, auth, "Content-Type: text/plain"); res.StatusCode != 415 {
		t.Errorf("text/plain body: status %d, want 415", res.StatusCode)
	}
	big := `{"name":"` + strings.Repeat("a", 70<<10) + `"}`
	if res, _ := h.do(t, "POST", "/api/lookup", big, auth, jsonType); res.StatusCode != 400 {
		t.Errorf("oversized body: status %d", res.StatusCode)
	}
	if n := len(h.dns.Seen()); n != 0 {
		t.Errorf("bad input caused %d DNS queries", n)
	}
}

func TestUnknownRunAndRoute(t *testing.T) {
	h := start(t)
	if res, _ := h.do(t, "GET", "/api/runs/nope/events", "", auth); res.StatusCode != 404 {
		t.Errorf("unknown run: %d", res.StatusCode)
	}
	if res, _ := h.do(t, "GET", "/api/nope", "", auth); res.StatusCode != 404 {
		t.Errorf("unknown route: %d", res.StatusCode)
	}
	if res, _ := h.do(t, "GET", "/api/lookup", "", auth); res.StatusCode != 405 && res.StatusCode != 404 {
		t.Errorf("GET on lookup: %d", res.StatusCode)
	}
}

func TestRequestLogEndpoint(t *testing.T) {
	h := start(t)
	h.events(t, h.startLookup(t, `{"name":"example.test","types":["MX"],"transport":"tcp"}`))
	res, body := h.do(t, "GET", "/api/log", "", auth)
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	var got struct {
		Entries []engine.LogEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 1 {
		t.Fatalf("entries %+v", got.Entries)
	}
	e := got.Entries[0]
	if e.Destination != h.dns.Addr || e.Transport != "tcp" || e.Question != "example.test MX" || e.Time.IsZero() {
		t.Errorf("entry %+v", e)
	}
	if strings.Contains(body, token) {
		t.Error("the log contains the token")
	}
}

func (h *harness) result(t *testing.T, path, body string) engine.Result {
	t.Helper()
	res, out := h.do(t, "POST", path, body, auth, jsonType)
	if res.StatusCode != 202 {
		t.Fatalf("%s: status %d: %s", path, res.StatusCode, out)
	}
	var r struct {
		RunID string `json:"run_id"`
	}
	json.Unmarshal([]byte(out), &r)
	for _, ev := range h.events(t, r.RunID) {
		if ev.name == "result" {
			var got engine.Result
			if err := json.Unmarshal([]byte(ev.data), &got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		if ev.name == "error" {
			t.Fatalf("%s: run failed: %s", path, ev.data)
		}
	}
	t.Fatalf("%s: no result event", path)
	return engine.Result{}
}

func (h *harness) profiles(t *testing.T, method, body string) (int, []engine.Profile, string) {
	t.Helper()
	hs := []string{auth}
	if body != "" {
		hs = append(hs, jsonType)
	}
	res, out := h.do(t, method, "/api/profiles", body, hs...)
	var got struct {
		Profiles []engine.Profile `json:"profiles"`
	}
	json.Unmarshal([]byte(out), &got)
	return res.StatusCode, got.Profiles, out
}

func find(list []engine.Profile, id string) *engine.Profile {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

// A lookup can name a saved resolver profile instead of an address.
func TestLookupByProfile(t *testing.T) {
	h := start(t)
	res := h.result(t, "/api/lookup", `{"name":"example.test","profile":"system"}`)
	if q := res.Queries[0]; !q.OK() || q.Server != h.dns.Addr {
		t.Errorf("%+v", q)
	}
	res2, out := h.do(t, "POST", "/api/lookup", `{"name":"example.test","profile":"authoritative"}`, auth, jsonType)
	if res2.StatusCode != 400 {
		t.Errorf("authoritative as a lookup resolver: %d %s", res2.StatusCode, out)
	}
	res3, out := h.do(t, "POST", "/api/lookup", `{"name":"example.test","profile":"home"}`, auth, jsonType)
	if res3.StatusCode != 202 {
		t.Fatalf("home: %d %s", res3.StatusCode, out)
	}
}

func TestProfilesListAndEdit(t *testing.T) {
	h := start(t)
	code, list, _ := h.profiles(t, "GET", "")
	if code != 200 || len(list) != len(engine.Builtins()) {
		t.Fatalf("GET: %d, %d profiles", code, len(list))
	}
	var defaults []string
	for _, p := range list {
		if p.Default {
			defaults = append(defaults, p.ID)
		}
	}
	if got := strings.Join(defaults, ","); got != "system,home,authoritative,google,quad9,opendns" {
		t.Errorf("default set %q", got)
	}

	// Add a resolver, give Home an address, drop Google from the default
	// set, and try to rewrite a built-in; everything else is left out.
	body := `{"profiles":[
		{"id":"","name":"Lab","kind":"server","transport":"tls","addresses":["192.0.2.53:8853"],"server_name":"lab.example","default":true},
		{"id":"home","name":"ignored","kind":"server","transport":"udp","addresses":["192.168.1.1"],"default":true},
		{"id":"google","name":"Evil","kind":"server","transport":"udp","addresses":["192.0.2.66"],"default":false}
	]}`
	code, list, out := h.profiles(t, "POST", body)
	if code != 200 {
		t.Fatalf("POST: %d %s", code, out)
	}
	if len(list) != len(engine.Builtins())+1 {
		t.Errorf("%d profiles after adding one", len(list))
	}
	home, google, lab := find(list, "home"), find(list, "google"), list[len(list)-1]
	if home == nil || home.Name != "Home" || len(home.Addresses) != 1 || home.Addresses[0] != "192.168.1.1" || !home.Builtin {
		t.Errorf("home %+v", home)
	}
	if google == nil || google.Name != "Google" || google.Addresses[0] != "8.8.8.8" || google.Default {
		t.Errorf("a built-in must keep its name and addresses, only the default flag changes: %+v", google)
	}
	if lab.Name != "Lab" || lab.Transport != "dot" || lab.Builtin || !strings.HasPrefix(lab.ID, "custom-") || lab.ServerName != "lab.example" || !lab.Default {
		t.Errorf("custom %+v", lab)
	}
	// The change is visible to later requests, and sending an empty list
	// removes custom profiles but never the built-ins.
	if _, again, _ := h.profiles(t, "GET", ""); len(again) != len(list) {
		t.Errorf("GET after POST gave %d", len(again))
	}
	if _, reset, _ := h.profiles(t, "POST", `{"profiles":[]}`); len(reset) != len(engine.Builtins()) {
		t.Errorf("after clearing: %d profiles", len(reset))
	}
}

func TestProfilesRejectBadInput(t *testing.T) {
	h := start(t)
	for _, body := range []string{
		`{"profiles":[{"name":"","kind":"server","transport":"udp","addresses":["192.0.2.1"]}]}`,
		`{"profiles":[{"name":"x","kind":"server","transport":"smoke","addresses":["192.0.2.1"]}]}`,
		`{"profiles":[{"name":"x","kind":"server","transport":"udp","addresses":["not an address"]}]}`,
		`{"profiles":[{"name":"x","kind":"server","transport":"udp","addresses":[]}]}`,
		`{"profiles":[{"name":"x","kind":"server","transport":"doh","addresses":["192.0.2.1"],"path":"no-slash"}]}`,
		`{"profiles":[{"name":"x","kind":"server","transport":"dot","addresses":["192.0.2.1"],"server_name":"bad name"}]}`,
		`{"profiles":[{"id":"a","name":"x","kind":"server","transport":"udp","addresses":["192.0.2.1"]},{"id":"a","name":"y","kind":"server","transport":"udp","addresses":["192.0.2.2"]}]}`,
		`{"profiles":[{"id":"home","kind":"server","transport":"udp","addresses":["bad address!"]}]}`,
	} {
		code, _, out := h.profiles(t, "POST", body)
		if code != 400 || !strings.Contains(out, `"error"`) {
			t.Errorf("%s: %d %s", body, code, out)
		}
	}
	if _, list, _ := h.profiles(t, "GET", ""); len(list) != len(engine.Builtins()) {
		t.Errorf("a rejected edit changed the list: %d", len(list))
	}
}

// Compare asks the chosen resolvers, highlights the one that filters and
// says so in a finding.
func TestCompareFlagsFilteringResolver(t *testing.T) {
	h := start(t)
	filter := testdns.Start(t)
	filter.SetBlackhole(true)
	body := fmt.Sprintf(`{"name":"example.test","type":"A","profiles":["system","authoritative"],"custom":[%q]}`, filter.Addr)
	res := h.result(t, "/api/compare", body)
	if res.Feature != "compare" || len(res.Queries) != 4 {
		t.Fatalf("feature %q, %d queries: %+v", res.Feature, len(res.Queries), res.Queries)
	}
	for _, q := range res.Queries {
		filtered := q.Server == filter.Addr
		if has(q.Tags, "filtered") != filtered || has(q.Tags, "differs") != filtered {
			t.Errorf("%s (%s): tags %v", q.Resolver, q.Server, q.Tags)
		}
	}
	found := false
	for _, f := range res.Findings {
		if f.Severity == "warn" && strings.Contains(f.Title, "looks filtered") && strings.Contains(f.Title, filter.Addr) {
			found = true
		}
	}
	if !found {
		t.Errorf("no filtering finding: %+v", res.Findings)
	}
}

func has(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func TestCompareRejectsBadInput(t *testing.T) {
	h := start(t)
	for _, body := range []string{
		`{"name":"bad name","profiles":["system"]}`,
		`{"name":"example.test","type":"NOPE","profiles":["system"]}`,
		`{"name":"example.test","profiles":["nope"]}`,
		`{"name":"example.test","custom":["bad resolver"]}`,
	} {
		res, out := h.do(t, "POST", "/api/compare", body, auth, jsonType)
		if res.StatusCode != 400 {
			t.Errorf("%s: %d %s", body, res.StatusCode, out)
		}
	}
	if n := len(h.dns.Seen()); n != 0 {
		t.Errorf("bad input caused %d DNS queries", n)
	}
}

func TestSystemEndpoint(t *testing.T) {
	h := start(t)
	res, body := h.do(t, "GET", "/api/system?name=www.example.test", "", auth)
	if res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	var info engine.SystemInfo
	if err := json.Unmarshal([]byte(body), &info); err != nil {
		t.Fatal(err)
	}
	if info.FlushCommand != engine.FlushCommand || info.Resolvers == nil || info.Match == nil || info.Match.Name != "www.example.test" || info.Match.Explanation == "" {
		t.Errorf("%+v", info)
	}
	if res, _ := h.do(t, "GET", "/api/system?name=bad%20name", "", auth); res.StatusCode != 400 {
		t.Errorf("bad name: %d", res.StatusCode)
	}
	if n := len(h.dns.Seen()); n != 0 {
		t.Errorf("the system view sent %d DNS queries; it should send none", n)
	}
}

// startTree is the harness with the engine pointed at a local copy of the
// DNS tree, for the features that walk down from the root.
func startTree(t *testing.T) (*harness, *testdns.Hierarchy) {
	t.Helper()
	tree := testdns.NewHierarchy(t)
	eng := engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1,
		SystemServers: []string{tree.Resolver.Addr}, AddrMap: tree.AddrMap})
	ln, err := api.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: api.New(eng, testStore(t), token, port, "test").Handler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &harness{base: fmt.Sprintf("http://127.0.0.1:%d", port), port: port, dns: tree.Resolver, eng: eng}, tree
}

func TestTraceEndpoint(t *testing.T) {
	h, tree := startTree(t)
	tree.NS2.SetRcode(5)
	res := h.result(t, "/api/trace", `{"name":"example.test","type":"A"}`)
	if res.Feature != "trace" || res.Target != "example.test" || len(res.Findings) < 2 {
		t.Fatalf("%+v", res)
	}
	if f := res.Findings[0]; f.Severity != "ok" || !strings.Contains(f.Title, "answered by ns1.example.test") {
		t.Errorf("outcome: %+v", f)
	}
	path, _ := res.Findings[0].Evidence["path"].([]any)
	if len(path) != 4 {
		t.Errorf("path has %d steps: %v", len(path), path)
	}
	if f := res.Findings[1]; f.Severity != "warn" || f.Title != "ns2.example.test is lame for example.test" {
		t.Errorf("lame: %+v", f)
	}
	var hops, lame int
	for _, q := range res.Queries {
		if has(q.Tags, "hop") {
			hops++
		}
		if has(q.Tags, "lame") {
			lame++
		}
	}
	if hops != 3 || lame != 1 {
		t.Errorf("hops %d lame %d", hops, lame)
	}
	// The request log names every server the trace spoke to.
	_, log := h.do(t, "GET", "/api/log", "", auth)
	for _, want := range []string{testdns.RootIP + ":53", testdns.TLDIP + ":53", testdns.NS1IP + ":53", testdns.NS2IP + ":53", "example.test SOA"} {
		if !strings.Contains(log, want) {
			t.Errorf("log is missing %s", want)
		}
	}
}

func TestPropagationEndpoint(t *testing.T) {
	h, tree := startTree(t)
	tree.NS2.Set("example.test", "example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 2026120302 7200 3600 1209600 300")
	res := h.result(t, "/api/propagation", `{"name":"example.test"}`)
	if res.Feature != "propagation" {
		t.Fatalf("%+v", res)
	}
	rows, _ := res.Findings[0].Evidence["servers"].([]any)
	if len(rows) != 2 {
		t.Fatalf("servers: %v", res.Findings[0].Evidence)
	}
	found := false
	for _, f := range res.Findings {
		if f.Severity == "warn" && f.Title == "The nameservers have different SOA serials" {
			found = true
		}
	}
	if !found {
		t.Errorf("no serial warning: %+v", res.Findings)
	}
}

func TestTraceAndPropagationRejectBadInput(t *testing.T) {
	h, _ := startTree(t)
	for _, path := range []string{"/api/trace", "/api/propagation"} {
		for _, body := range []string{`{"name":""}`, `{"name":"bad name"}`, `{"name":"example.test","type":"AXFR"}`,
			`{"name":"example.test","server":"9.9.9.9"}`, `not json`} {
			if res, out := h.do(t, "POST", path, body, auth, jsonType); res.StatusCode != 400 {
				t.Errorf("%s %s: status %d: %s", path, body, res.StatusCode, out)
			}
		}
		if res, _ := h.do(t, "POST", path, `{"name":"example.test"}`, jsonType); res.StatusCode != 401 {
			t.Errorf("%s without token: status %d", path, res.StatusCode)
		}
	}
	if n := len(h.eng.Log().Entries()); n != 0 {
		t.Errorf("rejected requests sent %d queries", n)
	}
}

func TestDNSSECEndpoint(t *testing.T) {
	tree := testdns.NewHierarchy(t)
	anchors := tree.SignAll(t)
	eng := engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1,
		SystemServers: []string{tree.Resolver.Addr}, AddrMap: tree.AddrMap, TrustAnchors: anchors})
	ln, err := api.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: api.New(eng, testStore(t), token, port, "test").Handler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	h := &harness{base: fmt.Sprintf("http://127.0.0.1:%d", port), port: port, dns: tree.Resolver, eng: eng}

	res := h.result(t, "/api/dnssec", `{"name":"example.test","type":"A"}`)
	if res.Feature != "dnssec" || res.Findings[0].Severity != "ok" || !strings.Contains(res.Findings[0].Title, "validates from the root") {
		t.Fatalf("%+v", res.Findings)
	}
	if chain, _ := res.Findings[0].Evidence["chain"].([]any); len(chain) != 4 {
		t.Errorf("chain: %v", res.Findings[0].Evidence["chain"])
	}
	tree.NS1.Break(testdns.BreakExpired, true)
	tree.NS2.Break(testdns.BreakExpired, true)
	res = h.result(t, "/api/dnssec", `{"name":"example.test"}`)
	if f := res.Findings[0]; f.Severity != "error" || !strings.Contains(f.Title, "the A record set of example.test is not validly signed") {
		t.Errorf("broken: %+v", f)
	}
}

func TestHealthAndEmailEndpoints(t *testing.T) {
	h, tree := startTree(t)
	tree.NS1.Set("www.example.test", "www.example.test. 300 IN CNAME gone.hosting.test.")
	tree.NS2.Set("www.example.test", "www.example.test. 300 IN CNAME gone.hosting.test.")
	res := h.result(t, "/api/health", `{"name":"example.test"}`)
	found := false
	for _, f := range res.Findings {
		found = found || (f.Severity == "error" && strings.HasPrefix(f.Title, "www.example.test is a dangling alias"))
	}
	if res.Feature != "health" || !found {
		t.Errorf("health: %+v", res.Findings)
	}
	// The engine's own status still answers on GET at the same path.
	if r, out := h.do(t, "GET", "/api/health", "", auth); r.StatusCode != 200 || !strings.Contains(out, "version") {
		t.Errorf("GET /api/health: %d %s", r.StatusCode, out)
	}

	tree.Resolver.Set("example.test", `example.test. 300 IN TXT "v=spf1 mx include:_spf.example.test -all"`)
	tree.Resolver.Set("_spf.example.test", `_spf.example.test. 300 IN TXT "v=spf1 a ip4:192.0.2.0/24 -all"`)
	res = h.result(t, "/api/email", `{"name":"example.test","selectors":["mysel"]}`)
	var spf, dkim bool
	for _, f := range res.Findings {
		spf = spf || f.Title == "SPF is valid and uses 3 of 10 DNS lookups"
		dkim = dkim || f.Title == "No DKIM key found for selector mysel"
	}
	if res.Feature != "email" || !spf || !dkim {
		t.Errorf("email: %+v", res.Findings)
	}
}

func TestValidationEndpointsRejectBadInput(t *testing.T) {
	h, _ := startTree(t)
	for path, bodies := range map[string][]string{
		"/api/dnssec": {`{"name":""}`, `{"name":"bad name"}`, `{"name":"example.test","type":"AXFR"}`, `not json`},
		"/api/health": {`{"name":""}`, `{"name":"bad name"}`, `{"name":"example.test","type":"A"}`},
		"/api/email":  {`{"name":""}`, `{"name":"192.0.2.1"}`, `{"name":"example.test","selectors":["no!good"]}`, `{"name":"example.test","selectors":"s1"}`},
	} {
		for _, body := range bodies {
			if res, out := h.do(t, "POST", path, body, auth, jsonType); res.StatusCode != 400 {
				t.Errorf("%s %s: status %d: %s", path, body, res.StatusCode, out)
			}
		}
		if res, _ := h.do(t, "POST", path, `{"name":"example.test"}`, jsonType); res.StatusCode != 401 {
			t.Errorf("%s without token: status %d", path, res.StatusCode)
		}
	}
	if n := len(h.eng.Log().Entries()); n != 0 {
		t.Errorf("rejected requests sent %d queries", n)
	}
}

// start posts a request and returns the run's ID and its result.
func (h *harness) start(t *testing.T, path, body string) (string, engine.Result) {
	t.Helper()
	res, out := h.do(t, "POST", path, body, auth, jsonType)
	if res.StatusCode != 202 {
		t.Fatalf("%s: status %d: %s", path, res.StatusCode, out)
	}
	var r struct {
		RunID string `json:"run_id"`
	}
	json.Unmarshal([]byte(out), &r)
	for _, ev := range h.events(t, r.RunID) {
		if ev.name == "result" {
			var got engine.Result
			if err := json.Unmarshal([]byte(ev.data), &got); err != nil {
				t.Fatal(err)
			}
			return r.RunID, got
		}
	}
	t.Fatalf("%s: no result event", path)
	return "", engine.Result{}
}

func TestEdgeEndpoint(t *testing.T) {
	h, tree := startTree(t)
	tree.Resolver.Set("10.2.0.192.origin.asn.cymru.com", `10.2.0.192.origin.asn.cymru.com. 300 IN TXT "64500 | 192.0.2.0/24 | ZZ | arin | 2020-01-02"`)
	tree.NS1.SetForSubnet("198.51.100.0/24", "example.test. 60 IN A 192.0.2.77")
	res := h.result(t, "/api/edge", `{"name":"example.test","owner":true,"subnets":["198.51.100.0/24"]}`)
	if res.Feature != "edge" || len(res.Findings) != 4 {
		t.Fatalf("%+v", res.Findings)
	}
	for i, want := range []string{
		"example.test does not use a CDN dnsview recognises",
		"example.test points straight at 1 address",
		"Every address is in a network run by AS64500",
		"The answer for example.test changes with the client's network",
	} {
		if res.Findings[i].Title != want {
			t.Errorf("finding %d: %q", i, res.Findings[i].Title)
		}
	}
	// The client subnet sent, and what the server said of it, is in the result.
	var withSubnet int
	for _, q := range res.Queries {
		if q.Subnet != nil && q.Subnet.Sent == "198.51.100.0/24" && q.Subnet.Scope == 24 {
			withSubnet++
		}
	}
	if withSubnet != 1 {
		t.Errorf("%d queries carry the subnet", withSubnet)
	}
	// Without owner, a plain run asks Team Cymru nothing.
	before := len(tree.Resolver.Seen())
	h.result(t, "/api/edge", `{"name":"example.test"}`)
	for _, q := range tree.Resolver.Seen()[before:] {
		if strings.Contains(q, "cymru") {
			t.Errorf("asked %s without being told to", q)
		}
	}
}

func TestBulkEndpointAndCSV(t *testing.T) {
	h, tree := startTree(t)
	tree.Resolver.Set("evil.example.test", `evil.example.test. 300 IN TXT "=cmd|' /C calc'!A0" "a,b"`)
	id, res := h.start(t, "/api/bulk", `{"names":["example.test\nevil.example.test\nnope.example.test"],"types":["A","TXT"]}`)
	if res.Feature != "bulk" || res.Target != "3 names" || len(res.Queries) != 6 {
		t.Fatalf("%+v", res)
	}
	r, out := h.do(t, "GET", "/api/runs/"+id+"/csv", "", auth)
	if r.StatusCode != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/csv") ||
		!strings.Contains(r.Header.Get("Content-Disposition"), `filename="dnsview-bulk.csv"`) {
		t.Fatalf("csv: %d %v", r.StatusCode, r.Header)
	}
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(recs) != 7 {
		t.Fatalf("csv: %v\n%s", err, out)
	}
	if recs[1][0] != "example.test" || recs[1][4] != "192.0.2.10" || recs[5][2] != "NXDOMAIN" {
		t.Errorf("rows: %v", recs)
	}
	for _, rec := range recs {
		for _, cell := range rec {
			if cell != "" && strings.ContainsAny(cell[:1], "=+-@") {
				t.Errorf("cell %q would run as a formula", cell)
			}
		}
	}
	// The export needs the token like everything else, and a real bulk or benchmark run.
	if r, _ := h.do(t, "GET", "/api/runs/"+id+"/csv", ""); r.StatusCode != 401 {
		t.Errorf("csv without token: %d", r.StatusCode)
	}
	if r, _ := h.do(t, "GET", "/api/runs/nosuchrun/csv", "", auth); r.StatusCode != 404 {
		t.Errorf("csv of unknown run: %d", r.StatusCode)
	}
	other, _ := h.start(t, "/api/lookup", `{"name":"example.test"}`)
	if r, _ := h.do(t, "GET", "/api/runs/"+other+"/csv", "", auth); r.StatusCode != 400 {
		t.Errorf("csv of a lookup: %d", r.StatusCode)
	}
	// A saved resolver can be chosen by ID; an unknown one is refused.
	if r, out := h.do(t, "POST", "/api/bulk", `{"names":["example.test"],"profile":"nope"}`, auth, jsonType); r.StatusCode != 400 || !strings.Contains(out, "no resolver with ID") {
		t.Errorf("unknown profile: %d %s", r.StatusCode, out)
	}
}

func TestBenchEndpoint(t *testing.T) {
	h, tree := startTree(t)
	body := fmt.Sprintf(`{"custom":["%s"],"names":["example.test"],"rounds":1}`, tree.Resolver.Addr)
	id, res := h.start(t, "/api/bench", body)
	if res.Feature != "bench" || len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "answers cached names in") {
		t.Fatalf("%+v", res.Findings)
	}
	rows := res.Findings[0].Evidence["resolvers"].([]any)
	row := rows[0].(map[string]any)
	cached, uncached := row["cached"].(map[string]any), row["uncached"].(map[string]any)
	if len(rows) != 1 || row["rank"] != 1.0 || cached["sent"] != 30.0 || uncached["answered"] != 30.0 || cached["median_ms"].(float64) <= 0 || cached["p95_ms"].(float64) < cached["median_ms"].(float64) {
		t.Errorf("row: %v", row)
	}
	// 30 names once to warm up, then one cached and one uncached round.
	var warm, made int
	for _, q := range tree.Resolver.Seen() {
		if strings.HasPrefix(q, "dnsview-") {
			made++
		} else {
			warm++
		}
	}
	if warm != 60 || made != 30 {
		t.Errorf("server saw %d plain and %d made-up names", warm, made)
	}
	if r, out := h.do(t, "GET", "/api/runs/"+id+"/csv", "", auth); r.StatusCode != 200 || !strings.HasPrefix(out, "rank,resolver,transport,server,first_ms,cached_median_ms") || strings.Count(out, "\n") != 2 {
		t.Errorf("csv: %d\n%s", r.StatusCode, out)
	}
}

func TestEdgeBulkBenchRejectBadInput(t *testing.T) {
	h, _ := startTree(t)
	for path, bodies := range map[string][]string{
		"/api/edge":  {`{"name":""}`, `{"name":"bad name"}`, `{"name":"example.test","subnets":["nonsense"]}`, `{"name":"192.0.2.1","subnets":["10.0.0.0/8"]}`, `{"name":"example.test","type":"A"}`},
		"/api/bulk":  {`{"names":[]}`, `{"names":["ok.test\nbad!name"]}`, `{"names":["example.test"],"types":["AXFR"]}`, `{"names":"example.test"}`, `{"names":["example.test"],"server":"ftp://x"}`},
		"/api/bench": {`{"rounds":9}`, `{"names":["192.0.2.1"]}`, `{"profiles":["nope"]}`, `{"custom":["ftp://x"]}`, `{"profiles":["authoritative"]}`},
	} {
		for _, body := range bodies {
			if res, out := h.do(t, "POST", path, body, auth, jsonType); res.StatusCode != 400 {
				t.Errorf("%s %s: status %d: %s", path, body, res.StatusCode, out)
			}
		}
		if res, _ := h.do(t, "POST", path, `{"name":"example.test","names":["example.test"]}`, jsonType); res.StatusCode != 401 {
			t.Errorf("%s without token: status %d", path, res.StatusCode)
		}
	}
	if n := len(h.eng.Log().Entries()); n != 0 {
		t.Errorf("rejected requests sent %d queries", n)
	}
}

// testStore opens a fresh database in a temporary folder, so tests never
// touch the real one.
func testStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "dnsview.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}
