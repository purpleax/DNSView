package api_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"dnsview/api"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

const token = "test-token-0123456789abcdef"

type harness struct {
	base string
	port int
	dns  *testdns.Server
	eng  *engine.Engine
}

func start(t *testing.T) *harness {
	t.Helper()
	dns := testdns.Start(t)
	eng := engine.New(engine.Options{Timeout: 300 * time.Millisecond, SystemServers: []string{dns.Addr}})
	ln, err := api.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: api.New(eng, token, port, "test").Handler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &harness{base: fmt.Sprintf("http://127.0.0.1:%d", port), port: port, dns: dns, eng: eng}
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
		{"POST", "/api/lookup", lookupBody},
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
	if len(evs) != n+2 {
		t.Fatalf("%d events, want %d query + result + done", len(evs), n)
	}
	for _, ev := range evs[:n] {
		if ev.name != "query" {
			t.Errorf("event %q, want query", ev.name)
		}
	}
	if evs[n].name != "result" || evs[n+1].name != "done" {
		t.Fatalf("tail events %q %q", evs[n].name, evs[n+1].name)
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
	if len(evs) != 3 || !strings.Contains(evs[0].data, "no response from") {
		t.Errorf("events %+v", evs)
	}
}

func TestLookupRejectsBadInput(t *testing.T) {
	h := start(t)
	for _, body := range []string{
		`{"name":""}`,
		`{"name":"bad name"}`,
		`{"name":"example.test","types":["NOPE"]}`,
		`{"name":"example.test","server":"not-an-ip"}`,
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
