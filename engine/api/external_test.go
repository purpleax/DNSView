package api_test

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsview/api"
	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/internal/testdns"
	"dnsview/store"
)

// outside stands in for every third-party service, on one loopback server.
type outside struct {
	mu    sync.Mutex
	calls []string // "METHOD path"
	// gpAnswer is what every Globalping probe returns: an A record value.
	gpAnswer  string
	gpLimited bool
	gpPosts   int
	crtDown   bool
	keys      []string
}

func (o *outside) seen() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.calls...)
}

func (o *outside) set(fn func()) {
	o.mu.Lock()
	fn()
	o.mu.Unlock()
}

func (o *outside) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls = append(o.calls, r.Method+" "+r.URL.Path)
	path := r.URL.Path
	switch {
	case path == "/iana/dns.json":
		json.NewEncoder(w).Encode(map[string]any{"services": [][][]string{{{"test"}, {"http://" + r.Host + "/rdap/"}}}})
	case path == "/rdap/domain/example.test":
		fmt.Fprintf(w, `{"status":["active"],"events":[{"eventAction":"expiration","eventDate":%q}],
		 "nameservers":[{"ldhName":"ns1.example.test"},{"ldhName":"ns2.example.test"}],
		 "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]}`,
			time.Now().Add(200*24*time.Hour).UTC().Format(time.RFC3339))
	case strings.HasPrefix(path, "/rdap/"):
		http.Error(w, "{}", http.StatusNotFound)
	case path == "/crt/":
		if o.crtDown {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, `[{"name_value":"www.example.test\n*.example.test","not_before":"2026-01-01T00:00:00","not_after":"2026-04-01T00:00:00"},
		 {"name_value":"retired.example.test","not_before":"2024-01-01T00:00:00","not_after":"2024-04-01T00:00:00"}]`)
	case path == "/gp/v1/measurements" && r.Method == "POST":
		o.gpPosts++
		if o.gpLimited {
			w.Header().Set("Retry-After", "900")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"type":"rate_limit_exceeded","message":"No tests left this hour"}}`)
			return
		}
		w.Header().Set("X-RateLimit-Limit", "250")
		w.Header().Set("X-RateLimit-Remaining", fmt.Sprint(250-20*o.gpPosts))
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"id":"m1","probesCount":2}`)
	case path == "/gp/v1/measurements/m1":
		if o.gpAnswer == "FAIL" {
			fmt.Fprint(w, `{"id":"m1","status":"finished","results":[{"probe":{"continent":"EU"},"result":{"status":"failed"}},{"probe":{"continent":"OC"},"result":{"status":"offline"}}]}`)
			return
		}
		probe := func(c, city string, lat, lon float64) string {
			return fmt.Sprintf(`{"probe":{"continent":%q,"country":"XX","city":%q,"network":"Net","latitude":%g,"longitude":%g},
			 "result":{"status":"finished","statusCodeName":"NOERROR","resolver":"private","answers":[{"name":"example.test.","type":"A","ttl":120,"class":"IN","value":%q}]}}`, c, city, lat, lon, o.gpAnswer)
		}
		fmt.Fprintf(w, `{"id":"m1","status":"finished","results":[%s,%s]}`, probe("EU", "Paris", 48.8, 2.3), probe("OC", "Sydney", -33.8, 151.2))
	case strings.HasPrefix(path, "/pb/"):
		o.keys = append(o.keys, r.Header.Get("X-API-Key")+"/"+r.Header.Get("X-Secret-API-Key"))
		switch strings.TrimPrefix(path, "/pb") {
		case "/ping":
			fmt.Fprint(w, `{"status":"SUCCESS","credentialsValid":true}`)
		case "/domain/listAll":
			fmt.Fprint(w, `{"status":"SUCCESS","domains":[{"domain":"example.test","status":"ACTIVE","expireDate":"2027-01-02 03:04:05","autoRenew":"1","apiAccess":"1"}]}`)
		case "/dns/retrieve/example.test":
			fmt.Fprint(w, `{"status":"SUCCESS","records":[
			 {"id":"1","name":"example.test","type":"A","content":"192.0.2.10","ttl":"300"},
			 {"id":"2","name":"example.test","type":"MX","content":"wrong.example.test","ttl":"300","prio":"10"}]}`)
		case "/domain/getNs/example.test":
			fmt.Fprint(w, `{"status":"SUCCESS","ns":["ns1.example.test","ns2.example.test"]}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"status":"ERROR","message":"unknown"}`)
		}
	default:
		http.NotFound(w, r)
	}
}

type world struct {
	*harness
	app  *api.Server
	out  *outside
	tree *testdns.Hierarchy
	// creds is what the Mac app would have handed over; tests change it.
	creds external.Credentials
	mu    sync.Mutex
}

// startWorld is the harness with the DNS tree and stand-ins for every
// third-party service, so the external features run with the network off.
func startWorld(t *testing.T) *world {
	t.Helper()
	tree := testdns.NewHierarchy(t)
	tree.Resolver.Set("example.test", "example.test. 300 IN NS ns1.example.test.", "example.test. 300 IN NS ns2.example.test.")
	tree.Resolver.Set("www.example.test", "www.example.test. 300 IN A 192.0.2.10")
	public := testdns.Start(t)
	for _, ip := range []string{"8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"} {
		tree.Map(ip, public)
	}
	eng := engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1, SystemServers: []string{tree.Resolver.Addr}, AddrMap: tree.AddrMap})
	out := &outside{gpAnswer: "192.0.2.10"}
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(site.Close)
	srv := httptest.NewServer(http.HandlerFunc(out.serve))
	t.Cleanup(srv.Close)

	ln, err := api.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	db := testStore(t)
	app := api.New(eng, db, token, port, "test")
	app.SetExternal(external.New(external.Options{Log: eng.Log(), AllowHTTP: true,
		WebAddr:       func(string) string { return site.Listener.Addr().String() },
		RDAPBootstrap: srv.URL + "/iana/dns.json",
		CrtSh:         srv.URL + "/crt/", CertPause: time.Millisecond, Globalping: srv.URL + "/gp", Porkbun: srv.URL + "/pb",
		WhoisRoot: "whois.root.test", WhoisAddr: func(string) string { return "127.0.0.1:1" }}))
	w := &world{app: app, out: out, tree: tree}
	app.SetCredentials(func() external.Credentials {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.creds
	})
	hs := &http.Server{Handler: app.Handler()}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	w.harness = &harness{base: fmt.Sprintf("http://127.0.0.1:%d", port), port: port, dns: tree.Resolver, eng: eng, db: db}
	return w
}

func (w *world) setKey(key, secret, gp string) {
	w.mu.Lock()
	w.creds.Porkbun.APIKey, w.creds.Porkbun.SecretKey, w.creds.Globalping.Token = key, secret, gp
	w.mu.Unlock()
}

func title(res engine.Result, part string) *engine.Finding {
	for i, f := range res.Findings {
		if strings.Contains(f.Title, part) {
			return &res.Findings[i]
		}
	}
	return nil
}

func TestRegistrationEndpoint(t *testing.T) {
	w := startWorld(t)
	// Nothing is sent to a third party until a run is started.
	w.get(t, "/api/provider", nil)
	w.get(t, "/api/propagation", nil)
	if calls := w.out.seen(); len(calls) != 0 {
		t.Fatalf("third parties were called before any run: %v", calls)
	}
	if code, body := w.post(t, "/api/registration", `{"name":"192.0.2.1"}`, nil); code != 400 || !strings.Contains(body, "IP address") {
		t.Errorf("bad input: %d %s", code, body)
	}
	if calls := w.out.seen(); len(calls) != 0 {
		t.Fatalf("third parties were called for invalid input: %v", calls)
	}

	_, res := w.start(t, "/api/registration", `{"name":"www.example.test"}`)
	if res.Feature != "registration" || res.Target != "example.test" {
		t.Errorf("result: %s %s", res.Feature, res.Target)
	}
	if f := title(res, "Registered through Example Registrar; expires on"); f == nil || f.Severity != "ok" {
		t.Errorf("findings: %+v", res.Findings)
	}
	if f := title(res, "match the live delegation"); f == nil {
		t.Errorf("no delegation finding: %+v", res.Findings)
	}
	if got := strings.Join(w.out.seen(), ","); got != "GET /iana/dns.json,GET /rdap/domain/example.test" {
		t.Errorf("third-party calls: %s", got)
	}
	// The run is in history under its own feature.
	var list historyList
	if code := w.get(t, "/api/history?feature=registration", &list); code != 200 || len(list.Items) != 1 {
		t.Errorf("history: %d %+v", code, list)
	}
	// Both calls are in the request log.
	var log struct {
		Entries []engine.LogEntry `json:"entries"`
	}
	w.get(t, "/api/log", &log)
	https := 0
	for _, e := range log.Entries {
		if e.Transport == "https" {
			https++
		}
	}
	if https != 2 {
		t.Errorf("%d https entries in the request log, want 2", https)
	}

	// Expiry goes on the watch list and is checked through the registry.
	var view struct {
		Entries []store.Watch `json:"entries"`
		Added   int64         `json:"added"`
	}
	if code, body := w.post(t, "/api/watch", `{"action":"add","name":"www.example.test","type":"EXPIRY"}`, &view); code != 200 {
		t.Fatalf("add expiry watch: %d %s", code, body)
	}
	if len(view.Entries) != 1 || view.Entries[0].Name != "example.test" || view.Entries[0].Type != "EXPIRY" || view.Entries[0].Source != "registry" {
		t.Fatalf("watch list: %+v", view.Entries)
	}
	if code, body := w.post(t, "/api/watch", fmt.Sprintf(`{"action":"check","id":%d}`, view.Added), &view); code != 200 {
		t.Fatalf("check: %d %s", code, body)
	}
	if e := view.Entries[0]; e.Status != "REGISTERED" || len(e.Values) != 1 || !strings.HasPrefix(e.Values[0], "expires 20") || e.Error != "" {
		t.Errorf("expiry entry after a check: %+v", e)
	}
}

func TestSubdomainsEndpoint(t *testing.T) {
	w := startWorld(t)
	if code, _ := w.post(t, "/api/subdomains", `{"name":"not a domain"}`, nil); code != 400 {
		t.Errorf("bad input: status %d", code)
	}
	if calls := w.out.seen(); len(calls) != 0 {
		t.Fatalf("crt.sh was called before a run: %v", calls)
	}
	_, res := w.start(t, "/api/subdomains", `{"name":"example.test"}`)
	head := title(res, "2 names found in certificate logs")
	if head == nil {
		t.Fatalf("findings: %+v", res.Findings)
	}
	var rows []checks.SubdomainRow
	b, _ := json.Marshal(head.Evidence["rows"])
	json.Unmarshal(b, &rows)
	if len(rows) != 2 || rows[0].Name != "retired.example.test" || rows[0].State != checks.SubGone || rows[1].State != checks.SubResolves {
		t.Errorf("rows: %+v", rows)
	}
	if title(res, "1 name no longer resolves") == nil || title(res, "1 wildcard certificate name") == nil {
		t.Errorf("findings: %+v", res.Findings)
	}
	if got := strings.Join(w.out.seen(), ","); got != "GET /crt/" {
		t.Errorf("third-party calls: %s", got)
	}

	w.out.set(func() { w.out.crtDown = true })
	_, res = w.start(t, "/api/subdomains", `{"name":"example.test"}`)
	if f := title(res, "crt.sh is not answering"); f == nil || f.Severity != "error" {
		t.Errorf("findings when crt.sh is down: %+v", res.Findings)
	}
}

func TestProviderEndpoint(t *testing.T) {
	w := startWorld(t)

	// With no key: the page is told to hide the tab, and a run is refused.
	var state struct {
		Configured bool   `json:"configured"`
		Provider   string `json:"provider"`
	}
	if code := w.get(t, "/api/provider", &state); code != 200 || state.Configured || state.Provider != "" {
		t.Errorf("no key: %d %+v", code, state)
	}
	if code, body := w.post(t, "/api/provider", `{}`, nil); code != 409 || !strings.Contains(body, "no provider is configured") {
		t.Errorf("run with no key: %d %s", code, body)
	}
	if calls := w.out.seen(); len(calls) != 0 {
		t.Fatalf("the provider was called with no key: %v", calls)
	}

	w.setKey("pk1_secret_key_value", "sk1_secret_key_value", "")
	if code := w.get(t, "/api/provider", &state); code != 200 || !state.Configured || state.Provider != "Porkbun" {
		t.Errorf("with a key: %d %+v", code, state)
	}
	if calls := w.out.seen(); len(calls) != 0 {
		t.Fatalf("asking whether a key is set called the provider: %v", calls)
	}

	_, zones := w.start(t, "/api/provider", `{}`)
	if f := title(zones, "1 domain at Porkbun"); f == nil {
		t.Fatalf("zones: %+v", zones.Findings)
	}
	_, drift := w.start(t, "/api/provider", `{"zone":"example.test"}`)
	head := drift.Findings[0]
	if head.Severity != "warn" || !strings.Contains(head.Title, "1 of 2 record sets at Porkbun is not what the nameservers serve") {
		t.Errorf("drift headline: %s: %s", head.Severity, head.Title)
	}
	if f := title(drift, "Drift between the provider and the live zone"); f == nil || !strings.Contains(f.Explanation, "example.test MX") {
		t.Errorf("drift finding: %+v", drift.Findings)
	}
	if code, _ := w.post(t, "/api/provider", `{"zone":"../x"}`, nil); code != 400 {
		t.Errorf("bad zone: status %d", code)
	}

	// Only read calls were made, each a GET, each carrying the key in headers.
	want := "GET /pb/ping,GET /pb/domain/listAll,GET /pb/dns/retrieve/example.test,GET /pb/domain/getNs/example.test"
	if got := strings.Join(w.out.seen(), ","); got != want {
		t.Errorf("provider calls:\n got %s\nwant %s", got, want)
	}
	for _, k := range w.out.keys {
		if k != "pk1_secret_key_value/sk1_secret_key_value" {
			t.Errorf("key headers: %q", k)
		}
	}

	// The key is in no API answer, not in the request log and not on disk.
	for _, path := range []string{"/api/provider", "/api/log", "/api/history", "/api/settings", "/api/propagation", "/api/health"} {
		if _, body := w.do(t, "GET", path, "", auth); strings.Contains(body, "secret_key_value") {
			t.Errorf("%s returns the key", path)
		}
	}
	var list historyList
	w.get(t, "/api/history?feature=provider", &list)
	if len(list.Items) != 2 {
		t.Errorf("%d provider runs in history, want 2", len(list.Items))
	}
	for _, it := range list.Items {
		if _, body := w.do(t, "GET", fmt.Sprintf("/api/history?id=%d", it.ID), "", auth); strings.Contains(body, "secret_key_value") {
			t.Errorf("saved run %d holds the key", it.ID)
		}
	}
	for _, suffix := range []string{"", "-wal"} {
		if data, err := os.ReadFile(w.db.Path() + suffix); err == nil && strings.Contains(string(data), "secret_key_value") {
			t.Errorf("the key is in the database file%s", suffix)
		}
	}
}

type regionalState struct {
	Job *struct {
		Name      string `json:"name"`
		Status    string `json:"status"`
		Active    bool   `json:"active"`
		Message   string `json:"message"`
		Notified  bool   `json:"notified"`
		Completed string `json:"completed_at"`
		Started   string `json:"started"`
		NextAt    string `json:"next_at"`
		Rounds    []struct {
			Overall   int   `json:"overall"`
			Done      bool  `json:"done"`
			HistoryID int64 `json:"history_id"`
		} `json:"rounds"`
		Latest *engine.Result `json:"latest"`
	} `json:"job"`
	IntervalS int  `json:"interval_s"`
	Token     bool `json:"token"`
}

// waitFor polls the regional run until ok says it has got there.
func (w *world) waitFor(t *testing.T, what string, ok func(regionalState) bool) regionalState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var st regionalState
		w.get(t, "/api/propagation", &st)
		if ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			b, _ := json.Marshal(st)
			t.Fatalf("timed out waiting for %s; state: %s", what, b)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRegionalRechecksUntilDone(t *testing.T) {
	defer external.FastPollForTest()()
	w := startWorld(t)
	w.app.SetRegionalPacing(40*time.Millisecond, time.Hour)
	w.setKey("", "", "gp-token-value")
	// The probes still see the old address.
	w.out.set(func() { w.out.gpAnswer = "192.0.2.1" })

	var st regionalState
	if code := w.get(t, "/api/propagation", &st); code != 200 || st.Job != nil || st.IntervalS != 0 || !st.Token {
		t.Errorf("before any run: %d %+v", code, st)
	}
	for _, bad := range []string{`{"name":"example.test","type":"CAA","regional":true}`, `{"name":"example.test","type":"A","expected":"nope","regional":true}`, `{"action":"dance"}`} {
		if code, _ := w.post(t, "/api/propagation", bad, nil); code != 400 {
			t.Errorf("%s: status %d", bad, code)
		}
	}
	if calls := w.out.seen(); len(calls) != 0 {
		t.Fatalf("Globalping was called before a run: %v", calls)
	}

	// The first round streams like any other run.
	_, first := w.start(t, "/api/propagation", `{"name":"example.test","type":"A","expected":"192.0.2.10","regional":true}`)
	if first.Feature != "regional" || title(first, "3 of 5 vantage points return the new value (60%)") == nil {
		t.Fatalf("first round: %s %+v", first.Feature, first.Findings)
	}
	// One run at a time.
	if code, body := w.post(t, "/api/propagation", `{"name":"www.example.test","expected":"192.0.2.10","regional":true}`, nil); code != 409 || !strings.Contains(body, "one runs at a time") {
		t.Errorf("second run: %d %s", code, body)
	}
	// The plain per-nameserver check still works alongside.
	if _, plain := w.start(t, "/api/propagation", `{"name":"example.test","type":"A"}`); plain.Feature != "propagation" {
		t.Errorf("plain propagation: %s", plain.Feature)
	}

	// It re-checks on its timer.
	st = w.waitFor(t, "a third round", func(s regionalState) bool { return s.Job != nil && len(s.Job.Rounds) >= 3 })
	if !st.Job.Active || st.Job.Rounds[0].Overall != 60 || st.Job.Rounds[0].HistoryID == 0 || st.Job.Latest == nil {
		t.Errorf("mid-run state: %+v", st.Job)
	}
	// Each round's result carries the progress so far, for the chart.
	if progress, _ := st.Job.Latest.Findings[0].Evidence["progress"].([]any); len(progress) < 3 {
		t.Errorf("the latest round holds %d progress points, want at least 3", len(progress))
	}

	// The change reaches the probes: the run finishes and says so.
	w.out.set(func() { w.out.gpAnswer = "192.0.2.10" })
	st = w.waitFor(t, "completion", func(s regionalState) bool { return s.Job.Status == "done" })
	last := st.Job.Rounds[len(st.Job.Rounds)-1]
	if st.Job.Active || !last.Done || last.Overall != 100 || st.Job.Completed == "" || st.Job.Notified || st.Job.NextAt != "" {
		t.Errorf("finished state: %+v", st.Job)
	}
	rounds := len(st.Job.Rounds)
	time.Sleep(120 * time.Millisecond)
	w.get(t, "/api/propagation", &st)
	if len(st.Job.Rounds) != rounds {
		t.Errorf("rounds kept running after completion: %d then %d", rounds, len(st.Job.Rounds))
	}
	// Every round is in history.
	var list historyList
	w.get(t, "/api/history?feature=regional&limit=200", &list)
	if len(list.Items) != rounds {
		t.Errorf("%d regional runs in history, want %d", len(list.Items), rounds)
	}
	// An acknowledgement from a previous run must not silence this one.
	if code, _ := w.post(t, "/api/propagation", `{"action":"notified","started":"2020-01-01T00:00:00Z"}`, &st); code != 200 || st.Job.Notified {
		t.Fatal("stale acknowledgement")
	}
	// The Mac app records that it has notified.
	if code, _ := w.post(t, "/api/propagation", fmt.Sprintf(`{"action":"notified","started":%q}`, st.Job.Started), &st); code != 200 || !st.Job.Notified {
		t.Errorf("notified: %d %+v", code, st.Job)
	}
	// Stopping a finished run clears it, and another can start.
	if code, _ := w.post(t, "/api/propagation", `{"action":"stop"}`, &st); code != 200 || st.Job != nil {
		t.Errorf("clear: %d %+v", code, st.Job)
	}
	// The token went to Globalping and nowhere else.
	for _, path := range []string{"/api/propagation", "/api/log", "/api/history"} {
		if _, body := w.do(t, "GET", path, "", auth); strings.Contains(body, "gp-token-value") {
			t.Errorf("%s returns the Globalping token", path)
		}
	}
}

func TestRegionalStopAndAllowance(t *testing.T) {
	defer external.FastPollForTest()()
	w := startWorld(t)
	w.app.SetRegionalPacing(30*time.Millisecond, time.Hour)
	w.out.set(func() { w.out.gpAnswer = "192.0.2.1" })
	w.start(t, "/api/propagation", `{"name":"example.test","expected":"192.0.2.10","regional":true}`)

	var st regionalState
	if code, _ := w.post(t, "/api/propagation", `{"action":"stop"}`, &st); code != 200 || st.Job == nil || st.Job.Status != "stopped" || st.Job.Active {
		t.Fatalf("stop: %d %+v", code, st.Job)
	}
	posts := func() int { w.out.mu.Lock(); defer w.out.mu.Unlock(); return w.out.gpPosts }
	before := posts()
	time.Sleep(120 * time.Millisecond)
	if posts() != before {
		t.Errorf("measurements continued after stop: %d then %d", before, posts())
	}

	// The allowance is used up: the run pauses until Globalping's reset time
	// rather than trying again on the short timer.
	w.out.set(func() { w.out.gpLimited = true })
	_, res := w.start(t, "/api/propagation", `{"name":"example.test","expected":"192.0.2.10","regional":true}`)
	if f := title(res, "Globalping's allowance is used up"); f == nil || f.Severity != "error" || !strings.Contains(f.Explanation, "No tests left this hour.") {
		t.Fatalf("findings: %+v", res.Findings)
	}
	st = w.waitFor(t, "the pause", func(s regionalState) bool { return s.Job != nil && s.Job.Status == "paused" })
	if !st.Job.Active || !strings.Contains(st.Job.Message, "No tests left this hour") {
		t.Errorf("paused state: %+v", st.Job)
	}
	next, err := time.Parse(time.RFC3339, st.Job.NextAt)
	if err != nil || time.Until(next) < 14*time.Minute || time.Until(next) > 16*time.Minute {
		t.Errorf("next try at %q, want about 15 minutes away", st.Job.NextAt)
	}
	before = posts()
	time.Sleep(120 * time.Millisecond)
	if posts() != before {
		t.Errorf("Globalping was asked again while paused: %d then %d", before, posts())
	}
	w.post(t, "/api/propagation", `{"action":"stop"}`, nil)
}

func TestRegionalStopsAfterMaxAge(t *testing.T) {
	defer external.FastPollForTest()()
	w := startWorld(t)
	w.app.SetRegionalPacing(20*time.Millisecond, 70*time.Millisecond)
	w.out.set(func() { w.out.gpAnswer = "192.0.2.1" })
	w.start(t, "/api/propagation", `{"name":"example.test","expected":"192.0.2.10","regional":true}`)
	st := w.waitFor(t, "expiry", func(s regionalState) bool { return s.Job != nil && s.Job.Status == "expired" })
	if st.Job.Active || !strings.Contains(st.Job.Message, "24 hours") || st.Job.Completed != "" {
		t.Errorf("expired state: %+v", st.Job)
	}
}

func TestWorldMap(t *testing.T) {
	h := start(t)
	res, body := h.do(t, "GET", "/world.svg", "")
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(body, `<path id="land"`) || !strings.Contains(body, "Natural Earth") {
		t.Errorf("map: status %d, type %q, %d bytes", res.StatusCode, res.Header.Get("Content-Type"), len(body))
	}
	// The map is a drawing and nothing else: no scripts, links or images.
	for _, bad := range []string{"<script", "href", "<image", "http://www.w3.org/1999/xlink", "<foreignObject"} {
		if strings.Contains(body, bad) {
			t.Errorf("the map contains %q", bad)
		}
	}
	if len(body) > 200<<10 {
		t.Errorf("the map is %d bytes", len(body))
	}
}

func TestRegionalWaitsForProbeCoverage(t *testing.T) {
	defer external.FastPollForTest()()
	w := startWorld(t)
	w.app.SetRegionalPacing(50*time.Millisecond, time.Hour)
	w.out.set(func() { w.out.gpAnswer = "FAIL" })
	w.start(t, "/api/propagation", `{"name":"example.test","regional":true,"expected":"192.0.2.10"}`)
	st := w.waitFor(t, "first round", func(s regionalState) bool { return s.Job != nil && len(s.Job.Rounds) > 0 })
	first := st.Job.Rounds[0]
	if first.Overall != 100 || first.Done || !st.Job.Active || st.Job.Completed != "" || st.Job.Notified {
		t.Fatalf("resolver agreement alone: status %s, first round %+v", st.Job.Status, first)
	}
	if code, _ := w.post(t, "/api/propagation", `{"action":"notified"}`, &st); code != 200 || st.Job.Notified {
		t.Error("incomplete job acknowledged as notified")
	}
	w.out.set(func() { w.out.gpAnswer = "192.0.2.10" })
	st = w.waitFor(t, "a real probe reply", func(s regionalState) bool { return s.Job.Status == "done" })
	if len(st.Job.Rounds) < 2 || st.Job.Completed == "" {
		t.Error("missing recovery round")
	}
}

// TestOptionalRequestLog checks the same log displayed in the app. Each
// independent option runs with all the others off, against local fixtures.
func TestOptionalRequestLog(t *testing.T) {
	for _, feature := range []string{"report", "security"} {
		options := []string{"none", "web", "owner"}
		if feature == "report" {
			options = append(options, "registration", "subdomains")
		}
		for _, option := range options {
			t.Run(feature+"/"+option, func(t *testing.T) {
				w := startWorld(t)
				req := map[string]any{"name": "example.test"}
				if option != "none" {
					req[option] = true
				}
				body, err := json.Marshal(req)
				if err != nil {
					t.Fatal(err)
				}
				w.start(t, "/api/"+feature, string(body))
				var log struct {
					Entries []engine.LogEntry `json:"entries"`
				}
				if w.get(t, "/api/log", &log) != 200 || len(log.Entries) == 0 {
					t.Fatal("missing request log")
				}
				seen := map[string]bool{}
				for _, entry := range log.Entries {
					switch {
					case strings.Contains(entry.Question, ".cymru.com"):
						seen["owner"] = true
					case strings.HasPrefix(entry.Question, "GET /crt/"):
						seen["subdomains"] = true
					case strings.HasPrefix(entry.Question, "GET /rdap/"):
						seen["registration"] = true
					case strings.HasPrefix(entry.Question, "GET /iana/"):
						seen["bootstrap"] = true
					case entry.Transport == "https" || entry.Transport == "http":
						seen["web"] = true
						if entry.Question == "GET /.well-known/security.txt" {
							seen["contact"] = true
						}
					}
				}
				for _, key := range []string{"web", "owner", "registration", "subdomains", "contact", "bootstrap"} {
					want := option == key || (option == "web" && key == "contact") || (option == "registration" && key == "bootstrap")
					if seen[key] != want {
						t.Errorf("logged %s = %v, want %v. Observed %v", key, seen[key], want, seen)
					}
				}
			})
		}
	}
}
