package checks_test

import (
	"context"
	"encoding/csv"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

func udp(name, addr string) engine.Profile {
	return engine.Profile{ID: strings.ToLower(name), Name: name, Kind: engine.KindServer, Transport: "udp", Addresses: []string{addr}}
}

func bench(t *testing.T, e *engine.Engine, req checks.BenchRequest) (*engine.Result, []checks.BenchRow) {
	t.Helper()
	res, err := checks.Bench(context.Background(), e, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	rows := checks.BenchRowsOf(res)
	if res.Feature != "bench" || len(rows) != len(req.Resolvers) {
		t.Fatalf("unexpected result: %+v", res)
	}
	return res, rows
}

func TestPercentiles(t *testing.T) {
	var hundred []float64
	for i := 1; i <= 100; i++ {
		hundred = append(hundred, float64(i))
	}
	for _, c := range []struct {
		name     string
		in       []float64
		med, p95 float64
	}{
		{"1 to 100", hundred, 50.5, 95},
		{"20 values", hundred[:20], 10.5, 19},
		{"odd count", []float64{1, 2, 9}, 2, 9},
		{"one value", []float64{7}, 7, 7},
		{"none", nil, 0, 0},
		{"one slow answer in ten", []float64{5, 5, 5, 5, 5, 5, 5, 5, 5, 90}, 5, 90},
	} {
		if m, p := checks.Median(c.in), checks.Percentile(c.in, 0.95); m != c.med || p != c.p95 {
			t.Errorf("%s: median %v p95 %v, want %v and %v", c.name, m, p, c.med, c.p95)
		}
	}
}

// The benchmark ranks resolvers by how fast they answer, with a median and
// 95th percentile for each.
func TestBenchRanksResolvers(t *testing.T) {
	defer checks.PaceForTest([]string{"example.test", "www.example.test", "mail.example.test"}, 0, 0)()
	fast, mid, slow := testdns.Start(t), testdns.Start(t), testdns.Start(t)
	// Loopback replies can round to zero at the engine's 0.1 ms precision.
	fast.SetLatency(time.Millisecond)
	mid.SetLatency(12 * time.Millisecond)
	slow.SetLatency(30 * time.Millisecond)
	e := engine.New(engine.Options{Timeout: time.Second})
	var mu sync.Mutex
	tags := map[string]int{}
	res, err := checks.Bench(context.Background(), e, checks.BenchRequest{
		Resolvers: []engine.Profile{udp("Slow", slow.Addr), udp("Fast", fast.Addr), udp("Mid", mid.Addr)},
		Names:     []string{"own.example.test"},
	}, func(q engine.Query) {
		mu.Lock()
		tags[q.Tags[0]]++
		if q.Raw != "" || len(q.Answers) != 0 {
			t.Error("progress events should not carry the answers")
		}
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	rows := checks.BenchRowsOf(res)
	if len(rows) != 3 || rows[0].Name != "Fast" || rows[1].Name != "Mid" || rows[2].Name != "Slow" ||
		rows[0].Rank != 1 || rows[1].Rank != 2 || rows[2].Rank != 3 {
		t.Fatalf("ranking: %+v", rows)
	}
	for i, r := range rows {
		// 4 names (one of the user's, three built in), 3 rounds.
		if r.Cached.Sent != 12 || r.Cached.Answered != 12 || r.Uncached.Sent != 12 || r.Uncached.Answered != 12 {
			t.Errorf("%s: sent %d and %d", r.Name, r.Cached.Sent, r.Uncached.Sent)
		}
		for _, st := range []checks.BenchStats{r.Cached, r.Uncached} {
			if st.Median <= 0 || st.P95 < st.Median || st.Min > st.Median || st.Max < st.P95 || st.TimeoutRate != 0 || st.FailureRate != 0 {
				t.Errorf("%s: stats %+v", r.Name, st)
			}
		}
		if r.Transport != "udp" || r.Server == "" || r.FirstMS <= 0 || r.Problem != "" {
			t.Errorf("row %d: %+v", i, r)
		}
	}
	if rows[1].Cached.Median < 12 || rows[2].Cached.Median < 30 || rows[2].Uncached.Median < 30 || rows[0].Cached.Median >= 12 {
		t.Errorf("medians do not reflect the servers' delays: %v %v %v", rows[0].Cached.Median, rows[1].Cached.Median, rows[2].Cached.Median)
	}
	f := res.Findings[0]
	if f.Severity != checks.SevInfo || f.Title != "Fast is the fastest of 3 resolvers" || !strings.Contains(f.Explanation, "95th percentile") || len(res.Findings) != 1 {
		t.Errorf("findings: %+v", res.Findings)
	}
	if f.Evidence["rounds"] != 3 || f.Evidence["own_names"] != 1 || f.Evidence["questions_each"] != 28 {
		t.Errorf("evidence: %v %v %v", f.Evidence["rounds"], f.Evidence["own_names"], f.Evidence["questions_each"])
	}
	if names := f.Evidence["names"].([]string); len(names) != 4 || names[0] != "own.example.test" {
		t.Errorf("names: %v", names)
	}
	if tags[checks.TagWarm] != 12 || tags[checks.TagCached] != 36 || tags[checks.TagUncached] != 36 {
		t.Errorf("progress: %v", tags)
	}
	// Each resolver gets one question at a time.
	if fast.Peak() != 1 || slow.Peak() != 1 {
		t.Errorf("questions overlapped: %d and %d at once", fast.Peak(), slow.Peak())
	}
	if len(res.Queries) != 0 {
		t.Errorf("a clean run keeps no queries, got %d", len(res.Queries))
	}

	recs, err := csv.NewReader(strings.NewReader(string(checks.BenchCSV(res)))).ReadAll()
	if err != nil || len(recs) != 4 || recs[0][0] != "rank" || recs[0][5] != "cached_median_ms" || recs[1][1] != "Fast" || recs[3][0] != "3" {
		t.Errorf("CSV: %v %v", err, recs)
	}
}

// The uncached test cannot be answered from cache: a caching resolver has
// to pass every one of its questions on, and none of the cached test's.
func TestBenchUncachedCannotComeFromCache(t *testing.T) {
	defer checks.PaceForTest([]string{"example.test", "www.example.test"}, 0, 0)()
	upstream := testdns.Start(t)
	cache := testdns.StartCache(t, upstream)
	e := engine.New(engine.Options{Timeout: time.Second})
	_, rows := bench(t, e, checks.BenchRequest{Resolvers: []engine.Profile{udp("Cache", cache.Addr)}})

	// Warm-up: 2 names, both passed on. Cached test: 3 rounds of 2, all
	// from cache. Uncached test: 3 rounds of 2, all passed on.
	hits, misses := cache.Counts()
	if hits != 6 || misses != 8 {
		t.Fatalf("the cache answered %d itself and passed on %d; want 6 and 8", hits, misses)
	}
	if rows[0].Cached.Answered != 6 || rows[0].Uncached.Answered != 6 {
		t.Errorf("answered: %+v", rows[0])
	}
	seen := upstream.Seen()
	if len(seen) != 8 || seen[0] != "example.test. A udp" || seen[1] != "www.example.test. A udp" {
		t.Fatalf("upstream saw %v", seen)
	}
	made := map[string]bool{}
	for i, q := range seen[2:] {
		name := strings.Fields(q)[0]
		label, parent, _ := strings.Cut(name, ".")
		wantParent := []string{"example.test.", "www.example.test."}[i%2]
		if !strings.HasPrefix(label, "dnsview-") || len(label) != len("dnsview-")+16 || parent != wantParent {
			t.Errorf("uncached question %q is not a made-up label under %s", name, wantParent)
		}
		made[name] = true
	}
	if len(made) != 6 {
		t.Errorf("made-up names repeat: %v", seen[2:])
	}
	// A second run makes up new names: nothing left in the cache helps it.
	bench(t, e, checks.BenchRequest{Resolvers: []engine.Profile{udp("Cache", cache.Addr)}})
	if hits2, misses2 := cache.Counts(); misses2 != misses+6 || hits2 != hits+8 {
		t.Errorf("second run: %d from cache, %d passed on; want %d and %d", hits2, misses2, hits+8, misses+6)
	}
	for _, q := range upstream.Seen()[8:] {
		if made[strings.Fields(q)[0]] {
			t.Errorf("the second run reused %s", q)
		}
	}
}

// None of the built-in names may sit in a zone a resolver could deny from
// cache, and there are enough of them.
func TestBenchNames(t *testing.T) {
	if len(checks.PopularDomains) != checks.BenchNames || checks.BenchNames != 30 || checks.BenchRounds != 3 {
		t.Errorf("%d popular domains, %d names, %d rounds", len(checks.PopularDomains), checks.BenchNames, checks.BenchRounds)
	}
	seen := map[string]bool{}
	for _, d := range checks.PopularDomains {
		if _, err := engine.ParseTarget(d); err != nil || seen[d] {
			t.Errorf("bad or repeated domain %q", d)
		}
		seen[d] = true
	}
}

func TestBenchProblemResolvers(t *testing.T) {
	defer checks.PaceForTest([]string{"example.test", "www.example.test", "mail.example.test"}, 0, 0)()
	good, refusing := testdns.Start(t), testdns.Start(t)
	refusing.SetRcode(5) // REFUSED
	e := engine.New(engine.Options{Timeout: 60 * time.Millisecond, Retries: 3, SystemServers: []string{good.Addr}})
	start := time.Now()
	res, rows := bench(t, e, checks.BenchRequest{Resolvers: []engine.Profile{
		udp("Dead", testdns.Silent(t)),
		{Kind: engine.KindSystem, Name: "System", ID: "system"},
		udp("Refusing", refusing.Addr),
		{Name: "Home", ID: "home", Kind: engine.KindServer, Transport: "udp"},
	}})
	// A dead resolver is given up on after five questions, each sent once.
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a dead resolver held the run for %v", took)
	}
	if rows[0].Name != "System" || rows[0].Rank != 1 || rows[0].Transport != "udp" {
		t.Errorf("first row: %+v", rows[0])
	}
	byName := map[string]checks.BenchRow{}
	for _, r := range rows {
		byName[r.Name] = r
	}
	if r := byName["Dead"]; r.Rank != 0 || !strings.Contains(r.Problem, "gave up after 5 questions in a row went unanswered") || r.Cached.Answered != 0 || r.Cached.Sent > 2 {
		t.Errorf("dead: %+v", r)
	}
	if r := byName["Refusing"]; r.Rank != 0 || !strings.Contains(r.Problem, "answered REFUSED") {
		t.Errorf("refusing: %+v", r)
	}
	if r := byName["Home"]; r.Rank != 0 || !strings.Contains(r.Problem, "no address yet") {
		t.Errorf("home: %+v", r)
	}
	for _, want := range []string{"Dead could not be measured fully", "Refusing could not be measured fully", "Home could not be measured fully"} {
		if finding(res, checks.SevWarn, want) == nil {
			t.Errorf("missing warning %q in %+v", want, res.Findings)
		}
	}
	if res.Findings[0].Title != "System is the fastest of 4 resolvers" {
		t.Errorf("headline: %s", res.Findings[0].Title)
	}
	// The questions that went unanswered are kept as evidence.
	if len(res.Queries) != 10 || res.Queries[0].Tags[0] != checks.TagWarm {
		t.Errorf("%d unanswered queries kept", len(res.Queries))
	}

	// Slow answers count as timeouts, and the rate is reported.
	flaky := testdns.Start(t)
	flaky.SetDelay(150 * time.Millisecond)
	restore := checks.PaceForTest([]string{"example.test", "slow.example.test", "www.example.test", "mail.example.test"}, 0, 0)
	res, rows = bench(t, e, checks.BenchRequest{Resolvers: []engine.Profile{udp("Flaky", flaky.Addr)}, Rounds: 1})
	restore()
	if c := rows[0].Cached; c.Sent != 4 || c.Answered != 3 || c.Timeouts != 1 || c.TimeoutRate != 0.25 || c.Failures != 0 {
		t.Errorf("flaky cached: %+v", c)
	}
	if finding(res, checks.SevWarn, "Flaky did not answer 1 of 8 questions") == nil || !strings.HasPrefix(res.Findings[0].Title, "Flaky answers cached names in ") {
		t.Errorf("flaky findings: %+v", res.Findings)
	}

	// With nothing answering at all, the run says so.
	res, _ = bench(t, e, checks.BenchRequest{Resolvers: []engine.Profile{udp("Dead", testdns.Silent(t))}})
	if res.Findings[0].Severity != checks.SevError || res.Findings[0].Title != "No resolver answered the benchmark" {
		t.Errorf("all dead: %+v", res.Findings[0])
	}
}

func TestBenchOneAtATimeAndValidation(t *testing.T) {
	defer checks.PaceForTest([]string{"example.test"}, 0, 0)()
	srv := testdns.Start(t)
	srv.SetLatency(40 * time.Millisecond)
	e := engine.New(engine.Options{Timeout: time.Second})
	req := checks.BenchRequest{Resolvers: []engine.Profile{udp("One", srv.Addr)}, Rounds: 1}
	started, done := make(chan struct{}), make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		checks.Bench(context.Background(), e, req, func(engine.Query) { once.Do(func() { close(started) }) })
	}()
	<-started
	if _, err := checks.Bench(context.Background(), e, req, nil); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("a second benchmark at the same time: %v", err)
	}
	<-done
	if _, err := checks.Bench(context.Background(), e, req, nil); err != nil {
		t.Errorf("after the first finished: %v", err)
	}
	// Stopping a run ends it promptly with what it has.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	res, err := checks.Bench(ctx, e, checks.BenchRequest{Resolvers: req.Resolvers, Rounds: 5}, nil)
	if err != nil || !strings.Contains(checks.BenchRowsOf(res)[0].Problem, "stopped") {
		t.Errorf("stopped run: %v %+v", err, res)
	}

	before := len(srv.Seen())
	var tooMany []string
	for i := 0; i < 31; i++ {
		tooMany = append(tooMany, "h"+string(rune('a'+i%26))+strings.Repeat("x", i/26)+".example.test")
	}
	many := make([]engine.Profile, 25)
	for i := range many {
		many[i] = udp("R", srv.Addr)
	}
	for want, bad := range map[string]checks.BenchRequest{
		"at least one resolver":   {},
		"1 to 5 rounds":           {Resolvers: req.Resolvers, Rounds: 6},
		"is an IP address":        {Resolvers: req.Resolvers, Names: []string{"192.0.2.1"}},
		"not a valid hostname":    {Resolvers: req.Resolvers, Names: []string{"bad!name"}},
		"too many names":          {Resolvers: req.Resolvers, Names: tooMany},
		"too many resolvers (25)": {Resolvers: many},
		"authoritative servers":   {Resolvers: []engine.Profile{{Name: "Authoritative", Kind: engine.KindAuthoritative}}},
	} {
		if _, err := checks.Bench(context.Background(), e, bad, nil); err == nil || !strings.Contains(err.Error(), want) || checks.ValidateBench(bad) == nil {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
	if len(srv.Seen()) != before {
		t.Error("invalid requests sent queries")
	}
}

// The default run is the system resolver, the user's own resolvers and the
// public set over UDP, DNS over TLS and DNS over HTTPS.
func TestBenchDefaults(t *testing.T) {
	ids := func(ps []engine.Profile) string {
		var out []string
		for _, p := range ps {
			out = append(out, p.ID)
		}
		return strings.Join(out, " ")
	}
	const public = "google quad9 opendns google-dot google-doh quad9-dot quad9-doh opendns-dot opendns-doh"
	if got := ids(checks.BenchDefaults(engine.Builtins())); got != "system "+public {
		t.Errorf("built-ins: %s", got)
	}
	all := engine.Builtins()
	for i := range all {
		if all[i].ID == "home" {
			all[i].Addresses = []string{"192.168.1.1"}
		}
	}
	all = append(all, engine.Profile{ID: "office", Name: "Office", Kind: engine.KindServer, Transport: "dot", Addresses: []string{"10.0.0.53"}})
	if got := ids(checks.BenchDefaults(all)); got != "system home "+public+" office" {
		t.Errorf("with the user's own: %s", got)
	}
}
