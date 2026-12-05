package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// Benchmark size, from SPEC.md (Defaults and external services): 30 names,
// 3 rounds, cached and uncached.
const (
	BenchNames  = 30
	BenchRounds = 3
	// MaxBenchRounds and MaxBenchResolvers bound what one run may be asked
	// to do.
	MaxBenchRounds = 5
	// MinBenchNames is the fewest names a benchmark may be cut down to.
	MinBenchNames     = 5
	MaxBenchResolvers = 24
)

// Tags the benchmark puts on queries.
const (
	TagWarm     = "warm"     // primes the resolver's cache; not measured
	TagCached   = "cached"   // a name the resolver has just been asked for
	TagUncached = "uncached" // a name made up for this question
)

// PopularDomains are the built-in benchmark names. None of them is signed
// with DNSSEC (checked on 4 December 2026), which the uncached test relies
// on: a resolver may answer "no such name" under a signed zone from the
// zone's cached denial records (RFC 8198) without asking anyone, and it
// cannot do that for an unsigned one.
var PopularDomains = []string{
	"google.com", "youtube.com", "facebook.com", "amazon.com", "microsoft.com",
	"apple.com", "netflix.com", "wikipedia.org", "github.com", "bbc.co.uk",
	"yahoo.com", "bing.com", "linkedin.com", "instagram.com", "reddit.com",
	"x.com", "whatsapp.com", "zoom.us", "adobe.com", "dropbox.com",
	"spotify.com", "ebay.com", "imdb.com", "nytimes.com", "cnn.com",
	"theguardian.com", "stackoverflow.com", "twitch.tv", "tiktok.com", "pinterest.com",
}

// benchGap is the pause between two questions to one resolver, so a run is
// a steady trickle rather than a burst. Tests shorten it.
var benchGap = 20 * time.Millisecond

// benchRunning allows one benchmark at a time.
var benchRunning sync.Mutex

// BenchDefaultIDs are the built-in public resolvers a benchmark includes
// unless told otherwise: each provider over UDP, DNS over TLS and DNS over
// HTTPS.
var BenchDefaultIDs = []string{
	"google", "google-dot", "google-doh",
	"quad9", "quad9-dot", "quad9-doh",
	"opendns", "opendns-dot", "opendns-doh",
}

// BenchDefaults picks the resolvers of a default run from the saved
// profiles: the system resolver, every profile the user added or filled
// in, and the public set.
func BenchDefaults(all []engine.Profile) []engine.Profile {
	public := map[string]bool{}
	for _, id := range BenchDefaultIDs {
		public[id] = true
	}
	var out []engine.Profile
	for _, p := range all {
		switch {
		case p.Kind == engine.KindAuthoritative || !p.Usable():
		case p.Kind == engine.KindSystem, !p.Builtin, p.ID == "home", public[p.ID]:
			out = append(out, p)
		}
	}
	return out
}

// BenchRequest asks for a benchmark.
type BenchRequest struct {
	// Resolvers are the resolvers to measure.
	Resolvers []engine.Profile `json:"-"`
	// Names are the user's own names, measured alongside the popular ones.
	Names []string `json:"names"`
	// Rounds is how many times each name is asked in each test. Zero means
	// BenchRounds.
	Rounds int `json:"rounds"`
	// Size is how many names are measured in all. Zero means BenchNames;
	// the range is MinBenchNames to BenchNames.
	Size int `json:"size"`
}

type benchPlan struct {
	resolvers []engine.Profile
	names     []string // fully qualified
	own       int
	bases     []string
	rounds    int
}

// benchDomains is the list the names and the uncached test's parent
// domains are drawn from. Tests replace it.
var benchDomains = PopularDomains

func planBench(req BenchRequest) (*benchPlan, error) {
	p := &benchPlan{rounds: req.Rounds, bases: benchDomains}
	if p.rounds == 0 {
		p.rounds = BenchRounds
	}
	if p.rounds < 1 || p.rounds > MaxBenchRounds {
		return nil, fmt.Errorf("a benchmark runs 1 to %d rounds", MaxBenchRounds)
	}
	size := req.Size
	if size == 0 {
		size = BenchNames
	}
	if size < MinBenchNames || size > BenchNames {
		return nil, fmt.Errorf("a benchmark measures %d to %d names", MinBenchNames, BenchNames)
	}
	seen := map[string]bool{}
	for _, n := range BulkNames(req.Names) {
		t, err := engine.ParseTarget(n)
		if err != nil {
			return nil, err
		}
		if t.IsIP {
			return nil, fmt.Errorf("%s is an IP address; the benchmark looks up names", n)
		}
		if !seen[t.Name] {
			seen[t.Name] = true
			p.names = append(p.names, t.Name)
		}
	}
	if len(p.names) > size {
		return nil, fmt.Errorf("too many names of your own (%d); the benchmark uses %d names in all", len(p.names), size)
	}
	p.own = len(p.names)
	for _, d := range benchDomains {
		if len(p.names) == size {
			break
		}
		if n := canon(d); !seen[n] {
			seen[n] = true
			p.names = append(p.names, n)
		}
	}
	if len(req.Resolvers) == 0 {
		return nil, fmt.Errorf("choose at least one resolver to benchmark")
	}
	if len(req.Resolvers) > MaxBenchResolvers {
		return nil, fmt.Errorf("too many resolvers (%d); the limit for one benchmark is %d", len(req.Resolvers), MaxBenchResolvers)
	}
	for _, r := range req.Resolvers {
		if r.Kind == engine.KindAuthoritative {
			return nil, fmt.Errorf("the authoritative servers differ for every name, so they cannot be benchmarked as one resolver")
		}
		p.resolvers = append(p.resolvers, r)
	}
	return p, nil
}

// ValidateBench checks a request without sending anything.
func ValidateBench(req BenchRequest) error {
	_, err := planBench(req)
	return err
}

// BenchStats summarises one test against one resolver. Times are in
// milliseconds and cover the questions that were answered.
type BenchStats struct {
	Sent     int     `json:"sent"`
	Answered int     `json:"answered"`
	Median   float64 `json:"median_ms"`
	P95      float64 `json:"p95_ms"`
	Min      float64 `json:"min_ms"`
	Max      float64 `json:"max_ms"`
	// Timeouts and Failures count questions with no usable answer: no
	// response in time, and any other error or a SERVFAIL or REFUSED.
	Timeouts    int     `json:"timeouts"`
	Failures    int     `json:"failures"`
	TimeoutRate float64 `json:"timeout_rate"`
	FailureRate float64 `json:"failure_rate"`
}

// BenchRow is one resolver's line of the results table.
type BenchRow struct {
	Rank      int    `json:"rank"` // 1 is fastest; 0 when it could not be ranked
	ID        string `json:"id,omitempty"`
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Server    string `json:"server"`
	// FirstMS is the time of the first question, which for TCP and the
	// encrypted transports includes opening the connection.
	FirstMS  float64    `json:"first_ms"`
	Cached   BenchStats `json:"cached"`
	Uncached BenchStats `json:"uncached"`
	Problem  string     `json:"problem,omitempty"`
}

// percentile returns the value below which p (0 to 1) of the sorted
// samples fall, by the nearest-rank method.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	return sorted[i]
}

func median(sorted []float64) float64 {
	n := len(sorted)
	switch {
	case n == 0:
		return 0
	case n%2 == 1:
		return sorted[n/2]
	}
	return round1((sorted[n/2-1] + sorted[n/2]) / 2)
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

type sampler struct {
	times              []float64
	sent               int
	timeouts, failures int
}

func (s *sampler) add(q engine.Query) (ok bool) {
	s.sent++
	switch {
	case !q.OK() && strings.Contains(q.Error, "no response"):
		s.timeouts++
	case !q.OK(), q.Rcode != "NOERROR" && q.Rcode != "NXDOMAIN":
		s.failures++
	default:
		s.times = append(s.times, q.RTTMS)
		return true
	}
	return false
}

func (s *sampler) stats() BenchStats {
	sort.Float64s(s.times)
	st := BenchStats{Sent: s.sent, Answered: len(s.times), Timeouts: s.timeouts, Failures: s.failures,
		Median: median(s.times), P95: percentile(s.times, 0.95)}
	if len(s.times) > 0 {
		st.Min, st.Max = s.times[0], s.times[len(s.times)-1]
	}
	if s.sent > 0 {
		st.TimeoutRate = math.Round(float64(s.timeouts)/float64(s.sent)*1000) / 1000
		st.FailureRate = math.Round(float64(s.failures)/float64(s.sent)*1000) / 1000
	}
	return st
}

// randomLabel is a name nobody has asked for before, so no cache holds it.
func randomLabel() string {
	b := make([]byte, 8)
	rand.Read(b)
	return "dnsview-" + hex.EncodeToString(b)
}

// maxDead is how many questions in a row may go unanswered before a
// resolver is given up on, so a dead one does not hold the run for minutes.
const maxDead = 5

// benchOne measures one resolver: its questions go one at a time.
func benchOne(ctx context.Context, e *engine.Engine, plan *benchPlan, p engine.Profile, emit func(engine.Query), keep func(engine.Query)) BenchRow {
	row := BenchRow{ID: p.ID, Name: p.Name, Transport: p.Transport}
	if p.Kind == engine.KindSystem {
		row.Name, row.Transport = "System", "udp"
	}
	ups, err := e.Resolve(ctx, p)
	if err != nil {
		row.Problem = err.Error()
		return row
	}
	// One address is measured, the first, so the numbers describe one server.
	up := ups[0]
	row.Server, row.Transport = up.Display(), up.Transport
	session := e.NewSession()
	defer session.Close()

	dead := 0
	first := true
	ask := func(name, tag string, s *sampler) bool {
		if !first {
			select {
			case <-time.After(benchGap):
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			row.Problem = "the benchmark was stopped before it finished"
			return false
		}
		q := e.Exchange(ctx, engine.Request{Name: name, Type: dns.TypeA, Upstream: up, NoRetry: true, Session: session})
		q.Resolver = row.Name
		q.Tags = []string{tag}
		if first {
			row.FirstMS, first = q.RTTMS, false
		}
		if s == nil {
			s = &sampler{} // a warm-up question: judged the same way, not counted
		}
		ok := s.add(q)
		if ok {
			dead = 0
		} else {
			dead++
			keep(q)
		}
		// Progress only: the full text of thousands of answers is not kept.
		q.Raw, q.Answers, q.Authority, q.Additional = "", []engine.Record{}, []engine.Record{}, []engine.Record{}
		emit(q)
		if dead == maxDead {
			row.Problem = fmt.Sprintf("gave up after %d questions in a row went unanswered: %s", maxDead, q.Error)
			if q.OK() {
				row.Problem = fmt.Sprintf("gave up after %d questions in a row were answered %s", maxDead, q.Rcode)
			}
			return false
		}
		return true
	}

	var cached, uncached sampler
	finish := func() BenchRow {
		row.Cached, row.Uncached = cached.stats(), uncached.stats()
		return row
	}
	// Ask for every name once, unmeasured, so the cached test finds each in
	// the resolver's cache and the connection is already open.
	for _, n := range plan.names {
		if !ask(n, TagWarm, nil) {
			return finish()
		}
	}
	for round := 0; round < plan.rounds; round++ {
		for _, n := range plan.names {
			if !ask(n, TagCached, &cached) {
				return finish()
			}
		}
	}
	for round := 0; round < plan.rounds; round++ {
		for i := range plan.names {
			base := plan.bases[i%len(plan.bases)]
			if !ask(randomLabel()+"."+canon(base), TagUncached, &uncached) {
				return finish()
			}
		}
	}
	return finish()
}

// maxKept is how many failed queries a benchmark result carries.
const maxKept = 100

// Bench measures how quickly each resolver answers names it has cached and
// names it cannot have cached, and ranks them. Resolvers are measured side
// by side; each gets one question at a time. emit, if not nil, is called
// for every question as progress, without the answer's records.
func Bench(ctx context.Context, e *engine.Engine, req BenchRequest, emit func(engine.Query)) (*engine.Result, error) {
	plan, err := planBench(req)
	if err != nil {
		return nil, err
	}
	if !benchRunning.TryLock() {
		return nil, fmt.Errorf("a benchmark is already running; wait for it to finish")
	}
	defer benchRunning.Unlock()

	res := &engine.Result{Feature: "bench", Target: plural(len(plan.resolvers), "resolver", "resolvers"),
		Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()
	var mu sync.Mutex
	send := func(q engine.Query) {
		if emit != nil {
			mu.Lock()
			emit(q)
			mu.Unlock()
		}
	}
	keep := func(q engine.Query) {
		mu.Lock()
		if len(res.Queries) < maxKept {
			res.Queries = append(res.Queries, q)
		}
		mu.Unlock()
	}

	rows := make([]BenchRow, len(plan.resolvers))
	var wg sync.WaitGroup
	for i, p := range plan.resolvers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows[i] = benchOne(ctx, e, plan, p, send, keep)
		}()
	}
	wg.Wait()
	res.DurationMS = time.Since(start).Milliseconds()

	// Rank by the cached median, the time most lookups take, then by the
	// uncached one. A resolver that answered nothing is not ranked.
	sort.SliceStable(rows, func(a, b int) bool {
		ra, rb := rows[a], rows[b]
		oka, okb := ra.Cached.Answered > 0, rb.Cached.Answered > 0
		switch {
		case oka != okb:
			return oka
		case ra.Cached.Median != rb.Cached.Median:
			return ra.Cached.Median < rb.Cached.Median
		}
		return ra.Uncached.Median < rb.Uncached.Median
	})
	ranked := 0
	for i := range rows {
		if rows[i].Cached.Answered > 0 {
			ranked++
			rows[i].Rank = ranked
		}
	}

	names := make([]string, len(plan.names))
	for i, n := range plan.names {
		names[i] = bare(n)
	}
	ev := map[string]any{
		"resolvers": rows, "names": names, "own_names": plan.own, "rounds": plan.rounds,
		"uncached_under": plan.bases,
		"questions_each": len(plan.names) * (1 + 2*plan.rounds),
	}
	label := func(r BenchRow) string {
		if r.Transport == "" || r.Transport == "udp" || strings.Contains(r.Name, "(") {
			return r.Name
		}
		return fmt.Sprintf("%s (%s)", r.Name, engine.TransportLabel(r.Transport))
	}
	ms := func(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) + " ms" }
	// The numbers are measurements made here and not records anyone
	// publishes, so each source is one resolver's own tally.
	measured := func(r BenchRow) engine.Source {
		stat := func(what string, st BenchStats) string {
			if st.Sent == 0 {
				return what + ": no questions sent"
			}
			return fmt.Sprintf("%s: %d sent, %d answered, %d timed out, %d failed; median %s, 95th percentile %s, fastest %s, slowest %s",
				what, st.Sent, st.Answered, st.Timeouts, st.Failures, ms(st.Median), ms(st.P95), ms(st.Min), ms(st.Max))
		}
		lines := []string{"First question (includes opening any connection): " + ms(r.FirstMS), stat("Cached names", r.Cached), stat("Uncached names", r.Uncached)}
		if r.Problem != "" {
			lines = append(lines, "Stopped early: "+r.Problem)
		}
		t := r.Transport
		if t == "" {
			t = "udp"
		}
		return srcNote(label(r), fmt.Sprintf("%s (A records), each asked %s cached and %s uncached under a made-up label", plural(len(plan.names), "name", "names"),
			plural(plan.rounds, "time", "times"), plural(plan.rounds, "time", "times")),
			strings.TrimSpace(r.Server+" ("+t+"), timed by this Mac"), lines...)
	}
	all := make([]engine.Source, 0, len(rows))
	for _, r := range rows {
		all = append(all, measured(r))
	}
	ev[EvSources] = all
	const how = "Cached: each name is asked once to put it in the resolver's cache, then timed. Uncached: every question is for a made-up name under a well-known unsigned domain, so the resolver has to go and ask. Each resolver gets one question at a time."
	if ranked == 0 {
		res.Findings = append(res.Findings, engine.Finding{Severity: SevError, Title: "No resolver answered the benchmark",
			Explanation: "Every resolver failed before any question was answered. Check that this Mac is online.",
			Plain:       "None of the DNS services tested gave a reply, so no speeds could be measured. Check that this Mac is online and try again.", Evidence: ev})
	} else {
		best := rows[0]
		title := fmt.Sprintf("%s is the fastest of %s", label(best), plural(len(rows), "resolver", "resolvers"))
		if len(rows) == 1 {
			title = fmt.Sprintf("%s answers cached names in %s", label(best), ms(best.Cached.Median))
		}
		plain := fmt.Sprintf("The fastest of the %d DNS services tested was %s, which typically replies in %s for names it already knows and %s for names it has to look up.", len(rows), label(best), ms(best.Cached.Median), ms(best.Uncached.Median))
		if len(rows) == 1 {
			plain = fmt.Sprintf("%s typically replies in %s for names it already knows and %s for names it has to look up. It was the only DNS service tested.", label(best), ms(best.Cached.Median), ms(best.Uncached.Median))
		}
		res.Findings = append(res.Findings, engine.Finding{Severity: SevInfo, Title: title, Plain: plain,
			Explanation: fmt.Sprintf("Its median is %s for cached names (95th percentile %s) and %s for uncached ones (95th percentile %s). Resolvers are ranked by cached median, then uncached. %s",
				ms(best.Cached.Median), ms(best.Cached.P95), ms(best.Uncached.Median), ms(best.Uncached.P95), how),
			Evidence: ev})
	}
	for _, r := range rows {
		one := map[string]any{"resolver": r, EvSources: []engine.Source{measured(r)}}
		lost := r.Cached.Timeouts + r.Cached.Failures + r.Uncached.Timeouts + r.Uncached.Failures
		sent := r.Cached.Sent + r.Uncached.Sent
		switch {
		case r.Problem != "":
			res.Findings = append(res.Findings, engine.Finding{Severity: SevWarn,
				Title:       fmt.Sprintf("%s could not be measured fully", label(r)),
				Explanation: capital(r.Problem) + ".",
				Plain:       fmt.Sprintf("%s could not be tested properly, so its speed is not a fair comparison. Check its address in Settings and that it can be reached from this network.", label(r)), Evidence: one})
		case sent > 0 && float64(lost)/float64(sent) >= 0.02:
			res.Findings = append(res.Findings, engine.Finding{Severity: SevWarn,
				Title: fmt.Sprintf("%s did not answer %d of %d questions", label(r), lost, sent),
				Explanation: fmt.Sprintf("%d timed out and %d failed in another way. Its times above cover only the questions it answered, so it is less reliable than its rank suggests.",
					r.Cached.Timeouts+r.Uncached.Timeouts, r.Cached.Failures+r.Uncached.Failures),
				Plain:    fmt.Sprintf("%s failed to reply to %d of the %d questions it was sent, so it is less dependable than its speed suggests.", label(r), lost, sent),
				Evidence: one})
		}
	}
	return res, nil
}

// BenchRowsOf returns the table held in a benchmark result, whether fresh
// or read back from history.
func BenchRowsOf(res *engine.Result) []BenchRow {
	if res == nil || res.Feature != "bench" || len(res.Findings) == 0 {
		return nil
	}
	switch rows := res.Findings[0].Evidence["resolvers"].(type) {
	case []BenchRow:
		return rows
	case []any: // after a trip through JSON
		var out []BenchRow
		if data, err := json.Marshal(rows); err == nil {
			json.Unmarshal(data, &out)
		}
		return out
	}
	return nil
}

// BenchCSV renders a benchmark result as CSV, one line for each resolver.
func BenchCSV(res *engine.Result) []byte {
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	var out [][]string
	for _, r := range BenchRowsOf(res) {
		rank := ""
		if r.Rank > 0 {
			rank = strconv.Itoa(r.Rank)
		}
		out = append(out, []string{rank, r.Name, r.Transport, r.Server, f(r.FirstMS),
			f(r.Cached.Median), f(r.Cached.P95), f(r.Cached.TimeoutRate), f(r.Cached.FailureRate),
			f(r.Uncached.Median), f(r.Uncached.P95), f(r.Uncached.TimeoutRate), f(r.Uncached.FailureRate), r.Problem})
	}
	return writeCSV([]string{"rank", "resolver", "transport", "server", "first_ms",
		"cached_median_ms", "cached_p95_ms", "cached_timeout_rate", "cached_failure_rate",
		"uncached_median_ms", "uncached_p95_ms", "uncached_timeout_rate", "uncached_failure_rate", "problem"}, out)
}
