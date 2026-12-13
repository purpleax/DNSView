// Package api is the engine's local JSON API. It listens on 127.0.0.1 only,
// checks the Host and Origin headers and requires the per-launch token on
// every /api/ request, so a web page or another local app cannot drive it.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/static"
	"dnsview/store"
	"dnsview/watch"
)

// runTimeout bounds how long one lookup run may take in total.
const runTimeout = 60 * time.Second

// longRunTimeout bounds a bulk or benchmark run, which is paced on purpose.
const longRunTimeout = 10 * time.Minute

// Server is the local API server.
type Server struct {
	eng     *engine.Engine
	token   string
	port    int
	version string
	started time.Time
	runs    *runStore
	profs   *profileStore
	store   *store.Store
	watch   *watch.Runner

	// ext asks the third-party services; creds reads the credentials handed
	// over at launch, which the server never stores.
	ext   *external.Client
	creds func() external.Credentials
	// regional is the one regional propagation run, if any.
	regMu          sync.Mutex
	regional       *regionalJob
	regionalEvery  time.Duration
	regionalMaxAge time.Duration
}

// New returns a Server for the given engine. token is the per-launch secret
// and port the localhost port the server will be reached on; the port is
// needed to check the Host and Origin headers. db holds everything that is
// saved. The caller applies the saved settings to the engine before
// serving (see Configure); later edits are applied here.
func New(eng *engine.Engine, db *store.Store, token string, port int, version string) *Server {
	s := &Server{eng: eng, token: token, port: port, version: version, started: time.Now(), runs: newRunStore(),
		profs: newProfileStore(db), store: db}
	s.ext = external.New(external.Options{Log: eng.Log(), Version: version})
	s.creds = func() external.Credentials { return external.Credentials{} }
	s.regionalEvery, s.regionalMaxAge = checks.RegionalInterval, checks.RegionalMaxAge
	s.watch = &watch.Runner{Store: db, Engine: eng, Profiles: s.profs.all,
		Expiry: func(ctx context.Context, domain string) checks.WatchState {
			return checks.ExpiryWatch(ctx, s.ext, domain)
		}}
	return s
}

// RunWatch re-checks the watch list on its interval until ctx ends. The
// watch list runs only while the engine does.
func (s *Server) RunWatch(ctx context.Context) { s.watch.Run(ctx) }

// Configure puts saved settings into effect on an engine.
func Configure(eng *engine.Engine, set store.Settings) {
	eng.Configure(time.Duration(set.TimeoutMS)*time.Millisecond, set.Retries, set.Concurrency)
}

func (s *Server) apply(set store.Settings) { Configure(s.eng, set) }

// Listen opens the listener on 127.0.0.1 only. Port 0 picks a free port.
func Listen(port int) (net.Listener, error) {
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// Handler returns the HTTP handler with every check applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/lookup", s.handleLookup)
	mux.HandleFunc("GET /api/runs/{id}/events", s.handleEvents)
	mux.HandleFunc("GET /api/log", s.handleLog)
	mux.HandleFunc("POST /api/compare", s.handleCompare)
	mux.HandleFunc("POST /api/trace", s.handleTrace)
	mux.HandleFunc("POST /api/propagation", s.handlePropagation)
	mux.HandleFunc("GET /api/propagation", s.handlePropagationGet)
	mux.HandleFunc("POST /api/registration", s.handleRegistration)
	mux.HandleFunc("POST /api/subdomains", s.handleSubdomains)
	mux.HandleFunc("POST /api/vendors", s.handleVendors)
	mux.HandleFunc("POST /api/cutover", s.handleCutover)
	mux.HandleFunc("GET /api/services", s.handleServices)
	mux.HandleFunc("POST /api/snapshot", s.handleSnapshot)
	mux.HandleFunc("POST /api/web", s.handleWeb)
	mux.HandleFunc("POST /api/hosts", s.handleHosts)
	mux.HandleFunc("POST /api/report", s.handleReport)
	mux.HandleFunc("GET /api/reports", s.handleReportComparison)
	mux.HandleFunc("POST /api/security", s.handleSecurity)
	mux.HandleFunc("GET /api/provider", s.handleProviderGet)
	mux.HandleFunc("POST /api/provider", s.handleProvider)
	mux.HandleFunc("GET /world.svg", s.handleWorldMap)
	mux.HandleFunc("POST /api/dnssec", s.handleDNSSEC)
	mux.HandleFunc("POST /api/health", s.handleZoneHealth)
	mux.HandleFunc("POST /api/email", s.handleEmail)
	mux.HandleFunc("POST /api/edge", s.handleEdge)
	mux.HandleFunc("POST /api/bulk", s.handleBulk)
	mux.HandleFunc("POST /api/bench", s.handleBench)
	mux.HandleFunc("GET /api/runs/{id}/csv", s.handleCSV)
	mux.HandleFunc("GET /api/profiles", s.handleProfilesGet)
	mux.HandleFunc("POST /api/profiles", s.handleProfilesPost)
	mux.HandleFunc("GET /api/system", s.handleSystem)
	mux.HandleFunc("GET /api/settings", s.handleSettingsGet)
	mux.HandleFunc("POST /api/settings", s.handleSettingsPost)
	mux.HandleFunc("GET /api/history", s.handleHistoryGet)
	mux.HandleFunc("POST /api/history", s.handleHistoryPost)
	mux.HandleFunc("GET /api/infrastructure", s.handleInfrastructure)
	mux.HandleFunc("GET /api/dashboard", s.handleDashboard)
	mux.HandleFunc("GET /api/domains", s.handleDomains)
	mux.HandleFunc("POST /api/domains", s.handleDomains)
	mux.HandleFunc("GET /api/watch", s.handleWatchGet)
	mux.HandleFunc("POST /api/watch", s.handleWatchPost)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "no such endpoint")
	})
	return s.guard(mux)
}

// guard rejects requests that do not come from this app's own page.
func (s *Server) guard(next http.Handler) http.Handler {
	port := strconv.Itoa(s.port)
	hosts := map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true}
	origins := map[string]bool{"http://127.0.0.1:" + port: true, "http://localhost:" + port: true}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")

		// A foreign Host means the request was aimed at another name that
		// resolves here (DNS rebinding).
		if !hosts[r.Host] {
			writeError(w, http.StatusForbidden, "request rejected: unexpected Host header")
			return
		}
		// Browsers send Origin on cross-site requests; ours is the only one allowed.
		if o := r.Header.Get("Origin"); o != "" && !origins[o] {
			writeError(w, http.StatusForbidden, "request rejected: foreign Origin")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == r.Header.Get("Authorization") || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeError(w, http.StatusUnauthorized, "request rejected: missing or wrong token")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// handleIndex serves the embedded page. It carries no data and no token, so
// it needs none; everything it shows comes from /api/ calls.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	nb := make([]byte, 16)
	rand.Read(nb)
	nonce := base64.RawStdEncoding.EncodeToString(nb)
	page := bytes.ReplaceAll(static.Index, []byte("__NONCE__"), []byte(nonce))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; "+
			"connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Write(page)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  s.version,
		"uptime_s": int64(time.Since(s.started).Seconds()),
	})
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"entries": s.eng.Log().Entries()})
}

// lookupBody is the JSON accepted by /api/lookup: the engine's request plus
// the ID of a saved resolver profile.
type lookupBody struct {
	engine.LookupRequest
	ProfileID string `json:"profile"`
}

// handleLookup validates the request, starts the run and returns its ID at
// once. Results arrive on the run's event stream.
func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	var body lookupBody
	if !readJSON(w, r, &body) {
		return
	}
	req := body.LookupRequest
	if body.ProfileID != "" {
		p, ok := s.profs.get(body.ProfileID)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("there is no resolver with ID %q", body.ProfileID))
			return
		}
		req.Profile = &p
	}
	// Validate before starting so a bad request fails here with a 400
	// rather than inside the stream.
	if err := engine.ValidateLookup(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return s.eng.Lookup(ctx, req, emit)
	})
}

// start runs a feature in the background and answers with its run ID.
func (s *Server) start(w http.ResponseWriter, fn func(context.Context, func(engine.Query)) (*engine.Result, error)) {
	s.startFor(w, runTimeout, fn)
}

func (s *Server) startFor(w http.ResponseWriter, limit time.Duration, fn func(context.Context, func(engine.Query)) (*engine.Result, error)) {
	id, run := s.runs.create()
	go func() {
		defer run.finish()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		res, err := fn(ctx, func(q engine.Query) { run.publish("query", mustJSON(q)) })
		if err != nil {
			run.publish("error", mustJSON(map[string]string{"error": err.Error()}))
			return
		}
		run.setResult(res)
		run.publish("result", mustJSON(res))
		// Every run is kept in history. A run that cannot be saved is still
		// shown; the page just has no saved copy to export from.
		if id, err := s.store.AddHistory(res); err == nil {
			run.publish("saved", mustJSON(map[string]int64{"history_id": id}))
		} else {
			run.publish("saved", mustJSON(map[string]string{"error": "this run could not be saved to history: " + err.Error()}))
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"run_id": id})
}

// compareBody is the JSON accepted by /api/compare.
type compareBody struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Profiles are saved resolver IDs. Empty, with no Custom, means the default set.
	Profiles []string `json:"profiles"`
	// Custom are extra resolvers written on one line each, such as
	// "9.9.9.9" or "tls://dns.quad9.net".
	Custom []string `json:"custom"`
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request) {
	var body compareBody
	if !readJSON(w, r, &body) {
		return
	}
	if _, err := engine.ParseTarget(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Type != "" {
		if _, err := engine.ParseType(body.Type); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var profiles []engine.Profile
	for _, id := range body.Profiles {
		p, ok := s.profs.get(id)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("there is no resolver with ID %q", id))
			return
		}
		profiles = append(profiles, p)
	}
	for _, spec := range body.Custom {
		p, err := engine.ParseResolverSpec(spec)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		profiles = append(profiles, p)
	}
	if len(body.Profiles) == 0 && len(body.Custom) == 0 {
		profiles = s.profs.defaults()
	}
	req := checks.CompareRequest{Name: body.Name, Type: body.Type, Profiles: profiles}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Compare(ctx, s.eng, req, emit)
	})
}

// questionBody is the JSON accepted by /api/trace and /api/propagation.
type questionBody struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// readQuestion reads and validates a name and record type, so a bad request
// fails with a 400 before anything is sent.
func readQuestion(w http.ResponseWriter, r *http.Request) (questionBody, bool) {
	var body questionBody
	if !readJSON(w, r, &body) {
		return body, false
	}
	if _, err := engine.ParseTarget(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return body, false
	}
	if body.Type != "" {
		if _, err := engine.ParseType(body.Type); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return body, false
		}
	}
	return body, true
}

func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request) {
	body, ok := readQuestion(w, r)
	if !ok {
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Trace(ctx, s.eng, checks.TraceRequest{Name: body.Name, Type: body.Type}, emit)
	})
}

// handlePropagation serves the per-nameserver check and, with "regional"
// set, starts regional propagation. An "action" acts on the regional run.
func (s *Server) handlePropagation(w http.ResponseWriter, r *http.Request) {
	var body propagationBody
	if !readJSON(w, r, &body) {
		return
	}
	if body.Action != "" {
		s.regionalAction(w, body.Action, body.Started)
		return
	}
	if body.Regional {
		s.startRegional(w, body)
		return
	}
	if _, err := engine.ParseTarget(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Type != "" {
		if _, err := engine.ParseType(body.Type); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Propagation(ctx, s.eng, checks.PropagationRequest{Name: body.Name, Type: body.Type}, emit)
	})
}

func (s *Server) handleDNSSEC(w http.ResponseWriter, r *http.Request) {
	body, ok := readQuestion(w, r)
	if !ok {
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.DNSSEC(ctx, s.eng, checks.DNSSECRequest{Name: body.Name, Type: body.Type}, emit)
	})
}

// handleZoneHealth serves /api/health, the zone health check. (The engine's
// own status is GET /api/health.)
func (s *Server) handleZoneHealth(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if _, err := engine.ParseTarget(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Health(ctx, s.eng, checks.HealthRequest{Name: body.Name}, emit)
	})
}

func (s *Server) handleEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		// Selectors are DKIM selectors; empty means the common ones.
		Selectors []string `json:"selectors"`
		// Exact checks the name as entered and not its registered domain.
		Exact bool `json:"exact"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	req := checks.EmailRequest{Name: body.Name, Selectors: body.Selectors, Exact: body.Exact}
	if err := checks.ValidateEmail(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Email(ctx, s.eng, req, emit)
	})
}

func (s *Server) handleEdge(w http.ResponseWriter, r *http.Request) {
	var req checks.EdgeRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateEdge(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Edge(ctx, s.eng, req, emit)
	})
}

// profile finds a saved resolver by ID; the empty ID is no choice at all.
func (s *Server) profile(w http.ResponseWriter, id string) (*engine.Profile, bool) {
	if id == "" {
		return nil, true
	}
	p, ok := s.profs.get(id)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("there is no resolver with ID %q", id))
		return nil, false
	}
	return &p, true
}

func (s *Server) handleBulk(w http.ResponseWriter, r *http.Request) {
	var body struct {
		checks.BulkRequest
		ProfileID string `json:"profile"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	req := body.BulkRequest
	var ok bool
	if req.Profile, ok = s.profile(w, body.ProfileID); !ok {
		return
	}
	if err := checks.ValidateBulk(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.startFor(w, longRunTimeout, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Bulk(ctx, s.eng, req, emit)
	})
}

func (s *Server) handleBench(w http.ResponseWriter, r *http.Request) {
	var body struct {
		checks.BenchRequest
		// Profiles are saved resolver IDs and Custom are resolvers written
		// on one line. With neither, the default set is measured.
		Profiles []string `json:"profiles"`
		Custom   []string `json:"custom"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	req := body.BenchRequest
	for _, id := range body.Profiles {
		p, ok := s.profile(w, id)
		if !ok {
			return
		}
		req.Resolvers = append(req.Resolvers, *p)
	}
	for _, spec := range body.Custom {
		p, err := engine.ParseResolverSpec(spec)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Resolvers = append(req.Resolvers, p)
	}
	if len(body.Profiles) == 0 && len(body.Custom) == 0 {
		req.Resolvers = checks.BenchDefaults(s.profs.all())
	}
	// The benchmark size comes from Settings unless the request names one.
	if set, err := s.store.Settings(); err == nil {
		if req.Rounds == 0 {
			req.Rounds = set.BenchRounds
		}
		if req.Size == 0 {
			req.Size = set.BenchNames
		}
	}
	if err := checks.ValidateBench(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.startFor(w, longRunTimeout, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Bench(ctx, s.eng, req, emit)
	})
}

// handleCSV exports a finished bulk or benchmark run as CSV.
func (s *Server) handleCSV(w http.ResponseWriter, r *http.Request) {
	run := s.runs.get(r.PathValue("id"))
	if run == nil {
		writeError(w, http.StatusNotFound, "no such run; it may have expired")
		return
	}
	res := run.getResult()
	var data []byte
	switch {
	case res == nil:
		writeError(w, http.StatusConflict, "the run has not finished, or it failed")
		return
	case res.Feature == "bulk":
		data = checks.BulkCSV(res)
	case res.Feature == "bench":
		data = checks.BenchCSV(res)
	default:
		writeError(w, http.StatusBadRequest, "only bulk and benchmark runs export as CSV")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="dnsview-`+res.Feature+`.csv"`)
	w.Write(data)
}

func (s *Server) handleProfilesGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"profiles": s.profs.all()})
}

// handleProfilesPost replaces the profile list with the one sent. Built-in
// profiles cannot be removed or re-addressed, apart from Home.
func (s *Server) handleProfilesPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Profiles []engine.Profile `json:"profiles"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	list, err := s.profs.replace(body.Profiles)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": list})
}

// handleSystem returns the This Mac view. With ?name= it also says which
// resolver that name would use.
func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	info, err := s.eng.System(r.Context(), r.URL.Query().Get("name"))
	if err != nil {
		status := http.StatusInternalServerError
		if _, perr := engine.ParseTarget(r.URL.Query().Get("name")); perr != nil && r.URL.Query().Get("name") != "" {
			status = http.StatusBadRequest
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// handleEvents streams a run as server-sent events: one "query" event per
// finished query, then "result" with the whole result (or "error"), then "done".
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	run := s.runs.get(r.PathValue("id"))
	if run == nil {
		writeError(w, http.StatusNotFound, "no such run; it may have expired")
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming is not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	i := 0
	for {
		evs, done, changed := run.next(i)
		for _, ev := range evs {
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Name, ev.Data)
		}
		i += len(evs)
		if done {
			fmt.Fprint(w, "event: done\ndata: {}\n\n")
			fl.Flush()
			return
		}
		fl.Flush()
		select {
		case <-changed:
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
		case <-r.Context().Done():
			return
		}
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "request body is not valid JSON for this endpoint: "+err.Error())
		return false
	}
	return true
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"error":"could not encode result"}`)
	}
	return b
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func mustIndent(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte(`{"error":"could not encode result"}`)
	}
	return b
}
