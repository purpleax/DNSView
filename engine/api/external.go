package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/static"
	"dnsview/store"
)

// SetExternal replaces the client for third-party services. Tests point it
// at local stand-ins.
func (s *Server) SetExternal(c *external.Client) { s.ext = c }

// SetCredentials gives the server a way to read the credentials the Mac app
// handed over at launch. They stay in the caller's memory; the server asks
// each time one is needed and keeps no copy.
func (s *Server) SetCredentials(fn func() external.Credentials) { s.creds = fn }

// provider returns the configured DNS provider, or nil when no key is set.
func (s *Server) provider() external.Provider {
	c := s.creds()
	if !c.HasProvider() {
		return nil
	}
	return external.NewPorkbun(s.ext, c.Porkbun.APIKey, c.Porkbun.SecretKey)
}

// handleWorldMap serves the embedded map outline. Like the page it carries
// no data.
func (s *Server) handleWorldMap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Write(static.World)
}

func (s *Server) handleRegistration(w http.ResponseWriter, r *http.Request) {
	var req checks.RegistrationRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateRegistration(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Registration(ctx, s.eng, s.ext, req, emit)
	})
}

func (s *Server) handleSubdomains(w http.ResponseWriter, r *http.Request) {
	var req checks.SubdomainsRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateSubdomains(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.startFor(w, longRunTimeout, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Subdomains(ctx, s.eng, s.ext, req, emit)
	})
}

func (s *Server) handleVendors(w http.ResponseWriter, r *http.Request) {
	var req checks.VendorsRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateVendors(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Vendors(ctx, s.eng, req, emit)
	})
}

func (s *Server) handleCutover(w http.ResponseWriter, r *http.Request) {
	var req checks.CutoverRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateCutover(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Cutover(ctx, s.eng, req, emit)
	})
}

func (s *Server) handleWeb(w http.ResponseWriter, r *http.Request) {
	var req checks.WebRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateWeb(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Web(ctx, s.ext, req, emit)
	})
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	var req checks.HostsRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateHosts(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Hosts(ctx, s.ext, req, emit)
	})
}

// snapshotBody is the JSON accepted by /api/snapshot.
type snapshotBody struct {
	Name string `json:"name"`
	// Before is the history ID of an earlier snapshot to compare with.
	Before int64 `json:"before"`
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	var body snapshotBody
	if !readJSON(w, r, &body) {
		return
	}
	req := checks.SnapshotRequest{Name: body.Name}
	if body.Before != 0 {
		old, err := s.store.HistoryResult(body.Before)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "that snapshot is no longer saved; history may have been cleared")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot read the saved snapshot: "+err.Error())
			return
		}
		req.Before = old
		if req.Name == "" {
			req.Name = old.Target
		}
	}
	if err := checks.ValidateSnapshot(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.start(w, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Snapshot(ctx, s.eng, req, emit)
	})
}

// handleServices lists the CDNs and hosting services built into dnsview,
// for the provider picker. Nothing is looked up.
func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"services": checks.Services()})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	var req checks.ReportRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateReport(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.startFor(w, longRunTimeout, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Report(ctx, s.eng, s.ext, req, emit)
	})
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	var req checks.SecurityRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := checks.ValidateSecurity(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.startFor(w, longRunTimeout, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Security(ctx, s.eng, s.ext, req, emit)
	})
}

// handleProviderGet says whether a provider key is set, so the page can hide
// the Provider tab when there is none. It never returns the key.
func (s *Server) handleProviderGet(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"configured": false}
	if p := s.provider(); p != nil {
		out["configured"], out["provider"] = true, p.Name()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleProvider(w http.ResponseWriter, r *http.Request) {
	var req checks.ProviderRequest
	if !readJSON(w, r, &req) {
		return
	}
	p := s.provider()
	if p == nil {
		writeError(w, http.StatusConflict, "no provider is configured: add a Porkbun API key in the Mac app's settings")
		return
	}
	if err := checks.ValidateProvider(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.startFor(w, longRunTimeout, func(ctx context.Context, emit func(engine.Query)) (*engine.Result, error) {
		return checks.Provider(ctx, s.eng, p, req, emit)
	})
}

// Regional job states.
const (
	regionalRunning = "running" // a round is in progress
	regionalWaiting = "waiting" // between rounds
	regionalPaused  = "paused"  // Globalping's allowance is used up
	regionalDone    = "done"    // all replies agree, including a regional probe
	regionalStopped = "stopped"
	regionalExpired = "expired" // 24 hours passed
)

// regionalRound is one finished round, as the progress chart needs it.
type regionalRound struct {
	checks.RegionalRound
	// HistoryID is the saved copy of the round's result; zero if saving failed.
	HistoryID int64 `json:"history_id"`
}

// regionalJob is the one regional propagation run: a round now, then a
// re-check on a timer until all usable replies agree, including a probe,
// the run is stopped, or 24 hours pass. It lives in memory, so it ends when
// the engine does; its rounds are in history.
type regionalJob struct {
	mu      sync.Mutex
	req     checks.RegionalRequest
	started time.Time
	status  string
	message string
	rounds  []regionalRound
	latest  *engine.Result
	nextAt  time.Time
	// completedAt is set when the job reaches "done"; notified is set by the
	// Mac app once it has shown the notification.
	completedAt time.Time
	notified    bool
	cancel      context.CancelFunc
}

func (j *regionalJob) active() bool {
	return j.status == regionalRunning || j.status == regionalWaiting || j.status == regionalPaused
}

func stampOrNil(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

// view is the job as GET /api/propagation returns it.
func (j *regionalJob) view() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	rounds := make([]regionalRound, len(j.rounds))
	copy(rounds, j.rounds)
	// With no value typed in, show the one the last round read from the
	// zone's nameservers.
	expected, fromNS := j.req.Expected, false
	if strings.TrimSpace(j.req.MovedTo) != "" {
		// A cutover watch: the rounds say in words where the name should lead.
		if n := len(rounds); n > 0 {
			expected = rounds[n-1].Expected
		}
	} else if strings.TrimSpace(expected) == "" {
		fromNS = true
		if n := len(rounds); n > 0 {
			expected = rounds[n-1].Expected
		}
	}
	return map[string]any{
		"name": j.req.Name, "type": j.req.Type, "expected": expected, "from_nameservers": fromNS, "moved_to": j.req.MovedTo,
		"started": j.started.UTC(), "status": j.status, "active": j.active(), "message": j.message,
		"rounds": rounds, "latest": j.latest, "next_at": stampOrNil(j.nextAt),
		"completed_at": stampOrNil(j.completedAt), "notified": j.notified,
	}
}

// regionalRoundTimeout bounds one round: the Globalping wait plus the
// direct lookups.
const regionalRoundTimeout = 90 * time.Second

// propagationBody is the JSON accepted by /api/propagation: the per-
// nameserver check, the start of a regional run, or an action on the
// regional run.
type propagationBody struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Regional starts regional propagation; Expected is the new value.
	Regional bool   `json:"regional"`
	Expected string `json:"expected"`
	// MovedTo starts a cutover watch: a provider, hostname or network the
	// name should now lead to, in place of an exact value.
	MovedTo string `json:"moved_to"`
	// Action is "stop" or "notified", for the regional run.
	Action string `json:"action"`
	// Started identifies the run when acknowledging a notification.
	Started *time.Time `json:"started"`
}

func (s *Server) regionalView() map[string]any {
	s.regMu.Lock()
	job := s.regional
	s.regMu.Unlock()
	out := map[string]any{
		"job": nil, "interval_s": int(s.regionalEvery.Seconds()), "max_age_s": int(checks.RegionalMaxAge.Seconds()),
		"probes": checks.RegionalProbes, "token": s.creds().Globalping.Token != "",
	}
	if job != nil {
		out["job"] = job.view()
	}
	return out
}

// handlePropagationGet returns the regional run, if there is one.
func (s *Server) handlePropagationGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.regionalView())
}

// regionalAction stops the regional run or records that the Mac app has
// notified about its completion.
func (s *Server) regionalAction(w http.ResponseWriter, action string, started *time.Time) {
	s.regMu.Lock()
	job := s.regional
	switch action {
	case "stop":
		if job != nil {
			job.mu.Lock()
			wasActive := job.active()
			if wasActive {
				job.status, job.message, job.nextAt = regionalStopped, "Stopped.", time.Time{}
			}
			job.mu.Unlock()
			job.cancel()
			if !wasActive {
				// Stopping a finished run clears it from the tab.
				s.regional = nil
			}
		}
	case "notified":
		if job != nil {
			job.mu.Lock()
			if job.status == regionalDone && (started == nil || started.Equal(job.started)) {
				job.notified = true
			}
			job.mu.Unlock()
		}
	default:
		s.regMu.Unlock()
		writeError(w, http.StatusBadRequest, `action must be "stop" or "notified"`)
		return
	}
	s.regMu.Unlock()
	writeJSON(w, http.StatusOK, s.regionalView())
}

// startRegional begins a regional run. The first round streams like any
// other run; later rounds are read from GET /api/propagation.
func (s *Server) startRegional(w http.ResponseWriter, body propagationBody) {
	req := checks.RegionalRequest{Name: body.Name, Type: body.Type, Expected: body.Expected, MovedTo: body.MovedTo}
	if err := checks.ValidateRegional(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.regMu.Lock()
	if s.regional != nil {
		s.regional.mu.Lock()
		busy := s.regional.active()
		name := s.regional.req.Name
		s.regional.mu.Unlock()
		if busy {
			s.regMu.Unlock()
			writeError(w, http.StatusConflict, fmt.Sprintf("a regional run for %s is still going; one runs at a time, to stay inside Globalping's allowance. Stop it first", name))
			return
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &regionalJob{req: req, started: time.Now(), status: regionalRunning, cancel: cancel}
	job.req.Since = job.started
	s.regional = job
	s.regMu.Unlock()

	id, run := s.runs.create()
	go s.runRegional(ctx, job, run)
	writeJSON(w, http.StatusAccepted, map[string]string{"run_id": id})
}

// runRegional runs rounds until the job ends. first, when not nil, is the
// run the first round streams to.
func (s *Server) runRegional(ctx context.Context, job *regionalJob, first *run) {
	defer job.cancel()
	for n := 0; ; n++ {
		job.mu.Lock()
		if !job.active() {
			job.mu.Unlock()
			if first != nil {
				first.finish()
			}
			return
		}
		job.status, job.nextAt = regionalRunning, time.Time{}
		req := job.req
		req.Progress = make([]checks.RegionalRound, len(job.rounds))
		for i, r := range job.rounds {
			req.Progress[i] = r.RegionalRound
		}
		job.mu.Unlock()

		began := time.Now()
		rctx, cancel := context.WithTimeout(ctx, regionalRoundTimeout)
		var emit func(engine.Query)
		if first != nil {
			stream := first
			emit = func(q engine.Query) { stream.publish("query", mustJSON(q)) }
		}
		res, round, err := checks.Regional(rctx, s.eng, s.ext, req, s.creds().Globalping.Token, emit)
		cancel()

		var historyID int64
		if err == nil && ctx.Err() == nil {
			historyID, _ = s.store.AddHistory(res)
		}
		if first != nil {
			switch {
			case err != nil:
				first.publish("error", mustJSON(map[string]string{"error": err.Error()}))
			default:
				first.setResult(res)
				first.publish("result", mustJSON(res))
				if historyID > 0 {
					first.publish("saved", mustJSON(map[string]int64{"history_id": historyID}))
				}
			}
			first.finish()
			first = nil
		}

		job.mu.Lock()
		if !job.active() {
			// Stopped while the round was running.
			job.mu.Unlock()
			return
		}
		if err != nil {
			job.status, job.message = regionalStopped, "Stopped: "+err.Error()
			job.mu.Unlock()
			return
		}
		job.latest = res
		job.rounds = append(job.rounds, regionalRound{RegionalRound: *round, HistoryID: historyID})
		job.req.OldTTL = round.OldTTL
		next := began.Add(s.regionalEvery)
		switch {
		case round.Done:
			job.status, job.completedAt = regionalDone, time.Now()
			job.message = "Every vantage point that answered returns the expected value."
		case time.Since(job.started) >= s.regionalMaxAge:
			job.status = regionalExpired
			job.message = "Stopped after 24 hours. Regional propagation remains unconfirmed. Start again to keep checking."
		case round.Paused != nil:
			job.status = regionalPaused
			job.message = "Globalping's allowance is used up: " + round.PausedWhy
			if t := round.Paused.Add(5 * time.Second); t.After(next) {
				next = t
			}
		default:
			job.status, job.message = regionalWaiting, ""
		}
		if !job.active() {
			job.mu.Unlock()
			return
		}
		job.nextAt = next
		job.mu.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
	}
}
