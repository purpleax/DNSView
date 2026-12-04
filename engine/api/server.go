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
	"time"

	"dnsview/engine"
	"dnsview/static"
)

// runTimeout bounds how long one lookup run may take in total.
const runTimeout = 60 * time.Second

// Server is the local API server.
type Server struct {
	eng     *engine.Engine
	token   string
	port    int
	version string
	started time.Time
	runs    *runStore
}

// New returns a Server for the given engine. token is the per-launch secret
// and port the localhost port the server will be reached on; the port is
// needed to check the Host and Origin headers.
func New(eng *engine.Engine, token string, port int, version string) *Server {
	return &Server{eng: eng, token: token, port: port, version: version, started: time.Now(), runs: newRunStore()}
}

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

// handleLookup validates the request, starts the run and returns its ID at
// once. Results arrive on the run's event stream.
func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	var req engine.LookupRequest
	if !readJSON(w, r, &req) {
		return
	}
	// Validate before starting so a bad request fails here with a 400
	// rather than inside the stream.
	if err := validateLookup(s.eng, req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	id, run := s.runs.create()
	go func() {
		defer run.finish()
		ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
		defer cancel()
		res, err := s.eng.Lookup(ctx, req, func(q engine.Query) {
			run.publish("query", mustJSON(q))
		})
		if err != nil {
			run.publish("error", mustJSON(map[string]string{"error": err.Error()}))
			return
		}
		run.publish("result", mustJSON(res))
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"run_id": id})
}

func validateLookup(eng *engine.Engine, req engine.LookupRequest) error {
	if _, err := engine.ParseTarget(req.Name); err != nil {
		return err
	}
	if _, err := engine.ParseTransport(req.Transport); err != nil {
		return err
	}
	for _, t := range req.Types {
		if _, err := engine.ParseType(t); err != nil {
			return err
		}
	}
	if req.Server != "" {
		if _, err := engine.ParseServer(req.Server); err != nil {
			return err
		}
	}
	return nil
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
