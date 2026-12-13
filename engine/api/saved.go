package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"dnsview/checks"
	"dnsview/store"
)

// features are the names a history entry can be filtered by.
var features = map[string]bool{
	"lookup": true, "compare": true, "trace": true, "propagation": true, "dnssec": true,
	"health": true, "email": true, "edge": true, "bulk": true, "bench": true,
	"subdomains": true, "registration": true, "provider": true, "regional": true,
	"vendors": true, "report": true, "security": true, "cutover": true, "snapshot": true, "web": true, "hosts": true,
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	set, err := s.store.Settings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot read the settings: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": set, "defaults": store.DefaultSettings(), "limits": store.SettingLimits(), "database": s.store.Path(),
	})
}

// handleSettingsPost saves every setting and puts it into effect.
func (s *Server) handleSettingsPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Settings *store.Settings `json:"settings"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Settings == nil {
		writeError(w, http.StatusBadRequest, "send the settings to save")
		return
	}
	if err := body.Settings.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SaveSettings(*body.Settings); err != nil {
		writeError(w, http.StatusInternalServerError, "cannot save the settings: "+err.Error())
		return
	}
	s.apply(*body.Settings)
	s.handleSettingsGet(w, r)
}

// handleHistoryGet lists saved runs, or with ?id= returns one: as JSON, or
// with &format=md, csv or json as a file to save.
func (s *Server) handleHistoryGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Has("id") {
		s.historyItem(w, q.Get("id"), q.Get("format"))
		return
	}
	hq := store.HistoryQuery{Text: q.Get("q"), Feature: q.Get("feature")}
	if raw := q.Get("host"); raw != "" {
		if hq.Feature != "snapshot" {
			writeError(w, http.StatusBadRequest, "the host filter requires feature=snapshot")
			return
		}
		host, err := checks.SnapshotTarget(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hq.ExactTarget = &host
	}
	if hq.Feature == "snapshot" && q.Get("baselines") == "1" {
		hq.SnapshotTypeCount = checks.SnapshotTypeCount
	}
	if len(hq.Text) > 253 {
		writeError(w, http.StatusBadRequest, "the search text is too long")
		return
	}
	if hq.Feature != "" && !features[hq.Feature] {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("there is no feature called %q", hq.Feature))
		return
	}
	for name, to := range map[string]*int64{"before": &hq.Before} {
		if v := q.Get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 {
				writeError(w, http.StatusBadRequest, name+" must be a run ID")
				return
			}
			*to = n
		}
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		hq.Limit = n
	}
	items, err := s.store.History(hq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot read the history: "+err.Error())
		return
	}
	total, _ := s.store.HistoryCount()
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) historyItem(w http.ResponseWriter, rawID, format string) {
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusBadRequest, "id must be a run ID")
		return
	}
	res, err := s.store.HistoryResult(id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "there is no saved run with that ID; history may have been cleared")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot read the saved run: "+err.Error())
		return
	}
	file := func(contentType, ext string, data []byte) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="dnsview-%s-%d.%s"`, res.Feature, id, ext))
		w.Write(data)
	}
	switch format {
	case "":
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "result": res})
	case "json":
		file("application/json", "json", append(mustIndent(res), '\n'))
	case "md":
		file("text/markdown; charset=utf-8", "md", checks.Markdown(res))
	case "csv":
		switch res.Feature {
		case "bulk":
			file("text/csv; charset=utf-8", "csv", checks.BulkCSV(res))
		case "bench":
			file("text/csv; charset=utf-8", "csv", checks.BenchCSV(res))
		default:
			writeError(w, http.StatusBadRequest, "only bulk and benchmark runs export as CSV")
		}
	default:
		writeError(w, http.StatusBadRequest, "format must be md, json or csv")
	}
}

// handleHistoryPost removes one saved run or all of them.
func (s *Server) handleHistoryPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string `json:"action"`
		ID     int64  `json:"id"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	switch body.Action {
	case "clear":
		n, err := s.store.ClearHistory()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot clear the history: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"removed": n})
	case "delete":
		err := s.store.DeleteHistory(body.ID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "there is no saved run with that ID")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot remove the saved run: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"removed": 1})
	default:
		writeError(w, http.StatusBadRequest, `action must be "clear" or "delete"`)
	}
}

// watchView is what GET /api/watch returns: the list, the change log and
// the counts the Watch tab badge and the Mac app's notifications go by.
func (s *Server) watchView(w http.ResponseWriter, extra map[string]any, pending bool) {
	entries, err := s.store.Watches()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot read the watch list: "+err.Error())
		return
	}
	var changes []store.Change
	if pending {
		changes, err = s.store.PendingChanges(200)
	} else {
		changes, err = s.store.Changes(0, 200)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot read the change log: "+err.Error())
		return
	}
	unseen, unnotified, _ := s.store.ChangeCounts()
	set, _ := s.store.Settings()
	out := map[string]any{
		"entries": entries, "changes": changes, "unseen": unseen, "unnotified": unnotified,
		"interval_min": set.WatchIntervalMin, "max_entries": store.MaxWatches,
	}
	for k, v := range extra {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleWatchGet(w http.ResponseWriter, r *http.Request) {
	s.watchView(w, nil, r.URL.Query().Get("pending") == "1")
}

// handleWatchPost changes the watch list or the change log. Every action
// answers with the list as it then stands.
func (s *Server) handleWatchPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string  `json:"action"`
		ID     int64   `json:"id"`
		IDs    []int64 `json:"ids"`
		Name   string  `json:"name"`
		Type   string  `json:"type"`
		Source string  `json:"source"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	fail := func(err error) bool {
		switch {
		case err == nil:
			return false
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "that name is no longer on the watch list")
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return true
	}
	var extra map[string]any
	switch body.Action {
	case "add":
		entry, err := s.watch.Add(body.Name, body.Type, body.Source)
		if fail(err) {
			return
		}
		extra = map[string]any{"added": entry.ID}
	case "remove":
		if fail(s.store.DeleteWatch(body.ID)) {
			return
		}
	case "pause", "resume":
		if fail(s.store.PauseWatch(body.ID, body.Action == "pause")) {
			return
		}
	case "check":
		_, change, err := s.watch.Check(r.Context(), body.ID)
		if fail(err) {
			return
		}
		extra = map[string]any{"checked": body.ID, "change": change}
	case "seen", "notified":
		if len(body.IDs) > 1000 {
			writeError(w, http.StatusBadRequest, "too many change IDs in one request")
			return
		}
		if fail(s.store.MarkChanges(body.Action, body.IDs)) {
			return
		}
	case "clear_changes":
		if fail(s.store.ClearChanges()) {
			return
		}
	default:
		writeError(w, http.StatusBadRequest, `action must be one of "add", "remove", "pause", "resume", "check", "seen", "notified" or "clear_changes"`)
		return
	}
	s.watchView(w, extra, false)
}
