package api

import (
	"net/http"
	"strconv"

	"dnsview/checks"
	"dnsview/store"
)

func (s *Server) handleInfrastructure(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name, err := store.DomainName(q.Get("name"))
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	var selected int64
	if q.Has("id") {
		selected, err = strconv.ParseInt(q.Get("id"), 10, 64)
		if err != nil || selected < 1 {
			writeError(w, 400, "Choose a saved run")
			return
		}
	}
	runs, err := s.store.InfrastructureRuns(r.Context(), name)
	if err != nil {
		writeError(w, 500, "Could not read saved history")
		return
	}
	// Keep every run available in the picker, but never fill gaps from
	// before the latest report for the selected domain. Runs are newest first.
	observations := runs
	var baseline int64
	if selected == 0 && len(runs) > 0 {
		observations = runs[:1]
		for i, run := range runs {
			if run.Feature == "report" && run.Target == name {
				observations = runs[:i+1]
				baseline = run.ID
				break
			}
		}
	}
	graph := checks.NewInfrastructure(name)
	found := false
	for _, item := range observations {
		if selected != 0 && selected != item.ID {
			continue
		}
		if r.Context().Err() != nil {
			return
		}
		result, err := s.store.HistoryResult(item.ID)
		if err != nil {
			writeError(w, 500, "Could not read saved evidence. Reload the map.")
			return
		}
		graph.Add(item.ID, result)
		found = true
		if selected != 0 {
			break
		}
	}
	if selected != 0 && !found {
		writeError(w, 404, "This run is unavailable for the selected domain.")
		return
	}
	roots, links := graph.Graph()
	writeJSON(w, 200, map[string]any{"name": name, "runs": runs, "baseline": baseline, "roots": roots, "links": links})
}
