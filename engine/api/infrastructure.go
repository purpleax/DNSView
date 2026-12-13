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
	graph := checks.NewInfrastructure(name)
	found := false
	for _, item := range runs {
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
	writeJSON(w, 200, map[string]any{"name": name, "runs": runs, "roots": roots, "links": links})
}
