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
	// Runs are newest first. Keep the normal discovery window, then
	// supplement it once per explicitly saved name outside that window.
	var baseline int64
	var children []string
	pending := map[string]bool{}
	window := 1
	if selected == 0 {
		domains, err := s.store.Domains()
		if err != nil {
			writeError(w, 500, "Could not read saved domains")
			return
		}
		for _, d := range domains {
			if d.Name != name && store.DomainRoot(d.Name) == name {
				children = append(children, d.Name)
				pending[d.Name] = true
			}
		}
		for i, run := range runs {
			if run.Feature == "report" && run.Target == name {
				window = i + 1
				baseline = run.ID
				break
			}
		}
		// A child check can be the newest run. Keep the root's own latest
		// check too when no Discovery report is available.
		if baseline == 0 && len(children) > 0 {
			pending[name] = true
		}
	}
	graph := checks.NewInfrastructure(name)
	found := false
	for i, item := range runs {
		extra := selected == 0 && i >= window
		if selected != 0 && selected != item.ID || extra && !pending[item.Target] {
			continue
		}
		delete(pending, item.Target)
		if r.Context().Err() != nil {
			return
		}
		result, err := s.store.HistoryResult(item.ID)
		if err != nil {
			writeError(w, 500, "Could not read saved evidence. Reload the map.")
			return
		}
		if extra && item.Target != name {
			graph.AddSavedHost(item.ID, item.Target, result)
		} else {
			graph.Add(item.ID, result)
		}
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
	missing := []string{}
	for _, child := range children {
		if _, ok := roots[child]; !ok {
			missing = append(missing, child)
		}
	}
	writeJSON(w, 200, map[string]any{"savedChildren": len(children), "missing": missing, "name": name, "runs": runs, "baseline": baseline, "roots": roots, "links": links})
}
