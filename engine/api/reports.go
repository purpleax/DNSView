package api

import (
	"errors"
	"net/http"
	"strconv"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/store"
)

func (s *Server) handleReportComparison(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !q.Has("before") && !q.Has("after") {
		runs, err := s.store.ReportRuns(r.Context())
		if err != nil {
			writeError(w, 500, "Could not read saved reports")
			return
		}
		writeJSON(w, 200, map[string]any{"runs": runs})
		return
	}
	var pair [2]*engine.Result
	var ids [2]int64
	var names [2]string
	for i, key := range []string{"before", "after"} {
		id, err := strconv.ParseInt(q.Get(key), 10, 64)
		if err != nil || id < 1 {
			writeError(w, 400, "Choose two saved reports")
			return
		}
		result, err := s.store.HistoryResult(id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "A selected report is no longer available. Reload the list.")
			return
		}
		if err != nil {
			writeError(w, 500, "Could not read saved evidence")
			return
		}
		name, err := store.DomainName(result.Target)
		if err != nil || result.Feature != "report" {
			writeError(w, 400, "Choose saved Discovery reports")
			return
		}
		ids[i], names[i], pair[i] = id, name, result
	}
	if names[0] != names[1] {
		writeError(w, 400, "Choose reports for the same domain")
		return
	}
	a, b := pair[0].Started.UnixMilli(), pair[1].Started.UnixMilli()
	if a > b || a == b && ids[0] >= ids[1] {
		writeError(w, 400, "Choose two distinct reports in chronological order")
		return
	}
	writeJSON(w, 200, checks.CompareReports(pair[0], pair[1]))
}
