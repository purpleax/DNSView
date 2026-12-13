package api

import (
	"errors"
	"net/http"

	"dnsview/store"
)

func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var change store.DomainChange
		if !readJSON(w, r, &change) {
			return
		}
		if err := s.store.ChangeDomain(change); err != nil {
			switch {
			case errors.Is(err, store.ErrInvalidDomain):
				writeError(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, store.ErrDuplicateDomain):
				writeError(w, http.StatusConflict, err.Error())
			case errors.Is(err, store.ErrNotFound):
				writeError(w, http.StatusNotFound, "this domain is no longer saved")
			default:
				writeError(w, http.StatusInternalServerError, "could not update saved domains")
			}
			return
		}
	}
	domains, err := s.store.Domains()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read saved domains")
		return
	}
	// Removing only the root leaves independent bookmarks. All views
	// should use the same relationships regardless of the active filters.
	saved := make(map[string]bool, len(domains))
	for _, d := range domains {
		saved[d.Name] = true
	}
	parents := map[string]string{}
	for _, d := range domains {
		if root := store.DomainRoot(d.Name); root != d.Name && saved[root] {
			parents[d.Name] = root
		}
	}
	response := map[string]any{"domains": domains, "parents": parents}
	if input := r.URL.Query().Get("prefill"); input != "" {
		// Leave invalid input editable in the form. Validate on submission.
		if name, err := store.DomainName(input); err == nil {
			response["canonical"] = name
		}
	}
	writeJSON(w, http.StatusOK, response)
}
