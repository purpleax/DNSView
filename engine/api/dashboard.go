package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/store"
)

// Keep full records, third-party replies and source lists in History. The
// dashboard only needs the facts and a pointer back to the saved evidence.
type dashboardObservation struct {
	ID         int64     `json:"id"`
	Feature    string    `json:"feature"`
	Started    time.Time `json:"started"`
	Headline   string    `json:"headline"`
	Detail     string    `json:"detail,omitempty"`
	Incomplete bool      `json:"incomplete"`
	Severity   string    `json:"severity,omitempty"`
}

func lookupSummary(o *dashboardObservation, qs []engine.Query) {
	read := 0
	var records []string
	for _, q := range qs {
		if !q.UsableObservation() {
			continue
		}
		read++
		if q.Rcode == "NXDOMAIN" {
			o.Headline = "Name does not exist"
			o.Severity = "warn"
		}
		for _, r := range q.Answers {
			if len(records) < 3 {
				records = append(records, r.Type+" "+r.Data)
			}
		}
	}
	o.Incomplete = o.Incomplete || read == 0 || read < len(qs)
	if len(qs) == 0 {
		o.Headline = "No DNS questions recorded"
	} else if len(qs) == 1 && o.Headline == "" {
		o.Headline = qs[0].Question + " · " + qs[0].Rcode
		if qs[0].Error != "" {
			o.Headline = qs[0].Question + " failed"
		}
	} else if o.Headline == "" {
		o.Headline = fmt.Sprintf("%d of %d DNS questions answered", read, len(qs))
	}
	o.Detail = strings.Join(records, " · ")
	if detail := []rune(o.Detail); len(detail) > 240 {
		o.Detail = string(detail[:240]) + "…"
	}
}

func certificateSummary(o *dashboardObservation, name string, fs []engine.Finding) {
	// Web checks may include several redirect hosts. Never substitute the
	// final destination's certificate for the one presented by this host.
	for _, f := range fs {
		host, _ := f.Evidence["host"].(string)
		cert, ok := f.Evidence["cert"].(map[string]any)
		if !ok {
			continue
		}
		if key, err := store.DomainName(host); err != nil || key != name {
			continue
		}
		o.Headline, o.Severity = f.Title, f.Severity
		o.Detail, _ = cert["issuer"].(string)
		expiry, _ := cert["not_after"].(string)
		if until, err := time.Parse(time.RFC3339, expiry); err != nil || until.IsZero() {
			o.Incomplete = true
		} else {
			date := until.UTC().Format("2 Jan 2006")
			if f.Severity == "error" {
				o.Detail = "Certificate expiry · " + date
			} else {
				o.Headline = "Certificate expiry · " + date
			}
		}
		return
	}
	o.Incomplete = true
	o.Headline = "No certificate recorded for " + name
}

func providerSummary(o *dashboardObservation, fs []engine.Finding) {
	for _, f := range fs {
		vendors, ok := f.Evidence["vendors"].([]any)
		if !ok {
			continue
		}
		var services []string
		seen := map[string]bool{}
		for _, v := range vendors {
			item, _ := v.(map[string]any)
			service, _ := item["service"].(string)
			if service != "" && !seen[service] {
				services = append(services, service)
				seen[service] = true
			}
		}
		o.Headline = f.Title
		o.Detail = strings.Join(services, ", ")
		if resDomain, ok := f.Evidence["domain"].(string); ok && o.Detail == "" {
			o.Detail = resDomain
		}
		o.Incomplete = o.Incomplete || f.Severity == "error" || f.Severity == "warn"
		return
	}
	o.Incomplete = true
}

func registrationSummary(o *dashboardObservation, fs []engine.Finding) {
	for _, f := range fs {
		reg, ok := f.Evidence["registration"].(map[string]any)
		if !ok {
			continue
		}
		domain, _ := reg["domain"].(string)
		registrar, _ := reg["registrar"].(string)
		expiry, _ := reg["expires"].(string)
		o.Detail = domain
		if registrar != "" {
			o.Detail += " · " + registrar
		}
		if until, err := time.Parse(time.RFC3339, expiry); err == nil && !until.IsZero() {
			o.Headline = "Registration expiry · " + until.UTC().Format("2 Jan 2006")
		} else {
			o.Headline = "No expiry date published"
			o.Incomplete = true
		}
		return
	}
	o.Incomplete = true
}

func observation(name, key string, id int64, res *engine.Result, fs []engine.Finding) dashboardObservation {
	o := dashboardObservation{ID: id, Feature: res.Feature, Started: res.Started, Incomplete: res.Started.IsZero()}
	if res.Feature == "lookup" {
		lookupSummary(&o, res.Queries)
		return o
	}
	// Report queries are pooled across sections. Only use evidence for
	// this section so an unrelated failure cannot invalidate every card.
	if res.Feature != "report" && key != "snapshot" {
		for _, q := range res.Queries {
			if !q.UsableObservation() {
				o.Incomplete = true
			}
		}
	}
	for _, f := range fs {
		if f.Coverage != nil && (f.Coverage.Requested <= 0 || f.Coverage.Answered < f.Coverage.Requested) ||
			f.Evidence["error"] != nil || strings.HasSuffix(f.Code, ".incomplete") ||
			(res.Feature == "report" && f.Evidence["about"] == nil) {
			o.Incomplete = true
		}
		if o.Headline == "" || dashboardRank[f.Severity] > dashboardRank[o.Severity] {
			o.Headline, o.Severity = f.Title, f.Severity
		}
	}
	switch key {
	case "certificate":
		certificateSummary(&o, name, fs)
	case "registration":
		registrationSummary(&o, fs)
	case "providers":
		if res.Feature != "report" && len(res.Queries) < 3 {
			o.Incomplete = true
		}
		providerSummary(&o, fs)
	case "snapshot":
		head := fs[0]
		o.Headline = head.Title
		if head.Coverage == nil || head.Code == "snapshot.comparison.partial" || head.Code == "snapshot.comparison.unavailable" {
			o.Incomplete = true
		}
		if o.Incomplete {
			o.Headline = "Incomplete snapshot comparison"
			if c := head.Coverage; c != nil {
				o.Detail = fmt.Sprintf("%d of %d record types compared", c.Answered, c.Requested)
			}
		}
	default:
		o.Detail = fmt.Sprintf("%d findings", len(fs))
		if len(fs) == 1 {
			o.Detail = "1 finding"
		}
		if len(fs) == 0 || res.Feature != "report" && len(res.Queries) == 0 {
			o.Incomplete = true
		}
		if len(fs) > 0 {
			if checked, ok := fs[0].Evidence["checked"].(string); ok {
				o.Detail += " · " + checked
			}
		}
	}
	if o.Headline == "" {
		o.Headline = "No usable result"
		o.Incomplete = true
	}
	return o
}

var dashboardRank = map[string]int{"ok": 1, "info": 2, "warn": 3, "error": 4}
var dashboardKeys = map[string]string{"lookup": "dns", "health": "dns", "email": "email", "vendors": "providers", "web": "certificate", "registration": "registration", "snapshot": "snapshot"}
var reportKeys = map[string]string{checks.SecDNS: "dns", checks.SecEmail: "email", checks.SecWeb: "certificate", checks.SecRegistry: "registration", checks.SecVendors: "providers"}

func reportCovered(sections map[string]dashboardObservation) bool {
	for _, key := range reportKeys {
		if _, ok := sections[key]; !ok {
			return false
		}
	}
	return true
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	name, err := store.DomainName(r.URL.Query().Get("name"))
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	registered, _ := external.Registrable(name)
	items, err := s.store.DomainRuns(r.Context(), name, registered)
	if err != nil {
		writeError(w, 500, "Could not load saved results")
		return
	}
	sections := map[string]dashboardObservation{}
	for _, item := range items {
		if sections["snapshot"].ID != 0 && reportCovered(sections) {
			break
		}
		key := dashboardKeys[item.Feature]
		if _, ok := sections[key]; ok {
			continue
		}
		if err := r.Context().Err(); err != nil {
			return
		}
		if item.Feature == "report" && reportCovered(sections) {
			continue
		}
		res, err := s.store.HistoryResult(item.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			writeError(w, 500, "Could not read saved evidence")
			return
		}
		if item.Feature == "report" {
			groups := map[string][]engine.Finding{}
			for _, f := range res.Findings {
				sec, _ := f.Evidence["section"].(string)
				if k := reportKeys[sec]; k != "" {
					groups[k] = append(groups[k], f)
				}
			}
			for k, fs := range groups {
				if _, found := sections[k]; !found {
					sections[k] = observation(name, k, item.ID, res, fs)
				}
			}
			continue
		}
		if key == "snapshot" && (len(res.Findings) == 0 || (res.Findings[0].Evidence["before_started"] == nil && !strings.HasPrefix(res.Findings[0].Code, "snapshot.comparison."))) {
			continue
		}
		sections[key] = observation(name, key, item.ID, res, res.Findings)
	}
	change, err := s.store.LatestDomainChange(name)
	if err != nil {
		writeError(w, 500, "Could not load watch events")
		return
	}
	writeJSON(w, 200, map[string]any{"name": name, "sections": sections, "watch": change})
}
