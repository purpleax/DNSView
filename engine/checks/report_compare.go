package checks

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	"dnsview/engine"
)

type ReportComparison struct {
	Legacy  bool           `json:"legacy"`
	Entries []ReportChange `json:"entries"`
}

type ReportChange struct {
	Status  string          `json:"status"`
	Section string          `json:"section"`
	Subject string          `json:"subject"`
	Code    string          `json:"code"`
	Before  *engine.Finding `json:"before,omitempty"`
	After   *engine.Finding `json:"after,omitempty"`
	Reason  string          `json:"reason,omitempty"`
	Fields  []string        `json:"fields,omitempty"`
}

// Only infer identities where a structured field distinguishes the check.
// A translated or edited title must never affect a match.
var reportFields = map[string][][2]string{
	SecHosting:  {{"identified", "hosting.provider"}, {"final_name", "hosting.route"}, {"owners", "hosting.owners"}, {"samples", "hosting.networks"}, {"subnets", "hosting.locations"}},
	SecWeb:      {{"hops", "web.response"}, {"cert", "web.certificate"}, {"seen", "web.products"}, {"chain", "web.redirect"}},
	SecEmail:    {{"registered_domain", "email.scope"}, {"mx", "email.mx"}, {"lookups", "email.spf"}, {"term", "email.spf.term"}, {"selector", "email.dkim.selector"}, {"selectors", "email.dkim"}, {"looked_at", "email.dmarc"}, {"found_at", "email.dmarc"}, {"logo", "email.bimi"}},
	SecDNS:      {{"serials", "dns.serial"}, {"primary", "dns.soa"}, {"question", "dnssec.validation"}, {"target", "dns.target"}, {"only_in_parent", "dns.parent"}},
	SecRegistry: {{"registration", "registration.record"}, {"status", "registration.status"}, {"delegation", "registration.delegation"}},
	SecVendors:  {{"vendors", "vendors.services"}},
	SecEstate:   {{"rows", "estate.names"}, {"estate", "estate.providers"}},
}

func identifyFinding(f *engine.Finding, domain string) {
	ev := f.Evidence
	section, _ := ev["section"].(string)
	if section == SecOverview || section == SecAbout {
		return
	}
	if f.Code == "" {
		for _, pair := range reportFields[section] {
			if _, ok := ev[pair[0]]; ok {
				f.Code = pair[1]
				break
			}
		}
		if section == SecSecurity {
			var key string
			switch row := ev["security"].(type) {
			case SecurityRow:
				key = row.Key
			case map[string]any:
				key, _ = row["key"].(string)
			}
			if key != "" {
				f.Code = "security." + key
			}
		}
	}
	if f.Subject != "" {
		return
	}
	about, _ := ev["about"].(string)
	if about == "" {
		about = domain
	}
	f.Subject = bare(about)
	var keys []string
	switch f.Code {
	case "dns.target":
		keys = []string{"record", "target"}
	case "dns.alias":
		keys = []string{"name"}
	case "email.dkim.selector":
		keys = []string{"selector"}
	case "email.spf.term":
		keys = []string{"in_record_of", "term"}
	case "web.certificate", "web.products":
		keys = []string{"host"}
	}
	for _, key := range keys {
		if v, _ := ev[key].(string); v != "" && bare(v) != f.Subject {
			f.Subject += " · " + bare(v)
		}
	}
}

// CompareReports reads saved evidence only. Missing rows cannot prove recovery.
func CompareReports(a, b *engine.Result) ReportComparison {
	out := ReportComparison{Entries: []ReportChange{}}
	type key struct{ section, code, subject string }
	type pair [2][]*engine.Finding
	groups := map[key]*pair{}
	var order []key
	seen := map[string]bool{}
	gaps := map[string]bool{}
	uncertain := map[*engine.Finding]bool{}
	for i, r := range []*engine.Result{a, b} {
		// Older reports attached incomplete query counts only to the first
		// finding of each part. We cannot attribute every failed query.
		legacyGap := false
		for _, q := range r.Queries {
			if !q.UsableObservation() {
				legacyGap = true
				break
			}
		}
		for _, f := range r.Findings {
			sec, _ := f.Evidence["section"].(string)
			if sec == SecOverview || sec == SecAbout || f.Evidence["overview"] != nil || sec == SecRegistry && f.Evidence["raw"] != nil {
				continue
			}
			if f.Code == "" || f.Subject == "" {
				out.Legacy = true
				identifyFinding(&f, r.Target)
				if legacyGap && f.Coverage == nil && sec != SecWeb {
					// Preserve the original evidence. Do not infer a pass from this run.
					uncertain[&f] = true
				}
			}
			if sec == "" {
				sec = "Other"
			}
			if i == 0 {
				seen[sec] = true
				if f.Code == "" || uncertain[&f] || incompleteFinding(&f) {
					gaps[sec] = true
				}
			}
			k := key{sec, f.Code, f.Subject}
			if groups[k] == nil {
				groups[k] = &pair{}
				order = append(order, k)
			}
			groups[k][i] = append(groups[k][i], &f)
		}
	}
	for _, k := range order {
		p := groups[k]
		c := ReportChange{Section: k.section, Code: k.code, Subject: k.subject, Status: "unverified"}
		if k.code == "" || len(p[0]) > 1 || len(p[1]) > 1 {
			c.Reason = "The saved evidence does not uniquely identify this finding."
			for i, list := range p {
				for _, f := range list {
					if i == 0 {
						c.Before = f
					} else {
						c.Before = nil
						c.After = f
					}
					out.Entries = append(out.Entries, c)
				}
			}
			continue
		}
		if len(p[0]) > 0 {
			c.Before = p[0][0]
		}
		if len(p[1]) > 0 {
			c.After = p[1][0]
		}
		x, y := c.Before, c.After
		switch {
		case y == nil:
			c.Reason = "No matching later observation. The check may have been skipped or omitted."
		case incompleteFinding(y) || x != nil && incompleteFinding(x):
			c.Reason = "At least one check failed or has incomplete coverage."
		case x == nil && (!seen[k.section] || gaps[k.section]):
			c.Reason = "The earlier report has insufficient coverage for this section."
		case x == nil:
			c.Status = "added"
		case !reflect.DeepEqual(x.Evidence["owner_lookup"], y.Evidence["owner_lookup"]):
			c.Reason = "Network owner lookup settings differ."
		default:
			c.Fields = changedFields(x, y)
			switch {
			case (x.Severity == SevWarn || x.Severity == SevError) && y.Severity == SevOK:
				if uncertain[x] || uncertain[y] {
					c.Reason = "An older report has failed queries that cannot be attributed to a check. Recovery cannot be confirmed."
				} else {
					c.Status = "resolved"
				}
			case len(c.Fields) > 0:
				c.Status = "changed"
			default:
				c.Status = "unchanged"
			}
		}
		out.Entries = append(out.Entries, c)
	}
	return out
}

func incompleteFinding(f *engine.Finding) bool {
	if c := f.Coverage; c != nil && c.Answered < c.Requested {
		return true
	}
	for _, s := range []string{".failed", ".skipped", ".unavailable", ".incomplete", ".limit"} {
		if strings.HasSuffix(f.Code, s) {
			return true
		}
	}
	return incompleteEvidence(f.Evidence)
}

func incompleteEvidence(v any) bool {
	switch obj := v.(type) {
	case map[string]any:
		for k, x := range obj {
			switch k {
			case "state", "status":
				switch x {
				case "unknown", "partial", "skipped", "failed", "unavailable", "timeout", "error":
					return true
				}
			case "error", "why":
				if s, _ := x.(string); s != "" {
					return true
				}
			case "failed", "skipped", "partial":
				if x == true {
					return true
				}
			case "sources", "requests", "headers":
				continue
			default:
				if incompleteEvidence(x) {
					return true
				}
			}
		}
	case []any:
		for _, x := range obj {
			if incompleteEvidence(x) {
				return true
			}
		}
	case SecurityRow:
		return obj.State == "partial" || obj.State == "unknown"
	}
	return false
}

// Keep the original evidence for display. Compare only stable observations,
// retaining order where it describes a route or policy.
func stableValue(key string, v any) any {
	switch obj := v.(type) {
	case map[string]any:
		fields := map[string]any{}
		for k, x := range obj {
			switch k {
			case EvSources, "requests", "section", "about", "raw", "days_left", "rtt_ms", "connect_ms", "first_byte_ms", "tls_ms", "label", "tree_text", "samples", "headers", "status_text", "asked", "duration_ms":
				continue
			}
			fields[k] = stableValue(k, x)
		}
		return fields
	case []any:
		items := make([]any, 0, len(obj))
		for _, x := range obj {
			items = append(items, stableValue(key, x))
		}
		switch key {
		case "chain", "hops", "path", "tree", "alias":
			return items
		}
		// Sort encoded elements once. Retain duplicate records.
		values := make([]string, 0, len(items))
		for _, x := range items {
			data, _ := json.Marshal(x)
			values = append(values, string(data))
		}
		slices.Sort(values)
		return values
	}
	return v
}

func changedFields(a, b *engine.Finding) []string {
	var changed []string
	if a.Severity != b.Severity {
		changed = append(changed, "severity")
	}
	left := stableValue("", a.Evidence).(map[string]any)
	right := stableValue("", b.Evidence).(map[string]any)
	for k, x := range left {
		if y, ok := right[k]; !ok || !reflect.DeepEqual(x, y) {
			changed = append(changed, k)
		}
	}
	for k := range right {
		if _, ok := left[k]; !ok {
			changed = append(changed, k)
		}
	}
	slices.Sort(changed)
	return changed
}
