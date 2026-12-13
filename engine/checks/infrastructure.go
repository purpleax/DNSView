package checks

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"dnsview/engine"
)

// Dependency is an observed connection between DNS records. Provider
// is separately inferred from the target using the app's local rule lists.
type Dependency struct {
	From     string  `json:"from"`
	Type     string  `json:"type"`
	To       string  `json:"to,omitempty"`
	Priority *uint16 `json:"priority,omitempty"`
	Provider string  `json:"provider,omitempty"`
	Run      int64   `json:"run"`
}

type recordKey struct{ owner, typ string }
type observationSet struct {
	run   int64
	links map[string]Dependency
}

// Infrastructure combines whole record sets, never individual answers from
// different dates. Call Add in descending observation order.
type Infrastructure struct {
	domain string
	sets   map[recordKey]*observationSet
	roots  map[string]int64
}

func NewInfrastructure(domain string) *Infrastructure {
	return &Infrastructure{domain: domain, sets: map[recordKey]*observationSet{}, roots: map[string]int64{domain: 0}}
}

func infraName(s string) string {
	t, err := engine.ParseTarget(s)
	if err != nil || t.IsIP || t.Name == "." {
		return ""
	}
	return bare(t.Name)
}

func infraType(t string) bool {
	switch t {
	case "NS", "A", "AAAA", "CNAME", "MX":
		return true
	}
	return false
}

func (g *Infrastructure) root(name string, id int64) {
	if (name == g.domain || strings.HasSuffix(name, "."+g.domain)) && g.roots[name] == 0 {
		g.roots[name] = id
	}
}

func (g *Infrastructure) set(owner, typ string, id int64) *observationSet {
	k := recordKey{owner, typ}
	if existing := g.sets[k]; existing != nil {
		if existing.run == id {
			return existing
		}
		return nil
	}
	s := &observationSet{run: id, links: map[string]Dependency{}}
	g.sets[k] = s
	return s
}

func (g *Infrastructure) record(id int64, r engine.Record) {
	if !infraType(r.Type) || (r.Class != "" && r.Class != "IN") {
		return
	}
	owner := infraName(r.Name)
	if owner == "" {
		return
	}
	s := g.set(owner, r.Type, id)
	if s == nil {
		return
	}
	d := Dependency{From: owner, Type: r.Type, Run: id}
	data := strings.TrimSpace(r.Data)
	key := ""
	switch r.Type {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(data)
		if err != nil || ip.Zone() != "" || ip.Is4() != (r.Type == "A") {
			return
		}
		d.To = ip.String()
	case "MX":
		fields := strings.Fields(data)
		if len(fields) != 2 {
			return
		}
		n, err := strconv.ParseUint(fields[0], 10, 16)
		if err != nil {
			return
		}
		priority := uint16(n)
		d.Priority = &priority
		// Null MX explicitly declines mail. The empty set masks older
		// routes without creating a fictitious destination.
		if fields[1] == "." {
			return
		}
		d.To = infraName(fields[1])
		d.Provider = mailHost(d.To)
		key = strconv.Itoa(int(n)) + " "
	case "NS":
		d.To = infraName(data)
		d.Provider = dnsHostOf(d.To)
	case "CNAME":
		d.To = infraName(data)
		if svc := serviceByAlias(d.To); svc != nil {
			d.Provider = svc.Name
		}
	}
	if d.To == "" {
		return
	}
	// CNAME and direct records cannot coexist at an owner. Retain
	// conflicting responses within one observation, but do not resurrect
	// a previous destination when a name switches between the two.
	switch r.Type {
	case "CNAME":
		for _, typ := range []string{"A", "AAAA", "MX", "NS"} {
			g.set(owner, typ, id)
		}
	case "A", "AAAA", "MX", "NS":
		g.set(owner, "CNAME", id)
	}
	s.links[key+d.To] = d
}

// Add uses the actual owner of each answer. In particular, addresses after
// a CNAME belong to the terminal host. Keep matching NS referrals separate from negative replies.
func (g *Infrastructure) Add(id int64, res *engine.Result) {
	g.root(infraName(res.Target), id)
	for _, f := range res.Findings {
		if res.Feature != "subdomains" && (res.Feature != "report" || f.Evidence["section"] != SecEstate) {
			continue
		}
		rows, _ := f.Evidence["rows"].([]any)
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			name, _ := row["name"].(string)
			state, _ := row["state"].(string)
			if state != "" {
				g.root(infraName(name), id)
			}
		}
	}
	// Older snapshots can retain their captured records without query detail.
	if res.Feature == "snapshot" && len(res.Queries) == 0 && len(res.Findings) > 0 {
		rows, _ := res.Findings[0].Evidence["records"].([]any)
		for _, raw := range rows {
			r, _ := raw.(map[string]any)
			typ, _ := r["type"].(string)
			data, _ := r["data"].(string)
			g.record(id, engine.Record{Name: res.Target, Type: typ, Data: data})
		}
	}
	for _, q := range res.Queries {
		fields := strings.Fields(q.Question)
		if len(fields) != 2 {
			continue
		}
		owner, typ := infraName(fields[0]), fields[1]
		if owner == "" || strings.HasPrefix(owner, "dnsview-probe-") && (res.Feature == "health" || res.Feature == "report") {
			continue
		}
		// A referral is a step on the way to an answer, not a negative
		// answer for the requested owner.
		referral := false
		if len(q.Answers) == 0 && q.Rcode == "NOERROR" {
			for _, r := range q.Authority {
				if r.Type == "NS" {
					referral = true
					if q.UsableObservation() && infraName(r.Name) == g.domain {
						g.record(id, r)
					}
				}
			}
		}
		if infraType(typ) && !referral {
			// Failed and negative checks supersede older answers without
			// drawing a link to an error message.
			g.set(owner, typ, id)
			if !q.UsableObservation() {
				continue
			}
			if typ == "A" || typ == "AAAA" {
				g.set(owner, "CNAME", id)
			}
			if q.Rcode == "NXDOMAIN" && len(q.Answers) == 0 {
				for _, t := range []string{"A", "AAAA", "NS", "MX", "CNAME"} {
					g.set(owner, t, id)
				}
			}
		}
		if !q.UsableObservation() {
			continue
		}
		for _, r := range q.Answers {
			g.record(id, r)
			if r.Type == "CNAME" && q.Rcode == "NXDOMAIN" {
				if target := infraName(r.Data); target != "" {
					for _, t := range []string{"A", "AAAA", "CNAME"} {
						g.set(target, t, id)
					}
				}
			}
			if r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" {
				g.root(infraName(r.Name), id)
			}
		}
		for _, r := range q.Additional {
			if r.Type == "A" || r.Type == "AAAA" {
				g.record(id, r)
			}
		}
	}
}

// Graph includes only records reachable from the selected domain or one of
// its discovered names. A visited set bounds loops and shared targets.
func (g *Infrastructure) Graph() (map[string]int64, []Dependency) {
	queue := make([]string, 0, len(g.roots))
	for root := range g.roots {
		queue = append(queue, root)
	}
	sort.Strings(queue)
	seen := map[string]bool{}
	roots := map[string]int64{}
	links := []Dependency{}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, typ := range []string{"NS", "MX", "CNAME", "A", "AAAA"} {
			s := g.sets[recordKey{name, typ}]
			if s == nil {
				continue
			}
			for _, d := range s.links {
				if id, ok := g.roots[name]; ok {
					roots[name] = id
				}
				links = append(links, d)
				if typ != "A" && typ != "AAAA" {
					queue = append(queue, d.To)
				}
			}
		}
	}
	sort.Slice(links, func(i, j int) bool {
		a, b := links[i], links[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Priority != nil && b.Priority != nil && *a.Priority != *b.Priority {
			return *a.Priority < *b.Priority
		}
		return a.To < b.To
	})
	return roots, links
}

// AddSavedHost supplements the usual report window with one saved host.
// A standalone check can also contain a parent delegation or unrelated
// discoveries. Import only paths starting at the requested name, respecting
// newer sets (including negative results) already in the combined graph.
func (g *Infrastructure) AddSavedHost(id int64, name string, res *engine.Result) {
	source := NewInfrastructure(name)
	source.Add(id, res)
	g.root(name, id)
	queue := []string{name}
	seen := map[string]bool{}
	for len(queue) > 0 {
		owner := queue[0]
		queue = queue[1:]
		if seen[owner] {
			continue
		}
		seen[owner] = true
		for _, typ := range []string{"A", "AAAA", "CNAME", "NS", "MX"} {
			if owner != name && (typ == "NS" || typ == "MX") {
				continue
			}
			key := recordKey{owner, typ}
			set := source.sets[key]
			if set == nil {
				continue
			}
			if g.sets[key] == nil {
				g.sets[key] = set
			}
			for target, link := range set.links {
				if _, ok := g.sets[key].links[target]; ok && typ != "A" && typ != "AAAA" {
					queue = append(queue, link.To)
				}
			}
		}
	}
}
