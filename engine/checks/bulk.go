package checks

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnsview/engine"
)

// Limits on a bulk run. SPEC.md (Privacy and security) says bulk runs are
// rate-limited; these are the numbers chosen for it.
const (
	// MaxBulkNames is how many names one run may hold.
	MaxBulkNames = 500
	// MaxBulkTypes is how many record types one run may ask for each name.
	MaxBulkTypes = 8
	// BulkRate is the most questions sent in one second.
	BulkRate = 20
)

// bulkInterval is the gap between questions. Tests shorten it.
var bulkInterval = time.Second / BulkRate

// TagBulk marks a bulk run's queries.
const TagBulk = "bulk"

// BulkRequest asks for the same record types at many names.
type BulkRequest struct {
	// Names are hostnames or IP addresses. Each entry may itself hold
	// several, one to a line. Blank lines and lines starting with # are
	// skipped.
	Names []string `json:"names"`
	// Types are record types by name or number. Empty means A.
	Types []string `json:"types"`
	// Server and Transport pick the resolver, as in a lookup.
	Server    string `json:"server"`
	Transport string `json:"transport"`
	// Profile, when set, is the resolver to use instead of Server.
	Profile *engine.Profile `json:"-"`
}

// BulkNames splits pasted text into names: one to a line, or separated by
// commas or spaces, without blanks, comments or repeats.
func BulkNames(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, block := range in {
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			for _, name := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }) {
				k := strings.ToLower(strings.TrimSuffix(name, "."))
				if k == "" {
					k = "."
				}
				if !seen[k] {
					seen[k] = true
					out = append(out, name)
				}
			}
		}
	}
	return out
}

func (req BulkRequest) lookup(name string) engine.LookupRequest {
	return engine.LookupRequest{Name: name, Types: req.Types, Server: req.Server, Transport: req.Transport, Profile: req.Profile}
}

// ValidateBulk checks every name and type without sending anything.
func ValidateBulk(req BulkRequest) error {
	names := BulkNames(req.Names)
	switch {
	case len(names) == 0:
		return fmt.Errorf("enter at least one hostname or IP address")
	case len(names) > MaxBulkNames:
		return fmt.Errorf("too many names (%d); the limit for one bulk run is %d", len(names), MaxBulkNames)
	case len(req.Types) > MaxBulkTypes:
		return fmt.Errorf("too many record types (%d); the limit for one bulk run is %d", len(req.Types), MaxBulkTypes)
	}
	for i, n := range names {
		if err := engine.ValidateLookup(req.lookup(n)); err != nil {
			return fmt.Errorf("name %d: %v", i+1, err)
		}
	}
	return nil
}

// BulkRow is one line of the results table: one name and record type.
type BulkRow struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Status is the response code, "NODATA" when the name exists without
	// records of this type, or "FAILED" when no answer came back.
	Status  string   `json:"status"`
	TTL     uint32   `json:"ttl"`
	Answers []string `json:"answers"`
	// Alias holds the names of any CNAME records on the way to the answer.
	Alias []string `json:"alias,omitempty"`
	Error string   `json:"error,omitempty"`
	RTTMS float64  `json:"rtt_ms"`
}

func bulkRow(name string, qtype uint16, q engine.Query) BulkRow {
	want := engine.TypeName(qtype)
	row := BulkRow{Name: name, Type: want, Status: q.Rcode, Answers: []string{}, RTTMS: q.RTTMS}
	if !q.OK() {
		row.Status, row.Error = "FAILED", q.Error
		return row
	}
	for _, rec := range q.Answers {
		switch {
		case rec.Type == want:
			if len(row.Answers) == 0 || rec.TTL < row.TTL {
				row.TTL = rec.TTL
			}
			row.Answers = append(row.Answers, rec.Data)
		case rec.Type == "CNAME":
			row.Alias = append(row.Alias, bare(rec.Data))
		}
	}
	if q.Rcode == "NOERROR" && len(row.Answers) == 0 {
		row.Status = "NODATA"
	}
	return row
}

// Bulk asks one resolver for the same record types at every name, no
// faster than BulkRate questions a second. emit, if not nil, is called as
// each response arrives.
func Bulk(ctx context.Context, e *engine.Engine, req BulkRequest, emit func(engine.Query)) (*engine.Result, error) {
	if err := ValidateBulk(req); err != nil {
		return nil, err
	}
	names := BulkNames(req.Names)

	type job struct {
		name  string
		fqdn  string
		qtype uint16
	}
	var jobs []job
	var upstreams []engine.Upstream
	var profile engine.Profile
	for i, n := range names {
		lr := req.lookup(n)
		if i == 0 {
			// Finding the resolver may itself need a lookup; do it once.
			_, _, ups, p, err := e.Plan(ctx, lr)
			if err != nil {
				return nil, err
			}
			upstreams, profile = ups, p
		}
		target, types, err := lr.Question()
		if err != nil {
			return nil, err
		}
		for _, t := range types {
			jobs = append(jobs, job{target.Input, target.Name, t})
		}
	}

	resolver := profile.Name
	if profile.Kind == engine.KindSystem {
		resolver = "System"
	}
	res := &engine.Result{Feature: "bulk", Target: plural(len(names), "name", "names"), Started: time.Now().UTC(),
		Findings: []engine.Finding{}, Queries: make([]engine.Query, len(jobs))}
	start := time.Now()
	rows := make([]BulkRow, len(jobs))
	done := make([]bool, len(jobs))

	var wg sync.WaitGroup
	var emitMu sync.Mutex
	tick := time.NewTicker(bulkInterval)
	defer tick.Stop()
send:
	for i, j := range jobs {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
				break send
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := e.ExchangeFirst(ctx, engine.Request{Name: j.fqdn, Type: j.qtype}, upstreams)
			q.Resolver = resolver
			q.Tags = []string{TagBulk}
			res.Queries[i], rows[i], done[i] = q, bulkRow(j.name, j.qtype, q), true
			if emit != nil {
				emitMu.Lock()
				emit(q)
				emitMu.Unlock()
			}
		}()
	}
	wg.Wait()
	for i, j := range jobs {
		if !done[i] {
			q := failedQuery(resolver, bare(j.fqdn)+" "+engine.TypeName(j.qtype), "the run was stopped before this question was sent", TagBulk)
			res.Queries[i], rows[i] = q, bulkRow(j.name, j.qtype, q)
		}
	}
	res.DurationMS = time.Since(start).Milliseconds()

	counts := map[string]int{}
	for _, r := range rows {
		switch r.Status {
		case "NOERROR", "NODATA", "NXDOMAIN", "FAILED":
			counts[r.Status]++
		default:
			counts["other"]++
		}
	}
	var parts []string
	for _, p := range []struct{ key, text string }{
		{"NOERROR", "%d answered with records"}, {"NODATA", "%d had no records of that type"},
		{"NXDOMAIN", "%d were for names that do not exist"}, {"other", "%d got an error code from the resolver"}, {"FAILED", "%d got no answer"},
	} {
		if counts[p.key] > 0 {
			parts = append(parts, fmt.Sprintf(p.text, counts[p.key]))
		}
	}
	types := map[string]bool{}
	var typeList []string
	for _, r := range rows {
		if !types[r.Type] {
			types[r.Type] = true
			typeList = append(typeList, r.Type)
		}
	}
	sev := SevOK
	switch {
	case counts["FAILED"] > 0 || counts["other"] > 0:
		sev = SevWarn
	case counts["NXDOMAIN"] > 0:
		sev = SevInfo
	}
	if counts["FAILED"] == len(rows) {
		sev = SevError
	}
	res.Findings = append(res.Findings, engine.Finding{
		Severity: sev,
		Title: fmt.Sprintf("%s for %s through %s", capital(plural(len(rows), "lookup", "lookups")),
			plural(len(names), "name", "names"), resolver),
		Explanation: fmt.Sprintf("Of the %s: %s. Questions were sent no faster than %d a second.",
			plural(len(rows), "question", "questions"), strings.Join(parts, ", "), BulkRate),
		Plain: bulkPlain(len(names), len(rows), counts),
		Evidence: map[string]any{"rows": rows, "types": typeList, "names": len(names), "resolver": resolver, "counts": counts,
			EvSources: bulkSources(res.Queries)},
	})
	return res, nil
}

// BulkRows returns the table held in a bulk result.
func BulkRows(res *engine.Result) []BulkRow {
	if res == nil || res.Feature != "bulk" || len(res.Findings) == 0 {
		return nil
	}
	switch rows := res.Findings[0].Evidence["rows"].(type) {
	case []BulkRow:
		return rows
	case []any: // after a trip through JSON
		var out []BulkRow
		for _, r := range rows {
			m, _ := r.(map[string]any)
			row := BulkRow{Answers: []string{}}
			row.Name, _ = m["name"].(string)
			row.Type, _ = m["type"].(string)
			row.Status, _ = m["status"].(string)
			row.Error, _ = m["error"].(string)
			if ttl, ok := m["ttl"].(float64); ok {
				row.TTL = uint32(ttl)
			}
			row.RTTMS, _ = m["rtt_ms"].(float64)
			for _, k := range []struct {
				key string
				to  *[]string
			}{{"answers", &row.Answers}, {"alias", &row.Alias}} {
				list, _ := m[k.key].([]any)
				for _, a := range list {
					if s, ok := a.(string); ok {
						*k.to = append(*k.to, s)
					}
				}
			}
			out = append(out, row)
		}
		return out
	}
	return nil
}

// CSVCell makes a value safe to open in a spreadsheet. A cell that starts
// with =, +, - or @ is run as a formula by Excel and others, and a DNS
// record can hold any text, so such a cell gets a leading apostrophe, which
// spreadsheets show as plain text. Control characters are dropped. Quoting
// of commas, quotes and line breaks is left to the CSV writer.
func CSVCell(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if t := strings.TrimLeft(s, " "); t != "" && strings.ContainsRune("=+-@", rune(t[0])) {
		return "'" + s
	}
	return s
}

func writeCSV(header []string, rows [][]string) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.UseCRLF = true
	w.Write(header)
	for _, r := range rows {
		for i := range r {
			r[i] = CSVCell(r[i])
		}
		w.Write(r)
	}
	w.Flush()
	return buf.Bytes()
}

// BulkCSV renders a bulk result as CSV: one line for each record, or one
// line for a name and type that has none.
func BulkCSV(res *engine.Result) []byte {
	var out [][]string
	for _, r := range BulkRows(res) {
		alias := strings.Join(r.Alias, " ")
		if len(r.Answers) == 0 {
			out = append(out, []string{r.Name, r.Type, r.Status, "", "", alias, r.Error})
			continue
		}
		for _, a := range r.Answers {
			out = append(out, []string{r.Name, r.Type, r.Status, strconv.FormatUint(uint64(r.TTL), 10), a, alias, ""})
		}
	}
	return writeCSV([]string{"name", "type", "status", "ttl", "data", "alias", "error"}, out)
}

// maxBulkSources bounds the sources listed under the bulk finding; the
// table and the list of every query sent hold the rest.
const maxBulkSources = 50

// bulkSources is each lookup as a source: its question, the resolver and
// the answer.
func bulkSources(qs []engine.Query) []engine.Source {
	out := []engine.Source{}
	for i, q := range qs {
		if i == maxBulkSources {
			out = append(out, srcNote("", fmt.Sprintf("%d more lookups", len(qs)-i), "the table above and the list of every query sent",
				"Left out here to keep the list short; each is shown in full in the table and under every query sent"))
			break
		}
		out = append(out, src(q))
	}
	return out
}

// bulkPlain sums a bulk run up for someone who does not work with DNS.
func bulkPlain(names, rows int, counts map[string]int) string {
	out := fmt.Sprintf("%s looked up for %s.", capital(plural(rows, "question was", "questions were")), plural(names, "name", "names"))
	missing, failed := counts["NXDOMAIN"], counts["FAILED"]+counts["other"]
	switch {
	case failed == rows:
		return out + " None of them got a reply; check that this Mac is online and try again."
	case failed > 0 && missing > 0:
		return out + fmt.Sprintf(" %d did not get a proper reply and %d asked about names that do not exist; the table shows which.", failed, missing)
	case failed > 0:
		return out + fmt.Sprintf(" %d did not get a proper reply; the table shows which, and they are worth trying again.", failed)
	case missing > 0:
		return out + fmt.Sprintf(" %d asked about names that do not exist; check those for spelling.", missing)
	}
	return out + " Every one got a reply."
}
