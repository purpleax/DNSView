package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"dnsview/engine"
)

// HistoryItem describes one saved run without its full result.
type HistoryItem struct {
	ID         int64     `json:"id"`
	Feature    string    `json:"feature"`
	Target     string    `json:"target"`
	Started    time.Time `json:"started"`
	DurationMS int64     `json:"duration_ms"`
	// Severity is the worst severity among the run's findings, or "" when
	// it has none.
	Severity string `json:"severity"`
	// Summary is the title of the run's first finding, or what was asked.
	Summary string `json:"summary"`
}

// HistoryQuery filters the history list.
type HistoryQuery struct {
	// Text is matched anywhere in the target, the names asked about and the
	// answers, ignoring case.
	Text    string
	Feature string
	// ExactTarget matches the canonical stored name. Nil means all targets.
	ExactTarget *string
	// SnapshotTypeCount filters the picker to snapshots with a usable read.
	SnapshotTypeCount int
	// Before, when set, returns only runs older than this ID, for paging.
	Before int64
	// Limit is the most runs to return; zero means 100.
	Limit int
}

// maxSearch bounds the searchable text kept for one run.
const maxSearch = 64 << 10

var severityRank = map[string]int{"": 0, "ok": 1, "info": 2, "warn": 3, "error": 4}

// searchText gathers what a run can be found by: its target, the questions
// asked and the record data that came back.
func searchText(res *engine.Result) string {
	var b strings.Builder
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] || b.Len()+len(s) > maxSearch {
			return
		}
		seen[s] = true
		b.WriteString(s)
		b.WriteByte('\n')
	}
	add(res.Target)
	for _, f := range res.Findings {
		add(f.Title)
	}
	for _, q := range res.Queries {
		add(q.Question)
	}
	for _, q := range res.Queries {
		add(q.Server)
		for _, r := range q.Answers {
			add(r.Data)
		}
	}
	return b.String()
}

// AddHistory saves a finished run and returns its ID.
func (s *Store) AddHistory(res *engine.Result) (int64, error) {
	if res == nil {
		return 0, errors.New("no result to save")
	}
	data, err := json.Marshal(res)
	if err != nil {
		return 0, err
	}
	item := HistoryItem{Summary: res.Target}
	for i, f := range res.Findings {
		if i == 0 {
			item.Summary = f.Title
		}
		if severityRank[f.Severity] > severityRank[item.Severity] {
			item.Severity = f.Severity
		}
	}
	if len(res.Findings) == 0 && len(res.Queries) > 0 {
		item.Summary = res.Queries[0].Question
		if n := len(res.Queries); n > 1 {
			item.Summary += " and " + plural(n-1, "other question", "other questions")
		}
	}
	r, err := s.db.Exec(`INSERT INTO history (feature, target, started, duration_ms, severity, summary, search, result)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		res.Feature, res.Target, res.Started.UnixMilli(), res.DurationMS, item.Severity, item.Summary, searchText(res), data)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// likePattern turns typed text into a LIKE pattern that matches it
// literally, anywhere.
func likePattern(text string) string {
	text = strings.ToLower(strings.TrimSpace(text))
	text = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text)
	return "%" + text + "%"
}

// History lists saved runs, newest first.
func (s *Store) History(q HistoryQuery) ([]HistoryItem, error) {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	where, args := []string{"1 = 1"}, []any{}
	if strings.TrimSpace(q.Text) != "" {
		where = append(where, `search LIKE ? ESCAPE '\'`)
		args = append(args, likePattern(q.Text))
	}
	if q.Feature != "" {
		where = append(where, "feature = ?")
		args = append(args, q.Feature)
	}
	if q.ExactTarget != nil {
		where = append(where, "target = ?")
		args = append(args, *q.ExactTarget)
	}
	if q.SnapshotTypeCount > 0 {
		// Use the latest read, not comparison severity. Older versions could
		// report success even when every question failed. Filter before LIMIT.
		where = append(where, `json_type(CAST(result AS TEXT), '$.findings[0].evidence.records') = 'array'
   AND COALESCE(json_array_length(CAST(result AS TEXT), '$.findings[0].evidence.unread'), 0) < ?`)
		args = append(args, q.SnapshotTypeCount)
	}
	if q.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, q.Before)
	}
	args = append(args, q.Limit)
	rows, err := s.db.Query(`SELECT id, feature, target, started, duration_ms, severity, summary FROM history
		WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HistoryItem{}
	for rows.Next() {
		var it HistoryItem
		var started int64
		if err := rows.Scan(&it.ID, &it.Feature, &it.Target, &started, &it.DurationMS, &it.Severity, &it.Summary); err != nil {
			return nil, err
		}
		it.Started = time.UnixMilli(started).UTC()
		out = append(out, it)
	}
	return out, rows.Err()
}

// HistoryCount returns how many runs are saved.
func (s *Store) HistoryCount() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM history").Scan(&n)
	return n, err
}

// HistoryResult returns one saved run in full.
func (s *Store) HistoryResult(id int64) (*engine.Result, error) {
	var data []byte
	err := s.db.QueryRow("SELECT result FROM history WHERE id = ?", id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var res engine.Result
	if err := json.Unmarshal(data, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// DeleteHistory removes one saved run.
func (s *Store) DeleteHistory(id int64) error {
	r, err := s.db.Exec("DELETE FROM history WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClearHistory removes every saved run and returns how many there were.
func (s *Store) ClearHistory() (int, error) {
	r, err := s.db.Exec("DELETE FROM history")
	if err != nil {
		return 0, err
	}
	n, _ := r.RowsAffected()
	// Hand the space back to the disk rather than keeping an empty file large.
	s.db.Exec("VACUUM")
	return int(n), nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
