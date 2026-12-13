package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxWatches bounds the watch list, so the interval checks stay a trickle.
const MaxWatches = 200

// Watch is one saved name that is re-checked on an interval.
type Watch struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	// Source is where the name is asked: "system", "authoritative" or the
	// ID of a saved resolver profile.
	Source  string    `json:"source"`
	Paused  bool      `json:"paused"`
	Created time.Time `json:"created"`
	// LastChecked and LastChanged are zero until the first check and the
	// first change.
	LastChecked time.Time `json:"last_checked"`
	LastChanged time.Time `json:"last_changed"`
	// Status is the outcome of the latest answer that counted: a response
	// code or "NODATA". Empty before the first.
	Status string `json:"status"`
	// Error is set when the latest check got no usable answer. The status
	// and values then still show the last answer that did arrive.
	Error  string   `json:"error"`
	Values []string `json:"values"`
	// HasState reports that Status and Values hold an answer to compare the
	// next one against.
	HasState bool `json:"has_state"`
}

// Change is one entry of the change log: what a watched name answered
// before and after.
type Change struct {
	ID           int64     `json:"id"`
	WatchID      int64     `json:"watch_id"`
	At           time.Time `json:"at"`
	Name         string    `json:"name"`
	Type         string    `json:"type"`
	Source       string    `json:"source"`
	BeforeStatus string    `json:"before_status"`
	Before       []string  `json:"before"`
	AfterStatus  string    `json:"after_status"`
	After        []string  `json:"after"`
	// Seen is set once the change has been looked at in the Watch tab.
	Seen bool `json:"seen"`
	// Notified is set once the Mac app has shown a notification for it.
	Notified bool `json:"notified"`
}

// State is what one check of a watched name found.
type State struct {
	Status string
	Values []string
	// Error, when set, means no usable answer arrived; Status and Values
	// are then ignored and nothing is compared.
	Error string
}

func stamp(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func unstamp(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func list(js string) []string {
	out := []string{}
	json.Unmarshal([]byte(js), &out)
	if out == nil {
		out = []string{}
	}
	return out
}

func unlist(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

const watchCols = `id, name, type, source, paused, created, last_checked, last_changed, status, error, "values", has_state`

func scanWatch(row interface{ Scan(...any) error }) (Watch, error) {
	var w Watch
	var created, checked, changed int64
	var values string
	err := row.Scan(&w.ID, &w.Name, &w.Type, &w.Source, &w.Paused, &created, &checked, &changed, &w.Status, &w.Error, &values, &w.HasState)
	w.Created, w.LastChecked, w.LastChanged, w.Values = unstamp(created), unstamp(checked), unstamp(changed), list(values)
	return w, err
}

// AddWatch saves a name to the watch list. The caller validates the name,
// type and source first.
func (s *Store) AddWatch(name, typ, source string) (Watch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM watch").Scan(&n); err != nil {
		return Watch{}, err
	}
	if n >= MaxWatches {
		return Watch{}, fmt.Errorf("the watch list is full (%d names); remove one first", MaxWatches)
	}
	r, err := s.db.Exec("INSERT INTO watch (name, type, source, created) VALUES (?, ?, ?, ?)", name, typ, source, time.Now().UnixMilli())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return Watch{}, fmt.Errorf("%s %s is already on the watch list for that resolver", name, typ)
		}
		return Watch{}, err
	}
	id, _ := r.LastInsertId()
	return s.Watch(id)
}

// Watch returns one entry of the watch list.
func (s *Store) Watch(id int64) (Watch, error) {
	w, err := scanWatch(s.db.QueryRow("SELECT "+watchCols+" FROM watch WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

// Watches returns the watch list, oldest first.
func (s *Store) Watches() ([]Watch, error) {
	rows, err := s.db.Query("SELECT " + watchCols + " FROM watch ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Watch{}
	for rows.Next() {
		w, err := scanWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// DeleteWatch removes a name from the watch list. Its change log stays.
func (s *Store) DeleteWatch(id int64) error {
	return s.affectOne("DELETE FROM watch WHERE id = ?", id)
}

// PauseWatch stops or resumes the interval checks of one name.
func (s *Store) PauseWatch(id int64, paused bool) error {
	return s.affectOne("UPDATE watch SET paused = ? WHERE id = ?", paused, id)
}

func (s *Store) affectOne(query string, args ...any) error {
	r, err := s.db.Exec(query, args...)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func sameValues(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RecordCheck saves what a check of a watched name found. When the answer
// differs from the one before, it writes a change-log entry and returns it.
// The first answer ever only sets the baseline, and a check that got no
// usable answer changes nothing but the error shown.
func (s *Store) RecordCheck(id int64, st State, at time.Time) (*Change, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, err := s.Watch(id)
	if err != nil {
		return nil, err
	}
	if st.Error != "" {
		_, err := s.db.Exec("UPDATE watch SET last_checked = ?, error = ? WHERE id = ?", stamp(at), st.Error, id)
		return nil, err
	}
	if st.Values == nil {
		st.Values = []string{}
	}
	changed := w.HasState && (w.Status != st.Status || !sameValues(w.Values, st.Values))
	var ch *Change
	err = s.tx(func(tx *sql.Tx) error {
		lastChanged := stamp(w.LastChanged)
		if changed {
			lastChanged = stamp(at)
			r, err := tx.Exec(`INSERT INTO changes (watch_id, at, name, type, source, before_status, before_values, after_status, after_values)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				id, stamp(at), w.Name, w.Type, w.Source, w.Status, unlist(w.Values), st.Status, unlist(st.Values))
			if err != nil {
				return err
			}
			cid, _ := r.LastInsertId()
			ch = &Change{ID: cid, WatchID: id, At: at.UTC(), Name: w.Name, Type: w.Type, Source: w.Source,
				BeforeStatus: w.Status, Before: w.Values, AfterStatus: st.Status, After: st.Values}
		}
		_, err := tx.Exec(`UPDATE watch SET last_checked = ?, last_changed = ?, status = ?, error = '', "values" = ?, has_state = 1 WHERE id = ?`,
			stamp(at), lastChanged, st.Status, unlist(st.Values), id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ch, nil
}

// Changes returns the change log, newest first. watchID zero means every
// name; limit zero means 200.
func (s *Store) Changes(watchID int64, limit int) ([]Change, error) {
	return s.changes(watchID, limit, false, "")
}

// PendingChanges returns the oldest unacknowledged notifications first,
// even when they are outside the most recent page of the change log.
func (s *Store) PendingChanges(limit int) ([]Change, error) {
	return s.changes(0, limit, true, "")
}

// LatestDomainChange includes older entries saved with a different spelling.
func (s *Store) LatestDomainChange(name string) (*Change, error) {
	changes, err := s.changes(0, 1, false, name)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	return &changes[0], nil
}

func (s *Store) changes(watchID int64, limit int, pending bool, name string) ([]Change, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `SELECT id, watch_id, at, name, type, source, before_status, before_values, after_status, after_values, seen, notified FROM changes`
	args := []any{}
	order := " ORDER BY id DESC LIMIT ?"
	if pending {
		query += " WHERE notified = 0"
		order = " ORDER BY id ASC LIMIT ?"
	} else if watchID > 0 {
		query += " WHERE watch_id = ?"
		args = append(args, watchID)
	}
	if name != "" {
		order = " ORDER BY at DESC, id DESC"
	} else {
		args = append(args, limit)
	}
	rows, err := s.db.Query(query+order, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Change{}
	for rows.Next() {
		var c Change
		var at int64
		var before, after string
		if err := rows.Scan(&c.ID, &c.WatchID, &at, &c.Name, &c.Type, &c.Source, &c.BeforeStatus, &before, &c.AfterStatus, &after, &c.Seen, &c.Notified); err != nil {
			return nil, err
		}
		if name != "" {
			key, err := DomainName(c.Name)
			if err != nil || key != name {
				continue
			}
		}
		c.At, c.Before, c.After = unstamp(at), list(before), list(after)
		out = append(out, c)
		if len(out) == limit {
			break
		}
	}
	return out, rows.Err()
}

// ChangeCounts returns how many changes have not been seen in the Watch tab
// and how many the Mac app has not yet notified about.
func (s *Store) ChangeCounts() (unseen, unnotified int, err error) {
	err = s.db.QueryRow("SELECT COALESCE(SUM(seen = 0), 0), COALESCE(SUM(notified = 0), 0) FROM changes").Scan(&unseen, &unnotified)
	return
}

// MarkChanges sets the seen or notified flag. With no IDs it marks every
// change.
func (s *Store) MarkChanges(flag string, ids []int64) error {
	if flag != "seen" && flag != "notified" {
		return fmt.Errorf("unknown flag %q", flag)
	}
	if len(ids) == 0 {
		_, err := s.db.Exec("UPDATE changes SET " + flag + " = 1 WHERE " + flag + " = 0")
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.Exec("UPDATE changes SET "+flag+" = 1 WHERE id = ?", id); err != nil {
				return err
			}
		}
		return nil
	})
}

// ClearChanges empties the change log.
func (s *Store) ClearChanges() error {
	_, err := s.db.Exec("DELETE FROM changes")
	return err
}
