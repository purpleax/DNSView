package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"

	"dnsview/engine"
)

// Settings are the values SPEC.md (Defaults and external services) says can
// be changed in Settings.
type Settings struct {
	// TimeoutMS is how long one query may wait for an answer.
	TimeoutMS int `json:"timeout_ms"`
	// Retries is how many extra attempts follow a query that got no answer.
	Retries int `json:"retries"`
	// Concurrency is how many queries may be in flight at once.
	Concurrency int `json:"concurrency"`
	// WatchIntervalMin is how often each watched name is re-checked.
	WatchIntervalMin int `json:"watch_interval_min"`
	// BenchNames and BenchRounds size a benchmark.
	BenchNames  int `json:"bench_names"`
	BenchRounds int `json:"bench_rounds"`
	// ExpandEvidence is 1 when the page opens the evidence under each
	// finding without being asked, and 0 when it starts closed.
	ExpandEvidence int `json:"expand_evidence"`
}

// Limit is the allowed range of one setting.
type Limit struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// DefaultSettings are the starting values from SPEC.md.
func DefaultSettings() Settings {
	return Settings{
		TimeoutMS:        int(engine.DefaultTimeout.Milliseconds()),
		Retries:          engine.DefaultRetries,
		Concurrency:      engine.DefaultConcurrency,
		WatchIntervalMin: 15,
		BenchNames:       30,
		BenchRounds:      3,
		ExpandEvidence:   1,
	}
}

// SettingLimits are the bounds each setting must stay inside. They keep a
// typo from turning dnsview into a flood of queries.
func SettingLimits() map[string]Limit {
	return map[string]Limit{
		"timeout_ms":         {500, 30000},
		"retries":            {0, 5},
		"concurrency":        {1, 200},
		"watch_interval_min": {1, 1440},
		"bench_names":        {5, 30},
		"bench_rounds":       {1, 5},
		"expand_evidence":    {0, 1},
	}
}

func (s Settings) fields() map[string]int {
	return map[string]int{
		"timeout_ms": s.TimeoutMS, "retries": s.Retries, "concurrency": s.Concurrency,
		"watch_interval_min": s.WatchIntervalMin, "bench_names": s.BenchNames, "bench_rounds": s.BenchRounds,
		"expand_evidence": s.ExpandEvidence,
	}
}

func (s *Settings) set(key string, v int) {
	switch key {
	case "timeout_ms":
		s.TimeoutMS = v
	case "retries":
		s.Retries = v
	case "concurrency":
		s.Concurrency = v
	case "watch_interval_min":
		s.WatchIntervalMin = v
	case "bench_names":
		s.BenchNames = v
	case "bench_rounds":
		s.BenchRounds = v
	case "expand_evidence":
		s.ExpandEvidence = v
	}
}

var settingLabels = map[string]string{
	"timeout_ms": "Query timeout", "retries": "Retries", "concurrency": "Concurrent queries",
	"watch_interval_min": "Watch interval", "bench_names": "Benchmark names", "bench_rounds": "Benchmark rounds",
	"expand_evidence": "Expand evidence",
}

// Validate reports the first setting outside its range.
func (s Settings) Validate() error {
	limits := SettingLimits()
	keys := make([]string, 0, len(limits))
	for k := range limits {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, l := s.fields()[k], limits[k]
		if v < l.Min || v > l.Max {
			return fmt.Errorf("%s must be between %d and %d (got %d)", settingLabels[k], l.Min, l.Max, v)
		}
	}
	return nil
}

// Settings returns the saved settings; anything never saved, or saved
// outside its range, has its default.
func (s *Store) Settings() (Settings, error) {
	out := DefaultSettings()
	rows, err := s.db.Query("SELECT key, value FROM settings")
	if err != nil {
		return out, err
	}
	defer rows.Close()
	limits := SettingLimits()
	for rows.Next() {
		var k string
		var v int
		if err := rows.Scan(&k, &v); err != nil {
			return out, err
		}
		if l, ok := limits[k]; ok && v >= l.Min && v <= l.Max {
			out.set(k, v)
		}
	}
	return out, rows.Err()
}

// SaveSettings validates and saves every setting.
func (s *Store) SaveSettings(v Settings) error {
	if err := v.Validate(); err != nil {
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		for k, n := range v.fields() {
			if _, err := tx.Exec("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", k, n); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Profiles returns the saved resolver profiles in order, and whether any
// were ever saved.
func (s *Store) Profiles() ([]engine.Profile, bool, error) {
	rows, err := s.db.Query("SELECT data FROM profiles ORDER BY pos")
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []engine.Profile
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, false, err
		}
		var p engine.Profile
		if err := json.Unmarshal([]byte(data), &p); err != nil {
			continue // one unreadable row should not hide the rest
		}
		out = append(out, p)
	}
	return out, len(out) > 0, rows.Err()
}

// SaveProfiles replaces the saved resolver profiles with list.
func (s *Store) SaveProfiles(list []engine.Profile) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM profiles"); err != nil {
			return err
		}
		for i, p := range list {
			data, err := json.Marshal(p)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("INSERT INTO profiles (id, pos, data) VALUES (?, ?, ?)", p.ID, i, string(data)); err != nil {
				return err
			}
		}
		return nil
	})
}
