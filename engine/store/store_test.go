package store_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnsview/engine"
	"dnsview/store"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "sub", "dnsview.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenCreatesPrivateFile(t *testing.T) {
	s := open(t)
	for path, want := range map[string]os.FileMode{s.Path(): 0o600, filepath.Dir(s.Path()): 0o700} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
}

func TestDefaultPathHonoursEnv(t *testing.T) {
	t.Setenv(store.EnvPath, "/tmp/elsewhere.db")
	if p, err := store.DefaultPath(); err != nil || p != "/tmp/elsewhere.db" {
		t.Fatalf("got %q, %v", p, err)
	}
	t.Setenv(store.EnvPath, "")
	p, err := store.DefaultPath()
	if err != nil || !strings.HasSuffix(p, filepath.Join("dnsview", "dnsview.db")) {
		t.Fatalf("got %q, %v", p, err)
	}
}

func TestDataSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsview.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	profiles := append(engine.Builtins(), engine.Profile{ID: "custom-1", Name: "Office", Kind: engine.KindServer, Transport: "dot",
		Addresses: []string{"192.0.2.53"}, ServerName: "dns.office.example"})
	if err := s.SaveProfiles(profiles); err != nil {
		t.Fatal(err)
	}
	set := store.DefaultSettings()
	set.TimeoutMS, set.WatchIntervalMin = 5000, 30
	if err := s.SaveSettings(set); err != nil {
		t.Fatal(err)
	}
	id, err := s.AddHistory(&engine.Result{Feature: "lookup", Target: "example.com", Started: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, saved, err := s.Profiles()
	if err != nil || !saved || !reflect.DeepEqual(got, profiles) {
		t.Errorf("profiles did not round-trip: saved=%v err=%v\n got %+v\nwant %+v", saved, err, got, profiles)
	}
	if got, err := s.Settings(); err != nil || got != set {
		t.Errorf("settings = %+v, %v; want %+v", got, err, set)
	}
	if res, err := s.HistoryResult(id); err != nil || res.Target != "example.com" {
		t.Errorf("history = %+v, %v", res, err)
	}
}

func TestSettingsDefaultsAndBounds(t *testing.T) {
	s := open(t)
	got, err := s.Settings()
	if err != nil || got != store.DefaultSettings() {
		t.Fatalf("fresh settings = %+v, %v", got, err)
	}
	want := store.Settings{TimeoutMS: 3000, Retries: 1, Concurrency: 50, WatchIntervalMin: 15, BenchNames: 30, BenchRounds: 3, ExpandEvidence: 0}
	if got != want {
		t.Errorf("defaults = %+v, want the values in SPEC.md %+v", got, want)
	}
	for name, change := range map[string]func(*store.Settings){
		"Query timeout":      func(v *store.Settings) { v.TimeoutMS = 10 },
		"Retries":            func(v *store.Settings) { v.Retries = 50 },
		"Concurrent queries": func(v *store.Settings) { v.Concurrency = 100000 },
		"Watch interval":     func(v *store.Settings) { v.WatchIntervalMin = 0 },
		"Benchmark names":    func(v *store.Settings) { v.BenchNames = 31 },
		"Benchmark rounds":   func(v *store.Settings) { v.BenchRounds = 6 },
		"Expand evidence":    func(v *store.Settings) { v.ExpandEvidence = 2 },
	} {
		v := store.DefaultSettings()
		change(&v)
		err := s.SaveSettings(v)
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s out of range: got %v", name, err)
		}
	}
	if got, _ := s.Settings(); got != want {
		t.Errorf("a rejected save changed the settings: %+v", got)
	}
}

func result(feature, target string, answers ...string) *engine.Result {
	q := engine.Query{Server: "192.0.2.1:53", Transport: "udp", Question: target + " A", Rcode: "NOERROR", Raw: ";; raw text"}
	for _, a := range answers {
		q.Answers = append(q.Answers, engine.Record{Name: target + ".", TTL: 60, Class: "IN", Type: "A", Data: a})
	}
	return &engine.Result{Feature: feature, Target: target, Started: time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC), DurationMS: 12,
		Findings: []engine.Finding{}, Queries: []engine.Query{q}}
}

func TestHistorySearchAndClear(t *testing.T) {
	s := open(t)
	a, _ := s.AddHistory(result("lookup", "www.example.com", "192.0.2.10"))
	warn := result("health", "example.org")
	warn.Findings = []engine.Finding{{Severity: "ok", Title: "Nameservers agree"}, {Severity: "warn", Title: "Apex CNAME"}}
	b, _ := s.AddHistory(warn)
	c, _ := s.AddHistory(result("lookup", "50%_off.example.net", "198.51.100.7"))

	ids := func(q store.HistoryQuery) []int64 {
		t.Helper()
		items, err := s.History(q)
		if err != nil {
			t.Fatal(err)
		}
		out := []int64{}
		for _, it := range items {
			out = append(out, it.ID)
		}
		return out
	}
	for name, tc := range map[string]struct {
		q    store.HistoryQuery
		want []int64
	}{
		"all, newest first":      {store.HistoryQuery{}, []int64{c, b, a}},
		"by name":                {store.HistoryQuery{Text: "EXAMPLE.org"}, []int64{b}},
		"by answer":              {store.HistoryQuery{Text: "192.0.2.10"}, []int64{a}},
		"by finding":             {store.HistoryQuery{Text: "apex cname"}, []int64{b}},
		"by feature":             {store.HistoryQuery{Feature: "lookup"}, []int64{c, a}},
		"percent is literal":     {store.HistoryQuery{Text: "50%_off"}, []int64{c}},
		"underscore is literal":  {store.HistoryQuery{Text: "5_%"}, []int64{}},
		"wildcard matches none":  {store.HistoryQuery{Text: "%"}, []int64{c}},
		"paging":                 {store.HistoryQuery{Before: c, Limit: 1}, []int64{b}},
		"no match":               {store.HistoryQuery{Text: "nothing-like-this"}, []int64{}},
		"text and feature":       {store.HistoryQuery{Text: "example", Feature: "health"}, []int64{b}},
		"injection is just text": {store.HistoryQuery{Text: "' OR 1=1 --"}, []int64{}},
	} {
		if got := ids(tc.q); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}

	items, _ := s.History(store.HistoryQuery{Feature: "health"})
	if items[0].Severity != "warn" || items[0].Summary != "Nameservers agree" {
		t.Errorf("health item = %+v", items[0])
	}
	items, _ = s.History(store.HistoryQuery{Text: "www.example.com"})
	if items[0].Summary != "www.example.com A" || !items[0].Started.Equal(time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)) {
		t.Errorf("lookup item = %+v", items[0])
	}

	// The whole result comes back, raw response included.
	res, err := s.HistoryResult(a)
	if err != nil || res.Queries[0].Raw != ";; raw text" || res.Queries[0].Answers[0].Data != "192.0.2.10" {
		t.Errorf("full result = %+v, %v", res, err)
	}
	if err := s.DeleteHistory(a); err != nil {
		t.Fatal(err)
	}
	if _, err := s.HistoryResult(a); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted run: got %v", err)
	}
	if err := s.DeleteHistory(a); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete: got %v", err)
	}
	if n, err := s.ClearHistory(); err != nil || n != 2 {
		t.Errorf("clear removed %d, %v", n, err)
	}
	if n, _ := s.HistoryCount(); n != 0 {
		t.Errorf("%d runs left after clear", n)
	}
}

func TestWatchChangeLog(t *testing.T) {
	s := open(t)
	w, err := s.AddWatch("www.example.com", "A", "system")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddWatch("www.example.com", "A", "system"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("duplicate: got %v", err)
	}
	if _, err := s.AddWatch("www.example.com", "A", "quad9"); err != nil {
		t.Errorf("same name through another resolver should be allowed: %v", err)
	}
	t0 := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	check := func(st store.State, at time.Time) *store.Change {
		t.Helper()
		ch, err := s.RecordCheck(w.ID, st, at)
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}

	// The first answer is the baseline, not a change.
	if ch := check(store.State{Status: "NOERROR", Values: []string{"192.0.2.1"}}, t0); ch != nil {
		t.Errorf("first check logged a change: %+v", ch)
	}
	// The same answer again is not a change.
	if ch := check(store.State{Status: "NOERROR", Values: []string{"192.0.2.1"}}, t0.Add(time.Minute)); ch != nil {
		t.Errorf("unchanged answer logged a change: %+v", ch)
	}
	// A failed check is not a change and keeps the last answer.
	if ch := check(store.State{Error: "no answer"}, t0.Add(2*time.Minute)); ch != nil {
		t.Errorf("failed check logged a change: %+v", ch)
	}
	got, _ := s.Watch(w.ID)
	if got.Error != "no answer" || got.Status != "NOERROR" || !reflect.DeepEqual(got.Values, []string{"192.0.2.1"}) || !got.LastChanged.IsZero() {
		t.Errorf("after a failed check: %+v", got)
	}
	// A different answer is.
	ch := check(store.State{Status: "NOERROR", Values: []string{"192.0.2.2"}}, t0.Add(3*time.Minute))
	if ch == nil || !reflect.DeepEqual(ch.Before, []string{"192.0.2.1"}) || !reflect.DeepEqual(ch.After, []string{"192.0.2.2"}) {
		t.Fatalf("change = %+v", ch)
	}
	// So is the name ceasing to exist.
	ch = check(store.State{Status: "NXDOMAIN"}, t0.Add(4*time.Minute))
	if ch == nil || ch.BeforeStatus != "NOERROR" || ch.AfterStatus != "NXDOMAIN" || len(ch.After) != 0 {
		t.Fatalf("change = %+v", ch)
	}
	got, _ = s.Watch(w.ID)
	if got.Error != "" || got.Status != "NXDOMAIN" || !got.LastChanged.Equal(t0.Add(4*time.Minute)) || !got.LastChecked.Equal(t0.Add(4*time.Minute)) {
		t.Errorf("after changes: %+v", got)
	}

	log, err := s.Changes(0, 0)
	if err != nil || len(log) != 2 || log[0].AfterStatus != "NXDOMAIN" || log[1].After[0] != "192.0.2.2" || log[0].Name != "www.example.com" {
		t.Fatalf("change log = %+v, %v", log, err)
	}
	if unseen, unnotified, _ := s.ChangeCounts(); unseen != 2 || unnotified != 2 {
		t.Errorf("counts = %d unseen, %d unnotified", unseen, unnotified)
	}
	if err := s.MarkChanges("notified", []int64{log[0].ID}); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkChanges("seen", nil); err != nil {
		t.Fatal(err)
	}
	if unseen, unnotified, _ := s.ChangeCounts(); unseen != 0 || unnotified != 1 {
		t.Errorf("counts = %d unseen, %d unnotified", unseen, unnotified)
	}
	if err := s.MarkChanges("id = id; DROP TABLE changes; --", nil); err == nil {
		t.Error("an unknown flag was accepted")
	}

	if err := s.PauseWatch(w.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Watch(w.ID); !got.Paused {
		t.Error("pause did not stick")
	}
	// Removing the name keeps its change log.
	if err := s.DeleteWatch(w.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Watch(w.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted watch: got %v", err)
	}
	if _, err := s.RecordCheck(w.ID, store.State{Status: "NOERROR"}, t0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("check of a deleted watch: got %v", err)
	}
	if log, _ := s.Changes(w.ID, 0); len(log) != 2 {
		t.Errorf("change log has %d entries after the name was removed", len(log))
	}
	if list, _ := s.Watches(); len(list) != 1 {
		t.Errorf("watch list has %d entries, want 1", len(list))
	}
}

func TestWatchListIsBounded(t *testing.T) {
	s := open(t)
	for i := 0; i < store.MaxWatches; i++ {
		if _, err := s.AddWatch("host"+string(rune('a'+i%26))+strings.Repeat("x", i/26)+".example.com", "A", "system"); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := s.AddWatch("one-too-many.example.com", "A", "system"); err == nil || !strings.Contains(err.Error(), "full") {
		t.Errorf("got %v", err)
	}
}

func TestRejectsOtherSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsview.db")
	if err := os.WriteFile(path, []byte("this is not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(path); err == nil {
		t.Error("a file that is not a database was opened")
	}
}
