package api_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnsview/engine"
	"dnsview/internal/testdns"
	"dnsview/store"
)

// get and post decode a JSON answer into out and return the status.
func (h *harness) get(t *testing.T, path string, out any) int {
	t.Helper()
	res, body := h.do(t, "GET", path, "", auth)
	if out != nil && res.StatusCode == 200 {
		if err := json.Unmarshal([]byte(body), out); err != nil {
			t.Fatalf("GET %s: %v in %s", path, err, body)
		}
	}
	return res.StatusCode
}

func (h *harness) post(t *testing.T, path, body string, out any) (int, string) {
	t.Helper()
	res, text := h.do(t, "POST", path, body, auth, jsonType)
	if out != nil && res.StatusCode == 200 {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			t.Fatalf("POST %s: %v in %s", path, err, text)
		}
	}
	return res.StatusCode, text
}

type historyList struct {
	Items []store.HistoryItem `json:"items"`
	Total int                 `json:"total"`
}

// Every run made through the API is stored and can be found, reopened,
// exported and cleared.
func TestRunsAreSavedToHistory(t *testing.T) {
	h := start(t)
	runID := h.startLookup(t, `{"name":"example.test","types":["A","MX"]}`)
	var saved struct {
		HistoryID int64 `json:"history_id"`
	}
	for _, ev := range h.events(t, runID) {
		if ev.name == "saved" {
			json.Unmarshal([]byte(ev.data), &saved)
		}
	}
	if saved.HistoryID == 0 {
		t.Fatal("the run's events did not say where it was saved")
	}
	h.result(t, "/api/lookup", `{"name":"ctl.example.test","types":["TXT"]}`)
	h.result(t, "/api/compare", `{"name":"example.test","profiles":["system"]}`)

	var list historyList
	if code := h.get(t, "/api/history", &list); code != 200 || list.Total != 3 || len(list.Items) != 3 {
		t.Fatalf("history: status %d, %+v", code, list)
	}
	if it := list.Items[2]; it.ID != saved.HistoryID || it.Feature != "lookup" || it.Target != "example.test" || it.Started.IsZero() {
		t.Errorf("oldest item = %+v", it)
	}
	if list.Items[0].Feature != "compare" {
		t.Errorf("newest item = %+v, want the comparison", list.Items[0])
	}
	for query, want := range map[string]int{
		"?q=ctl.example": 1, "?q=MAIL.example.test": 1, "?q=192.0.2.10": 2, "?feature=compare": 1,
		"?feature=lookup&q=example": 2, "?q=nothing-here": 0, "?limit=2": 2, "?q=%25": 0,
		fmt.Sprintf("?before=%d", list.Items[0].ID): 2,
	} {
		var got historyList
		if code := h.get(t, "/api/history"+query, &got); code != 200 || len(got.Items) != want {
			t.Errorf("%s: status %d, %d items, want %d", query, code, len(got.Items), want)
		}
	}

	// One run comes back whole.
	var one struct {
		ID     int64         `json:"id"`
		Result engine.Result `json:"result"`
	}
	if code := h.get(t, fmt.Sprintf("/api/history?id=%d", saved.HistoryID), &one); code != 200 {
		t.Fatalf("one run: status %d", code)
	}
	if one.Result.Feature != "lookup" || len(one.Result.Queries) != 2 || one.Result.Queries[0].Raw == "" || len(one.Result.Queries[0].Answers) == 0 {
		t.Errorf("saved result is not whole: %+v", one.Result)
	}

	// Exports.
	res, md := h.do(t, "GET", fmt.Sprintf("/api/history?id=%d&format=md", saved.HistoryID), "", auth)
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/markdown") ||
		res.Header.Get("Content-Disposition") != fmt.Sprintf(`attachment; filename="dnsview-lookup-%d.md"`, saved.HistoryID) {
		t.Errorf("markdown: status %d headers %v", res.StatusCode, res.Header)
	}
	for _, want := range []string{"# Lookup: example.test", "| `example.test A` |", "`300 A 192.0.2.10`", "`300 MX 10 mail.example.test.`"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	// The TXT record that holds a script tag is exported inert.
	_, md = h.do(t, "GET", fmt.Sprintf("/api/history?id=%d&format=md", list.Items[1].ID), "", auth)
	if !strings.Contains(md, "`60 TXT \"<script>alert(1)</script>\"`") && !strings.Contains(md, "`300 TXT \"<script>alert(1)</script>\"`") {
		t.Errorf("TXT content is not in a code span:\n%s", md)
	}
	res, js := h.do(t, "GET", fmt.Sprintf("/api/history?id=%d&format=json", saved.HistoryID), "", auth)
	var exported engine.Result
	if res.StatusCode != 200 || json.Unmarshal([]byte(js), &exported) != nil || exported.Target != "example.test" ||
		!strings.Contains(res.Header.Get("Content-Disposition"), ".json") {
		t.Errorf("json export: status %d: %.200s", res.StatusCode, js)
	}
	for path, want := range map[string]int{
		fmt.Sprintf("/api/history?id=%d&format=csv", saved.HistoryID): 400, // not a bulk or benchmark run
		fmt.Sprintf("/api/history?id=%d&format=pdf", saved.HistoryID): 400,
		"/api/history?id=999999":                     404,
		"/api/history?id=abc":                        400,
		"/api/history?id=-1":                         400,
		"/api/history?feature=zzz":                   400,
		"/api/history?limit=9999":                    400,
		"/api/history?before=x":                      400,
		"/api/history?q=" + strings.Repeat("a", 300): 400,
	} {
		if code := h.get(t, path, nil); code != want {
			t.Errorf("%s: status %d, want %d", path, code, want)
		}
	}
	// Without the token nothing is served.
	if res, _ := h.do(t, "GET", "/api/history", ""); res.StatusCode != 401 {
		t.Errorf("history without the token: %d", res.StatusCode)
	}

	// Delete one, then clear all.
	if code, body := h.post(t, "/api/history", fmt.Sprintf(`{"action":"delete","id":%d}`, saved.HistoryID), nil); code != 200 {
		t.Fatalf("delete: %d %s", code, body)
	}
	if code, _ := h.post(t, "/api/history", fmt.Sprintf(`{"action":"delete","id":%d}`, saved.HistoryID), nil); code != 404 {
		t.Errorf("second delete: %d", code)
	}
	if code, _ := h.post(t, "/api/history", `{"action":"drop"}`, nil); code != 400 {
		t.Errorf("unknown action: %d", code)
	}
	var cleared struct {
		Removed int `json:"removed"`
	}
	if code, _ := h.post(t, "/api/history", `{"action":"clear"}`, &cleared); code != 200 || cleared.Removed != 2 {
		t.Errorf("clear: %d, removed %d", code, cleared.Removed)
	}
	if h.get(t, "/api/history", &list); list.Total != 0 || len(list.Items) != 0 {
		t.Errorf("after clear: %+v", list)
	}
}

// A bulk run read back from history still exports as CSV.
func TestHistoryCSVExport(t *testing.T) {
	h := start(t)
	h.result(t, "/api/bulk", `{"names":["example.test","missing.example.test"]}`)
	var list historyList
	h.get(t, "/api/history?feature=bulk", &list)
	if len(list.Items) != 1 {
		t.Fatalf("history = %+v", list)
	}
	res, csv := h.do(t, "GET", fmt.Sprintf("/api/history?id=%d&format=csv", list.Items[0].ID), "", auth)
	if res.StatusCode != 200 || !strings.Contains(csv, "example.test,A,NOERROR,300,192.0.2.10") || !strings.Contains(csv, "missing.example.test,A,NXDOMAIN") {
		t.Errorf("csv: %d\n%s", res.StatusCode, csv)
	}
	_, md := h.do(t, "GET", fmt.Sprintf("/api/history?id=%d&format=md", list.Items[0].ID), "", auth)
	if !strings.Contains(md, "| `example.test` | A | NOERROR | 300 | `192.0.2.10` |") {
		t.Errorf("markdown:\n%s", md)
	}
}

type settingsView struct {
	Settings store.Settings         `json:"settings"`
	Defaults store.Settings         `json:"defaults"`
	Limits   map[string]store.Limit `json:"limits"`
	Database string                 `json:"database"`
}

func TestSettingsEndpoint(t *testing.T) {
	h := start(t)
	var v settingsView
	if code := h.get(t, "/api/settings", &v); code != 200 {
		t.Fatalf("status %d", code)
	}
	if v.Settings != store.DefaultSettings() || v.Defaults != store.DefaultSettings() || v.Limits["watch_interval_min"].Min != 1 || v.Database != h.db.Path() {
		t.Errorf("fresh settings: %+v", v)
	}

	// A saved change takes effect on the engine at once and is kept.
	body := `{"settings":{"timeout_ms":900,"retries":0,"concurrency":10,"watch_interval_min":5,"bench_names":10,"bench_rounds":2}}`
	if code, text := h.post(t, "/api/settings", body, &v); code != 200 {
		t.Fatalf("save: %d %s", code, text)
	}
	want := store.Settings{TimeoutMS: 900, Retries: 0, Concurrency: 10, WatchIntervalMin: 5, BenchNames: 10, BenchRounds: 2}
	if v.Settings != want {
		t.Errorf("after save: %+v", v.Settings)
	}
	if h.eng.Timeout() != 900*time.Millisecond {
		t.Errorf("engine timeout = %v, want 900ms", h.eng.Timeout())
	}
	if got, _ := h.db.Settings(); got != want {
		t.Errorf("stored settings = %+v", got)
	}
	// With no retries a silent server is asked once.
	res := h.result(t, "/api/lookup", fmt.Sprintf(`{"name":"example.test","server":%q}`, testdns.Silent(t)))
	if res.Queries[0].Attempts != 1 || !strings.Contains(res.Queries[0].Error, "900ms") {
		t.Errorf("lookup after the change: %+v", res.Queries[0])
	}

	for name, bad := range map[string]string{
		"out of range": `{"settings":{"timeout_ms":1,"retries":0,"concurrency":10,"watch_interval_min":5,"bench_names":10,"bench_rounds":2}}`,
		"missing ones": `{"settings":{"timeout_ms":900}}`,
		"unknown key":  `{"settings":{"timeout_ms":900,"retries":0,"concurrency":10,"watch_interval_min":5,"bench_names":10,"bench_rounds":2,"telemetry":1}}`,
		"no settings":  `{}`,
		"wrong type":   `{"settings":{"timeout_ms":"fast"}}`,
	} {
		if code, text := h.post(t, "/api/settings", bad, nil); code != 400 {
			t.Errorf("%s: status %d: %s", name, code, text)
		}
	}
	if got, _ := h.db.Settings(); got != want {
		t.Errorf("a rejected save changed the settings: %+v", got)
	}
}

// Resolver profiles are saved, so they are still there after a restart.
func TestProfilesSurviveRestart(t *testing.T) {
	h := start(t)
	code, list, body := h.profiles(t, "GET", "")
	if code != 200 {
		t.Fatal(code, body)
	}
	list = append(list, engine.Profile{Name: "Office", Kind: engine.KindServer, Transport: "dot", Addresses: []string{"192.0.2.53"}, ServerName: "dns.office.example"})
	for i := range list {
		if list[i].ID == "home" {
			list[i].Addresses = []string{"192.168.1.1"}
		}
		if list[i].ID == "google" {
			list[i].Default = false
		}
	}
	payload, _ := json.Marshal(map[string]any{"profiles": list})
	code, saved, body := h.profiles(t, "POST", string(payload))
	if code != 200 {
		t.Fatal(code, body)
	}

	again := startOn(t, h.dns, h.db)
	code, after, body := again.profiles(t, "GET", "")
	if code != 200 || !reflect.DeepEqual(after, saved) {
		t.Fatalf("after a restart: %d %s\n got %+v\nwant %+v", code, body, after, saved)
	}
	office := after[len(after)-1]
	if office.Name != "Office" || office.Transport != "dot" || !strings.HasPrefix(office.ID, "custom-") {
		t.Errorf("custom resolver = %+v", office)
	}
	if p := find(after, "home"); p == nil || len(p.Addresses) != 1 || p.Addresses[0] != "192.168.1.1" {
		t.Errorf("home = %+v", p)
	}
	if p := find(after, "google"); p == nil || p.Default || !p.Builtin {
		t.Errorf("google = %+v", p)
	}
	// A fresh database starts with the built-in resolvers.
	if _, fresh, _ := start(t).profiles(t, "GET", ""); !reflect.DeepEqual(fresh, engine.Builtins()) {
		t.Errorf("fresh profiles differ from the built-in ones")
	}
}

type watchView struct {
	Entries     []store.Watch  `json:"entries"`
	Changes     []store.Change `json:"changes"`
	Unseen      int            `json:"unseen"`
	Unnotified  int            `json:"unnotified"`
	IntervalMin int            `json:"interval_min"`
	Added       int64          `json:"added"`
	Change      *store.Change  `json:"change"`
}

// A watched name that changes produces a change-log entry, and the change
// is offered to the Mac app to notify about.
func TestWatchEndpoint(t *testing.T) {
	h := start(t)
	var v watchView
	if code := h.get(t, "/api/watch", &v); code != 200 || len(v.Entries) != 0 || len(v.Changes) != 0 || v.IntervalMin != 15 {
		t.Fatalf("empty list: %d %+v", code, v)
	}
	asked := len(h.dns.Seen())
	if code, body := h.post(t, "/api/watch", `{"action":"add","name":"example.test","type":"A"}`, &v); code != 200 || v.Added == 0 {
		t.Fatalf("add: %d %s", code, body)
	}
	id := v.Added
	if e := v.Entries[0]; e.ID != id || e.Name != "example.test" || e.Type != "A" || e.Source != "system" || e.HasState {
		t.Errorf("new entry = %+v", e)
	}
	if got := len(h.dns.Seen()); got != asked {
		t.Errorf("adding a name sent %d queries", got-asked)
	}

	check := fmt.Sprintf(`{"action":"check","id":%d}`, id)
	if code, body := h.post(t, "/api/watch", check, &v); code != 200 || v.Change != nil || !v.Entries[0].HasState || v.Entries[0].Values[0] != "192.0.2.10" {
		t.Fatalf("first check: %d %s", code, body)
	}
	h.dns.Set("example.test", "example.test. 300 IN A 203.0.113.7")
	v = watchView{}
	if code, body := h.post(t, "/api/watch", check, &v); code != 200 || v.Change == nil {
		t.Fatalf("check after the change: %d %s", code, body)
	}
	if v.Change.Before[0] != "192.0.2.10" || v.Change.After[0] != "203.0.113.7" || len(v.Changes) != 1 || v.Unseen != 1 || v.Unnotified != 1 {
		t.Errorf("change = %+v, log %+v, %d unseen, %d to notify", v.Change, v.Changes, v.Unseen, v.Unnotified)
	}
	if v.Entries[0].LastChanged.IsZero() || v.Entries[0].Values[0] != "203.0.113.7" {
		t.Errorf("entry after the change = %+v", v.Entries[0])
	}

	// The Mac app marks it notified; the Watch tab marks it seen.
	changeID := v.Changes[0].ID
	h.post(t, "/api/watch", fmt.Sprintf(`{"action":"notified","ids":[%d]}`, changeID), &v)
	if v.Unnotified != 0 || v.Unseen != 1 || !v.Changes[0].Notified {
		t.Errorf("after notified: %+v", v)
	}
	h.post(t, "/api/watch", `{"action":"seen"}`, &v)
	if v.Unseen != 0 || !v.Changes[0].Seen {
		t.Errorf("after seen: %+v", v)
	}

	h.post(t, "/api/watch", fmt.Sprintf(`{"action":"pause","id":%d}`, id), &v)
	if !v.Entries[0].Paused {
		t.Error("pause did not stick")
	}
	h.post(t, "/api/watch", fmt.Sprintf(`{"action":"resume","id":%d}`, id), &v)
	if v.Entries[0].Paused {
		t.Error("resume did not stick")
	}

	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"bad name":         {`{"action":"add","name":"bad name!","type":"A"}`, 400},
		"bad type":         {`{"action":"add","name":"example.test","type":"NOPE"}`, 400},
		"unknown resolver": {`{"action":"add","name":"example.test","type":"A","source":"nobody"}`, 400},
		"duplicate":        {`{"action":"add","name":"example.test","type":"A"}`, 400},
		"unknown action":   {`{"action":"explode"}`, 400},
		"unknown field":    {`{"action":"add","name":"example.test","url":"http://x"}`, 400},
		"check missing":    {`{"action":"check","id":999}`, 404},
		"remove missing":   {`{"action":"remove","id":999}`, 404},
		"pause missing":    {`{"action":"pause","id":999}`, 404},
	} {
		if code, body := h.post(t, "/api/watch", tc.body, nil); code != tc.want {
			t.Errorf("%s: status %d, want %d: %s", name, code, tc.want, body)
		}
	}

	// The list and its log are still there after a restart.
	again := startOn(t, h.dns, h.db)
	var after watchView
	again.get(t, "/api/watch", &after)
	if len(after.Entries) != 1 || len(after.Changes) != 1 || after.Entries[0].Values[0] != "203.0.113.7" {
		t.Errorf("after a restart: %+v", after)
	}

	h.post(t, "/api/watch", fmt.Sprintf(`{"action":"remove","id":%d}`, id), &v)
	if len(v.Entries) != 0 || len(v.Changes) != 1 {
		t.Errorf("after remove: %+v", v)
	}
	h.post(t, "/api/watch", `{"action":"clear_changes"}`, &v)
	if len(v.Changes) != 0 {
		t.Errorf("after clearing the log: %+v", v.Changes)
	}
}

// The benchmark takes its size from Settings.
func TestBenchUsesSavedSize(t *testing.T) {
	h := start(t)
	set := store.DefaultSettings()
	set.BenchNames, set.BenchRounds = 5, 1
	if err := h.db.SaveSettings(set); err != nil {
		t.Fatal(err)
	}
	res := h.result(t, "/api/bench", fmt.Sprintf(`{"custom":[%q]}`, h.dns.Addr))
	rows, _ := res.Findings[0].Evidence["resolvers"].([]any)
	if len(rows) != 1 {
		t.Fatalf("rows = %v", res.Findings[0].Evidence)
	}
	cached := rows[0].(map[string]any)["cached"].(map[string]any)
	if cached["sent"] != float64(5) {
		t.Errorf("cached test sent %v questions, want 5 names for 1 round", cached["sent"])
	}
}

func TestSnapshotBaselines(t *testing.T) {
	h := start(t)
	save := func(unread []string, severity string) int64 {
		id, err := h.db.AddHistory(&engine.Result{Feature: "snapshot", Target: "example.test", Started: time.Now(), Findings: []engine.Finding{{Severity: severity, Evidence: map[string]any{"records": []string{}, "unread": unread}}}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	empty := save(nil, "info")
	// A comparison can fail for lack of overlap while its latest read is usable.
	partial := save([]string{"A"}, "error")
	// Old comparisons could report success despite an entirely failed read.
	failed := save([]string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "HTTPS", "SOA"}, "ok")
	var list historyList
	if h.get(t, "/api/history?feature=snapshot&baselines=1&limit=2", &list) != 200 || len(list.Items) != 2 || list.Items[0].ID != partial || list.Items[1].ID != empty {
		t.Errorf("picker: %+v", list)
	}
	if h.get(t, "/api/history?feature=snapshot", &list) != 200 || len(list.Items) != 3 {
		t.Error("lost history")
	}
	if code, _ := h.post(t, "/api/snapshot", fmt.Sprintf(`{"before":%d}`, failed), nil); code != 400 {
		t.Errorf("invalid baseline returned %d", code)
	}

	// Failure is still recorded for diagnosis, with the same headline on reopen.
	h.dns.SetRcode(2)
	run := h.result(t, "/api/snapshot", fmt.Sprintf(`{"before":%d}`, empty))
	head := run.Findings[0]
	if head.Severity != "error" || !strings.Contains(head.Title, "Unable to compare") {
		t.Fatalf("live: %s", head.Title)
	}
	if h.get(t, "/api/history?feature=snapshot", &list) != 200 || len(list.Items) != 4 || list.Items[0].Summary != head.Title || list.Items[0].Severity != "error" {
		t.Fatalf("saved: %+v", list)
	}
	reopened, err := h.db.HistoryResult(list.Items[0].ID)
	if err != nil || reopened.Findings[0].Title != head.Title || reopened.Findings[0].Severity != head.Severity {
		t.Fatalf("reopened: %v, %v", reopened, err)
	}
}

// Failed submissions must remain reachable even after a full page of new changes.
func TestPendingNotificationsAcrossPages(t *testing.T) {
	h := start(t)
	entry, err := h.db.AddWatch("example.test", "A", "system")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := 0; i <= 201; i++ {
		ch, err := h.db.RecordCheck(entry.ID, store.State{Status: "NOERROR", Values: []string{fmt.Sprint(i)}}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if ch != nil {
			ids = append(ids, ch.ID)
		}
	}
	var v watchView
	if h.get(t, "/api/watch?pending=1", &v) != 200 || len(v.Changes) != 200 || v.Changes[0].ID != ids[0] {
		t.Fatal("oldest pending change was lost")
	}
	if err := h.db.MarkChanges("notified", ids[1:200]); err != nil {
		t.Fatal(err)
	}
	if h.get(t, "/api/watch?pending=1", &v) != 200 || len(v.Changes) != 2 || v.Changes[0].ID != ids[0] || v.Changes[1].ID != ids[200] {
		t.Fatal("pending changes must contain just the failed and new submissions")
	}
	if h.get(t, "/api/watch", &v) != 200 || len(v.Changes) != 200 || v.Changes[0].ID != ids[200] {
		t.Fatal("ordinary history should remain newest first")
	}
}

func TestSnapshotHistoryByHost(t *testing.T) {
	h := start(t)
	save := func(target string) int64 {
		t.Helper()
		id, err := h.db.AddHistory(&engine.Result{
			Feature: "snapshot", Target: target, Started: time.Now(),
			Findings: []engine.Finding{{Title: "example.test", Evidence: map[string]any{"records": []string{}}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	oldest := save("example.test")
	newer := save("example.test")
	for range 105 {
		save("www.example.test")
	}
	unicodeID := save("xn--bcher-kva.test")
	const picker = "/api/history?feature=snapshot&baselines=1&host="
	page := func(query string, want ...int64) {
		t.Helper()
		var got historyList
		if code := h.get(t, picker+query, &got); code != 200 || len(got.Items) != len(want) {
			t.Fatalf("%s: status %d, got %d items, want %d", query, code, len(got.Items), len(want))
		}
		for i, id := range want {
			if got.Items[i].ID != id {
				t.Errorf("%s: got ID %d, want %d", query, got.Items[i].ID, id)
			}
		}
	}
	page("%20ExAmPlE.TEST.%20&limit=100", newer, oldest)
	page("example.test&limit=1", newer)
	save("example.test")
	page(fmt.Sprintf("example.test&limit=1&before=%d", newer), oldest)
	page(fmt.Sprintf("example.test&before=%d", oldest))
	page("b%C3%BCcher.test.", unicodeID)
	page("missing.test")
	for _, bad := range []string{"192.0.2.1", "bad..test"} {
		if code := h.get(t, picker+bad, nil); code != 400 {
			t.Errorf("%q: got %d, want 400", bad, code)
		}
	}
}
