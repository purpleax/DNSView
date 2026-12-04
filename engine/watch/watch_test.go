package watch_test

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
	"dnsview/store"
	"dnsview/watch"

	"codeberg.org/miekg/dns"
)

type fixture struct {
	dns    *testdns.Server
	db     *store.Store
	runner *watch.Runner
	mu     sync.Mutex
	now    time.Time
	seen   []store.Change
}

func (f *fixture) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *fixture) changes() []store.Change {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.Change(nil), f.seen...)
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dns: testdns.Start(t), now: time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)}
	db, err := store.Open(filepath.Join(t.TempDir(), "dnsview.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f.db = db
	f.runner = &watch.Runner{
		Store:  db,
		Engine: engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1, SystemServers: []string{f.dns.Addr}}),
		Now: func() time.Time {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.now
		},
		OnChange: func(c store.Change) {
			f.mu.Lock()
			f.seen = append(f.seen, c)
			f.mu.Unlock()
		},
	}
	return f
}

func TestAddValidatesBeforeSaving(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct{ name, typ, source, wantErr string }{
		{"bad name!", "A", "", "bad name!"},
		{"example.test", "NOPE", "", "NOPE"},
		{"example.test", "A", "no-such-resolver", "no resolver with ID"},
		{"example.test", "A", "home", "no address yet"},
	} {
		if _, err := f.runner.Add(tc.name, tc.typ, tc.source); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%+v: got %v", tc, err)
		}
	}
	if list, _ := f.db.Watches(); len(list) != 0 {
		t.Fatalf("a rejected name was saved: %+v", list)
	}
	if got := f.dns.Seen(); len(got) != 0 {
		t.Errorf("adding sent queries: %v", got)
	}
	w, err := f.runner.Add("Example.test", "", "")
	if err != nil || w.Type != "A" || w.Source != "system" || w.HasState {
		t.Fatalf("added %+v, %v", w, err)
	}
	if _, err := f.runner.Add("example.test", "A", "quad9"); err != nil {
		t.Errorf("a built-in resolver was refused: %v", err)
	}
}

// A watched name that changes produces a change-log entry, and the change
// waits to be notified. (SPEC.md acceptance checklist; the notification
// itself is sent by the Mac app.)
func TestChangedNameIsLogged(t *testing.T) {
	f := setup(t)
	w, err := f.runner.Add("example.test", "A", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	got, ch, err := f.runner.Check(ctx, w.ID)
	if err != nil || ch != nil || !got.HasState || got.Status != "NOERROR" || !reflect.DeepEqual(got.Values, []string{"192.0.2.10"}) {
		t.Fatalf("baseline: %+v %+v %v", got, ch, err)
	}
	f.advance(15 * time.Minute)
	if _, ch, _ := f.runner.Check(ctx, w.ID); ch != nil {
		t.Fatalf("unchanged answer logged: %+v", ch)
	}

	f.dns.Set("example.test", "example.test. 300 IN A 203.0.113.7")
	f.advance(15 * time.Minute)
	got, ch, err = f.runner.Check(ctx, w.ID)
	if err != nil || ch == nil {
		t.Fatalf("the change was missed: %+v %v", got, err)
	}
	if ch.Name != "example.test" || ch.Type != "A" || !reflect.DeepEqual(ch.Before, []string{"192.0.2.10"}) || !reflect.DeepEqual(ch.After, []string{"203.0.113.7"}) {
		t.Errorf("change = %+v", ch)
	}
	if !got.LastChanged.Equal(f.runner.Now()) {
		t.Errorf("last changed = %v", got.LastChanged)
	}
	log, _ := f.db.Changes(0, 0)
	if len(log) != 1 || log[0].ID != ch.ID || log[0].Seen || log[0].Notified {
		t.Errorf("change log = %+v", log)
	}
	if unseen, unnotified, _ := f.db.ChangeCounts(); unseen != 1 || unnotified != 1 {
		t.Errorf("%d unseen, %d waiting to be notified; want 1 and 1", unseen, unnotified)
	}
	if seen := f.changes(); len(seen) != 1 || seen[0].ID != ch.ID {
		t.Errorf("OnChange got %+v", seen)
	}

	// The network dropping out is not a change, and neither is the answer
	// coming back the same afterwards.
	f.dns.SetRcode(dns.RcodeServerFailure)
	got, ch, _ = f.runner.Check(ctx, w.ID)
	if ch != nil || got.Error == "" || !reflect.DeepEqual(got.Values, []string{"203.0.113.7"}) {
		t.Errorf("failed check: %+v %+v", got, ch)
	}
	f.dns.SetRcode(0)
	got, ch, _ = f.runner.Check(ctx, w.ID)
	if ch != nil || got.Error != "" {
		t.Errorf("recovery: %+v %+v", got, ch)
	}
	if log, _ := f.db.Changes(0, 0); len(log) != 1 {
		t.Errorf("change log grew to %d", len(log))
	}
}

func TestDueFollowsIntervalAndPause(t *testing.T) {
	f := setup(t)
	a, _ := f.runner.Add("example.test", "A", "")
	b, _ := f.runner.Add("example.test", "MX", "")
	ids := func() []int64 {
		t.Helper()
		due, err := f.runner.Due()
		if err != nil {
			t.Fatal(err)
		}
		out := []int64{}
		for _, w := range due {
			out = append(out, w.ID)
		}
		return out
	}
	// Never checked: both are due.
	if got := ids(); !reflect.DeepEqual(got, []int64{a.ID, b.ID}) {
		t.Fatalf("due at first = %v", got)
	}
	if _, err := f.runner.CheckDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := ids(); len(got) != 0 {
		t.Errorf("due straight after a check = %v", got)
	}
	// The default interval is 15 minutes.
	f.advance(14*time.Minute + 59*time.Second)
	if got := ids(); len(got) != 0 {
		t.Errorf("due before the interval = %v", got)
	}
	f.advance(time.Second)
	if got := ids(); !reflect.DeepEqual(got, []int64{a.ID, b.ID}) {
		t.Errorf("due at the interval = %v", got)
	}
	f.db.PauseWatch(a.ID, true)
	if got := ids(); !reflect.DeepEqual(got, []int64{b.ID}) {
		t.Errorf("due with one paused = %v", got)
	}
	// A shorter interval from Settings takes effect on the next look.
	f.runner.CheckDue(context.Background())
	set := store.DefaultSettings()
	set.WatchIntervalMin = 1
	f.db.SaveSettings(set)
	f.advance(time.Minute)
	if got := ids(); !reflect.DeepEqual(got, []int64{b.ID}) {
		t.Errorf("due after shortening the interval = %v", got)
	}
}

// The scheduler finds a change by itself, with nothing asking it to.
func TestRunFindsAChange(t *testing.T) {
	f := setup(t)
	set := store.DefaultSettings()
	set.WatchIntervalMin = 1
	f.db.SaveSettings(set)
	if _, err := f.runner.Add("example.test", "A", ""); err != nil {
		t.Fatal(err)
	}
	f.runner.Tick = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.runner.Run(ctx); close(done) }()

	wait := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	wait("the first check", func() bool { list, _ := f.db.Watches(); return list[0].HasState })
	before := len(f.dns.Seen())
	time.Sleep(60 * time.Millisecond)
	if after := len(f.dns.Seen()); after != before {
		t.Errorf("the name was asked again before its interval passed (%d then %d queries)", before, after)
	}

	f.dns.Set("example.test", "example.test. 300 IN A 203.0.113.7")
	f.advance(time.Minute)
	wait("the change", func() bool { return len(f.changes()) == 1 })
	if ch := f.changes()[0]; ch.After[0] != "203.0.113.7" || ch.Before[0] != "192.0.2.10" {
		t.Errorf("change = %+v", ch)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop when its context ended")
	}
}

func TestCheckOfMissingResolverOrEntry(t *testing.T) {
	f := setup(t)
	if _, _, err := f.runner.Check(context.Background(), 99); err != store.ErrNotFound {
		t.Errorf("unknown entry: %v", err)
	}
	// A name saved for a resolver that has since been removed fails its
	// checks with a clear message and sends nothing.
	w, _ := f.db.AddWatch("example.test", "A", "custom-gone")
	got, ch, err := f.runner.Check(context.Background(), w.ID)
	if err != nil || ch != nil || !strings.Contains(got.Error, "no resolver with ID") {
		t.Errorf("removed resolver: %+v %+v %v", got, ch, err)
	}
	if seen := f.dns.Seen(); len(seen) != 0 {
		t.Errorf("queries were sent: %v", seen)
	}
}

func TestExpiryIsWatchedDaily(t *testing.T) {
	f := setup(t)
	expires := "expires 2027-08-13"
	asked := 0
	f.runner.Expiry = func(_ context.Context, domain string) checks.WatchState {
		asked++
		if domain != "example.co.uk" {
			t.Errorf("asked about %q", domain)
		}
		return checks.WatchState{Status: "REGISTERED", Values: []string{expires}}
	}
	// The registrable domain is what is saved, whatever host was entered.
	w, err := f.runner.Add("www.Example.co.uk", "expiry", "ignored")
	if err != nil {
		t.Fatal(err)
	}
	if w.Name != "example.co.uk" || w.Type != watch.TypeExpiry || w.Source != watch.SourceRegistry {
		t.Fatalf("saved as %+v", w)
	}
	if _, err := f.runner.Add("192.0.2.1", "EXPIRY", ""); err == nil {
		t.Error("an IP address was accepted for an expiry watch")
	}

	// The first check sets the baseline; nothing was sent to a resolver.
	if _, err := f.runner.CheckDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if asked != 1 || len(f.dns.Seen()) != 0 {
		t.Fatalf("asked %d times, DNS saw %v", asked, f.dns.Seen())
	}
	// It is not due again on the watch interval, only after a day.
	f.advance(23 * time.Hour)
	if due, _ := f.runner.Due(); len(due) != 0 {
		t.Errorf("due after 23 hours: %+v", due)
	}
	f.advance(2 * time.Hour)
	expires = "expires 2028-08-13" // renewed
	changes, err := f.runner.CheckDue(context.Background())
	if err != nil || len(changes) != 1 {
		t.Fatalf("changes %v, err %v", changes, err)
	}
	if c := changes[0]; c.Type != watch.TypeExpiry || c.Before[0] != "expires 2027-08-13" || c.After[0] != "expires 2028-08-13" {
		t.Errorf("change: %+v", c)
	}

	// With no registry client the entry reports an error and keeps its value.
	f.runner.Expiry = nil
	got, ch, err := f.runner.Check(context.Background(), w.ID)
	if err != nil || ch != nil || got.Error == "" || got.Values[0] != "expires 2028-08-13" {
		t.Errorf("entry %+v, change %v, err %v", got, ch, err)
	}
}
