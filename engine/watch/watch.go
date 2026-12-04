// Package watch re-checks the saved names of the watch list and records
// what changed. It runs only while dnsview is running: there is no
// background agent.
package watch

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/store"
)

// A domain's registration expiry is watched as its own kind of entry: the
// type is TypeExpiry, the source is the registry, and it is re-checked once
// a day rather than on the watch interval, since registries change slowly
// and limit how often they may be asked.
const (
	TypeExpiry     = "EXPIRY"
	SourceRegistry = "registry"
	ExpiryInterval = 24 * time.Hour
)

// checkTimeout bounds one check of one name.
const checkTimeout = 30 * time.Second

// parallel is how many names are checked at once when several are due.
const parallel = 4

// Runner checks watched names.
type Runner struct {
	Store  *store.Store
	Engine *engine.Engine
	// Profiles returns the saved resolver profiles. Nil means the built-in
	// ones.
	Profiles func() []engine.Profile
	// Expiry reads a domain's expiry date from its registry. Nil means
	// expiry entries cannot be checked.
	Expiry func(ctx context.Context, domain string) checks.WatchState
	// OnChange, if set, is called for every change found.
	OnChange func(store.Change)
	// Tick is how often the list is looked over for names that are due.
	// Zero means 15 seconds.
	Tick time.Duration
	// Now is the clock. Nil means time.Now. Tests replace it.
	Now func() time.Time
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) profiles() []engine.Profile {
	if r.Profiles != nil {
		return r.Profiles()
	}
	return engine.Builtins()
}

// Source finds the resolver a watch entry is asked through.
func Source(profiles []engine.Profile, id string) (engine.Profile, error) {
	if id == "" {
		id = "system"
	}
	for _, p := range profiles {
		if p.ID == id {
			if !p.Usable() {
				return p, fmt.Errorf("resolver %q has no address yet; add one in Settings", p.Name)
			}
			return p, nil
		}
	}
	return engine.Profile{}, fmt.Errorf("there is no resolver with ID %q", id)
}

// Add validates a name, record type and resolver and saves them to the
// watch list. Nothing is sent.
func (r *Runner) Add(name, typ, source string) (store.Watch, error) {
	if strings.EqualFold(strings.TrimSpace(typ), TypeExpiry) {
		domain, err := external.Registrable(name)
		if err != nil {
			return store.Watch{}, err
		}
		return r.Store.AddWatch(domain, TypeExpiry, SourceRegistry)
	}
	name, typ, err := checks.WatchQuestion(name, typ)
	if err != nil {
		return store.Watch{}, err
	}
	p, err := Source(r.profiles(), source)
	if err != nil {
		return store.Watch{}, err
	}
	return r.Store.AddWatch(name, typ, p.ID)
}

// Check asks for one watched name now and records the outcome. It returns
// the entry as it stands afterwards and the change, if the answer differed.
func (r *Runner) Check(ctx context.Context, id int64) (store.Watch, *store.Change, error) {
	w, err := r.Store.Watch(id)
	if err != nil {
		return w, nil, err
	}
	var st checks.WatchState
	if w.Type == TypeExpiry {
		if r.Expiry == nil {
			st = checks.WatchState{Error: "registration data is not available"}
		} else {
			ctx, cancel := context.WithTimeout(ctx, checkTimeout)
			st = r.Expiry(ctx, w.Name)
			cancel()
		}
	} else if p, err := Source(r.profiles(), w.Source); err != nil {
		// The resolver was removed or emptied since the name was saved.
		st = checks.WatchState{Error: err.Error()}
	} else {
		ctx, cancel := context.WithTimeout(ctx, checkTimeout)
		st, _ = checks.WatchCheck(ctx, r.Engine, w.Name, w.Type, &p)
		cancel()
	}
	ch, err := r.Store.RecordCheck(id, store.State{Status: st.Status, Values: st.Values, Error: st.Error}, r.now())
	if err != nil {
		return w, nil, err
	}
	if ch != nil && r.OnChange != nil {
		r.OnChange(*ch)
	}
	w, err = r.Store.Watch(id)
	return w, ch, err
}

// Due returns the names whose interval has passed.
func (r *Runner) Due() ([]store.Watch, error) {
	set, err := r.Store.Settings()
	if err != nil {
		return nil, err
	}
	all, err := r.Store.Watches()
	if err != nil {
		return nil, err
	}
	interval := time.Duration(set.WatchIntervalMin) * time.Minute
	now := r.now()
	var due []store.Watch
	for _, w := range all {
		every := interval
		if w.Type == TypeExpiry {
			every = ExpiryInterval
		}
		if !w.Paused && (w.LastChecked.IsZero() || now.Sub(w.LastChecked) >= every) {
			due = append(due, w)
		}
	}
	return due, nil
}

// CheckDue checks every name that is due and returns the changes found.
func (r *Runner) CheckDue(ctx context.Context) ([]store.Change, error) {
	due, err := r.Due()
	if err != nil {
		return nil, err
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		changes []store.Change
		sem     = make(chan struct{}, parallel)
	)
	for _, w := range due {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if _, ch, err := r.Check(ctx, w.ID); err == nil && ch != nil {
				mu.Lock()
				changes = append(changes, *ch)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return changes, nil
}

// Run checks due names until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	tick := r.Tick
	if tick <= 0 {
		tick = 15 * time.Second
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		r.CheckDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
