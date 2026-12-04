package api

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"dnsview/engine"
)

// event is one server-sent event of a run.
type event struct {
	Name string
	Data []byte // JSON
}

// run buffers the events of one feature run so a client that connects late
// still receives everything from the start.
type run struct {
	mu       sync.Mutex
	events   []event
	done     bool
	finished time.Time
	changed  chan struct{} // closed and replaced whenever events or done change
	// result is the finished run's result, kept so it can be exported.
	result *engine.Result
}

func (r *run) setResult(res *engine.Result) {
	r.mu.Lock()
	r.result = res
	r.mu.Unlock()
}

func (r *run) getResult() *engine.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.result
}

func (r *run) publish(name string, data []byte) {
	r.mu.Lock()
	r.events = append(r.events, event{name, data})
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
}

func (r *run) finish() {
	r.mu.Lock()
	r.done = true
	r.finished = time.Now()
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
}

// next returns the events from index i on, whether the run is finished, and
// a channel that is closed when there is more to read.
func (r *run) next(i int) ([]event, bool, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []event
	if i < len(r.events) {
		out = append(out, r.events[i:]...)
	}
	return out, r.done, r.changed
}

// runStore holds runs in memory. Finished runs are dropped after keep.
type runStore struct {
	mu   sync.Mutex
	runs map[string]*run
	keep time.Duration
}

func newRunStore() *runStore {
	return &runStore{runs: map[string]*run{}, keep: 10 * time.Minute}
}

func (s *runStore) create() (string, *run) {
	b := make([]byte, 12)
	rand.Read(b)
	id := hex.EncodeToString(b)
	r := &run{changed: make(chan struct{})}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, old := range s.runs {
		old.mu.Lock()
		expired := old.done && time.Since(old.finished) > s.keep
		old.mu.Unlock()
		if expired {
			delete(s.runs, k)
		}
	}
	s.runs[id] = r
	return id, r
}

func (s *runStore) get(id string) *run {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runs[id]
}
