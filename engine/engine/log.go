package engine

import (
	"sync"
	"time"
)

// LogEntry records one message sent to a server: when, where, how and what.
type LogEntry struct {
	Time        time.Time `json:"time"`
	Destination string    `json:"destination"`
	Transport   string    `json:"transport"`
	Question    string    `json:"question"`
}

// RequestLog is an in-memory record of everything the engine has sent. It
// keeps the most recent entries up to its capacity.
type RequestLog struct {
	mu      sync.Mutex
	entries []LogEntry
	max     int
}

// NewRequestLog returns a log that keeps the latest max entries.
func NewRequestLog(max int) *RequestLog {
	if max <= 0 {
		max = 1000
	}
	return &RequestLog{max: max}
}

// Add appends an entry, dropping the oldest when the log is full.
func (l *RequestLog) Add(e LogEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= l.max {
		copy(l.entries, l.entries[1:])
		l.entries = l.entries[:len(l.entries)-1]
	}
	l.entries = append(l.entries, e)
}

// Entries returns a copy of the log, oldest first.
func (l *RequestLog) Entries() []LogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LogEntry, len(l.entries))
	copy(out, l.entries)
	return out
}
