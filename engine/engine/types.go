// Package engine builds DNS queries, sends them over the chosen transport and
// returns structured results. It holds no UI or storage code.
package engine

import "time"

// Result is the shape every feature returns, as fixed in SPEC.md (Interfaces).
type Result struct {
	Feature    string    `json:"feature"`
	Target     string    `json:"target"`
	Started    time.Time `json:"started"`
	DurationMS int64     `json:"duration_ms"`
	Findings   []Finding `json:"findings"`
	Queries    []Query   `json:"queries"`
}

// Finding is one conclusion of a check: a severity, a plain-language
// explanation and the raw evidence behind it.
type Finding struct {
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Explanation string         `json:"explanation"`
	Evidence    map[string]any `json:"evidence"`
}

// Query is one question sent to one server and what came back.
type Query struct {
	Server    string `json:"server"`
	Transport string `json:"transport"`
	Question  string `json:"question"`
	Rcode     string `json:"rcode"`
	// RTTMS is the response time of the final attempt, in milliseconds.
	RTTMS      float64  `json:"rtt_ms"`
	Answers    []Record `json:"answers"`
	Authority  []Record `json:"authority"`
	Additional []Record `json:"additional"`
	Flags      []string `json:"flags"`
	// Size is the response size on the wire, in bytes.
	Size int `json:"size"`
	// Truncated reports that a UDP response had the TC flag set. When it is
	// true and Transport is "tcp", the answer shown is the TCP retry.
	Truncated bool `json:"truncated"`
	// Attempts is how many times the question was sent, including retries
	// and a TCP retry after truncation.
	Attempts int    `json:"attempts"`
	Error    string `json:"error,omitempty"`
	Raw      string `json:"raw"`
}

// Record is one resource record from a response.
type Record struct {
	Name  string `json:"name"`
	TTL   uint32 `json:"ttl"`
	Class string `json:"class"`
	Type  string `json:"type"`
	Data  string `json:"data"`
}

// OK reports whether the query got a response from the server.
func (q Query) OK() bool { return q.Error == "" }
