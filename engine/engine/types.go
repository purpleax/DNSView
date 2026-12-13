// Package engine builds DNS queries, sends them over the chosen transport and
// returns structured results. It holds no UI or storage code.
package engine

import (
	"time"

	"codeberg.org/miekg/dns"
)

// Result is the shape every feature returns, as fixed in SPEC.md (Interfaces).
type Result struct {
	Feature    string    `json:"feature"`
	Target     string    `json:"target"`
	Started    time.Time `json:"started"`
	DurationMS int64     `json:"duration_ms"`
	Findings   []Finding `json:"findings"`
	Queries    []Query   `json:"queries"`
}

// Coverage counts usable observations in the scope named by Unit.
type Coverage struct {
	Unit      string `json:"unit"`
	Answered  int    `json:"answered"`
	Requested int    `json:"requested"`
}

// Finding is one conclusion of a check: a severity, a plain-language
// explanation and the raw evidence behind it.
type Finding struct {
	// Code identifies the check or outcome independently of presentation.
	// Subject disambiguates repeated checks within a Discovery report.
	// Older saved findings and checks without codes omit these fields.
	Code        string    `json:"code,omitempty"`
	Subject     string    `json:"subject,omitempty"`
	Coverage    *Coverage `json:"coverage,omitempty"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Explanation string    `json:"explanation"`
	// Plain says the same thing for someone who does not work with DNS:
	// what it means and whether anything needs doing, with no record
	// types or protocol terms. The discovery report leads with it.
	Plain    string         `json:"plain,omitempty"`
	Evidence map[string]any `json:"evidence"`
}

// Source is one thing a finding rests on: a question, who it was put to and
// the answer in full, so the finding can be checked by asking again.
type Source struct {
	// For says which part of the finding this shows, such as a company's
	// name, when a finding rests on several things.
	For string `json:"for,omitempty"`
	// Asked is the question: a name and record type, or a request to a
	// service.
	Asked string `json:"asked"`
	// Of is who answered: a resolver or server and the transport.
	Of string `json:"of"`
	// Answer is each record or line that came back, or what came back in
	// their place, such as NXDOMAIN.
	Answer []string `json:"answer"`
}

// Query is one question sent to one server and what came back.
type Query struct {
	// Resolver is the name of the resolver profile the query went to, when
	// the feature asks several, such as "Quad9" or "Authoritative: ns1.example.com".
	Resolver string `json:"resolver,omitempty"`
	Server   string `json:"server"`
	// ServerName is the name the server's certificate was checked against,
	// for the encrypted transports.
	ServerName string `json:"server_name,omitempty"`
	// Transport is "udp", "tcp", "dot", "doh" or "doq".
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
	// Subnet is set when the question carried an EDNS Client Subnet.
	Subnet *Subnet `json:"subnet,omitempty"`
	// Tags mark what a check concluded about this query, such as "differs"
	// or "filtered", so a UI can highlight it without re-deriving the logic.
	Tags []string `json:"tags,omitempty"`
	Raw  string   `json:"raw"`

	msg *dns.Msg
}

// Message returns the parsed response, for checks that need more than the
// text of each record, such as verifying signatures. It is nil when there
// was no response.
func (q Query) Message() *dns.Msg { return q.msg }

// Subnet is the EDNS Client Subnet sent with a question and what the server
// said about it.
type Subnet struct {
	// Sent is the network the server was asked to answer for.
	Sent string `json:"sent"`
	// Scope is the prefix length the server says its answer holds for. Zero
	// means the answer is the same for every client; -1 means the server did
	// not return the option at all, so it ignored the subnet.
	Scope int `json:"scope"`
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

// UsableObservation counts negative answers as evidence, but excludes
// failed responses and truncated datagrams without a successful retry.
func (q Query) UsableObservation() bool {
	return q.OK() && (q.Rcode == "NOERROR" || q.Rcode == "NXDOMAIN") && !(q.Truncated && q.Transport == "udp")
}
