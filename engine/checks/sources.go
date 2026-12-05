package checks

import (
	"fmt"
	"strings"

	"dnsview/engine"
	"dnsview/external"
)

// Every finding says what it rests on in the same way: its evidence holds a
// "sources" list, and each entry is one question, who it was put to and the
// answer that came back, in full. A reader can repeat the question and see
// the same thing. The helpers here build those entries.

// EvSources is the evidence key the list is kept under.
const EvSources = "sources"

// askedOf names who answered a query: the resolver's label when it has one,
// the server's address and the transport.
func askedOf(q engine.Query) string {
	who := q.Server
	if q.Resolver != "" && q.Resolver != q.Server {
		who = strings.TrimSpace(q.Resolver + " " + q.Server)
	}
	if q.Transport != "" {
		who += " (" + q.Transport + ")"
	}
	return who
}

// recordText is a record as a zone file would show it, without the class.
func recordText(r engine.Record) string {
	return fmt.Sprintf("%s %d %s %s", r.Name, r.TTL, r.Type, r.Data)
}

// noAnswer says what a query came back with when it held no usable record.
func noAnswer(q engine.Query) string {
	switch {
	case q.Error != "":
		return "No response: " + q.Error
	case q.Rcode != "" && q.Rcode != "NOERROR":
		return q.Rcode
	}
	return "No records (" + q.Rcode + ", empty answer)"
}

// src is a query as a source: every record in its answer section, or what
// came back in their place.
func src(q engine.Query) engine.Source { return srcIf(q, "", nil) }

// srcFor is src with a note of which part of the finding it shows, such as
// a company or a nameserver.
func srcFor(what string, q engine.Query) engine.Source { return srcIf(q, what, nil) }

// srcIf keeps only the answer records keep accepts. With none kept, the
// source says what the query came back with.
func srcIf(q engine.Query, what string, keep func(engine.Record) bool) engine.Source {
	s := engine.Source{For: what, Asked: q.Question, Of: askedOf(q), Answer: []string{}}
	for _, r := range q.Answers {
		if keep == nil || keep(r) {
			s.Answer = append(s.Answer, recordText(r))
		}
	}
	if len(s.Answer) == 0 {
		s.Answer = []string{noAnswer(q)}
	}
	return s
}

// srcSection is like src for the authority or additional section, which is
// where a referral's nameservers and an empty answer's SOA record are.
func srcSection(q engine.Query, what string, recs []engine.Record) engine.Source {
	s := engine.Source{For: what, Asked: q.Question, Of: askedOf(q), Answer: []string{}}
	for _, r := range recs {
		s.Answer = append(s.Answer, recordText(r))
	}
	if len(s.Answer) == 0 {
		s.Answer = []string{noAnswer(q)}
	}
	return s
}

// srcs turns several queries into sources.
func srcs(qs ...engine.Query) []engine.Source {
	out := make([]engine.Source, 0, len(qs))
	for _, q := range qs {
		out = append(out, src(q))
	}
	return out
}

// srcSent is a request to a service that is not a DNS server, with the part
// of its reply the finding used.
func srcSent(what string, s external.Sent, answer ...string) engine.Source {
	if len(answer) == 0 {
		answer = []string{"No usable reply"}
	}
	return engine.Source{For: what, Asked: s.Question, Of: strings.TrimSpace(s.Destination + " (" + s.Transport + ")"), Answer: answer}
}

// srcNote is a source that was worked out and not asked for, such as a list
// built into the program. of says where it came from.
func srcNote(what, asked, of string, answer ...string) engine.Source {
	return engine.Source{For: what, Asked: asked, Of: of, Answer: answer}
}

// withSources adds sources to a finding's evidence, after any already there.
func withSources(ev map[string]any, s ...engine.Source) map[string]any {
	if ev == nil {
		ev = map[string]any{}
	}
	old, _ := ev[EvSources].([]engine.Source)
	ev[EvSources] = append(append([]engine.Source{}, old...), s...)
	return ev
}
