package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"dnsview/engine"
)

// TagWatch marks the queries of a watch-list check.
const TagWatch = "watch"

// WatchState is what one check of a watched name found.
type WatchState struct {
	// Status is "NOERROR", "NODATA" or "NXDOMAIN".
	Status string
	// Values are the record data of the watched type, sorted. TTLs and the
	// order records came back in are left out, since both vary between
	// answers that say the same thing.
	Values []string
	// Error is set when no usable answer arrived: no response, or a
	// response code that says the server could not answer. Such a check
	// tells nothing about the records, so it is never treated as a change.
	Error string
}

// WatchQuestion validates a watched name and type and returns them in the
// form they are saved and asked in. An IP address is watched by its reverse
// (PTR) record.
func WatchQuestion(name, typ string) (string, string, error) {
	target, qtype, err := parseQuestion(name, typ)
	if err != nil {
		return "", "", err
	}
	switch engine.TypeName(qtype) {
	case "ANY", "AXFR", "IXFR", "OPT":
		return "", "", fmt.Errorf("%s cannot be watched; choose one record type", engine.TypeName(qtype))
	}
	return target.Input, engine.TypeName(qtype), nil
}

// watchState reads one response.
func watchState(q engine.Query, want string) WatchState {
	if !q.OK() {
		return WatchState{Error: q.Error}
	}
	if q.Rcode != "NOERROR" && q.Rcode != "NXDOMAIN" {
		return WatchState{Error: fmt.Sprintf("%s answered %s", q.Server, q.Rcode)}
	}
	st := WatchState{Status: q.Rcode, Values: []string{}}
	var alias []string
	for _, r := range q.Answers {
		switch r.Type {
		case want:
			st.Values = append(st.Values, r.Data)
		case "CNAME":
			alias = append(alias, "CNAME "+r.Data)
		}
	}
	// A name that is only an alias here, as on its own nameservers when the
	// target is in another zone, is watched by where the alias points.
	if len(st.Values) == 0 && q.Rcode == "NOERROR" {
		st.Values = alias
	}
	st.Values = sortedUnique(st.Values)
	if q.Rcode == "NOERROR" && len(st.Values) == 0 {
		st.Status = "NODATA"
	}
	return st
}

func sortedUnique(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// WatchCheck asks for a watched name once. source is the resolver to ask;
// nil means the system resolver. With the authoritative profile every one
// of the zone's nameservers is asked and their answers are pooled, so a
// change shows as soon as any of them serves it.
func WatchCheck(ctx context.Context, e *engine.Engine, name, typ string, source *engine.Profile) (WatchState, []engine.Query) {
	target, qtype, err := parseQuestion(name, typ)
	if err != nil {
		return WatchState{Error: err.Error()}, nil
	}
	want := engine.TypeName(qtype)
	p := engine.Profile{Name: "System", Kind: engine.KindSystem}
	if source != nil {
		p = *source
	}
	req := engine.Request{Name: target.Name, Type: qtype}

	if p.Kind != engine.KindAuthoritative {
		ups, err := e.Resolve(ctx, p)
		if err != nil {
			return WatchState{Error: err.Error()}, nil
		}
		q := e.ExchangeFirst(ctx, req, ups)
		q.Resolver, q.Tags = p.Name, []string{TagWatch}
		return watchState(q, want), []engine.Query{q}
	}

	_, servers, err := Authoritative(ctx, e, target.Name)
	if err != nil {
		return WatchState{Error: err.Error()}, nil
	}
	qs := make([]engine.Query, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := req
			r.Upstream = engine.Upstream{Transport: "udp", Addr: s.Addr}
			q := e.Exchange(ctx, r)
			q.Resolver, q.Tags = authPrefix+s.Host, []string{TagWatch}
			qs[i] = q
		}()
	}
	wg.Wait()

	pooled := WatchState{Values: []string{}}
	var errs []string
	answered, missing := 0, 0
	for _, q := range qs {
		st := watchState(q, want)
		if st.Error != "" {
			errs = append(errs, st.Error)
			continue
		}
		answered++
		if st.Status == "NXDOMAIN" {
			missing++
		}
		pooled.Values = append(pooled.Values, st.Values...)
	}
	if answered == 0 {
		return WatchState{Error: "none of the zone's nameservers gave a usable answer: " + strings.Join(sortedUnique(errs), "; ")}, qs
	}
	pooled.Values = sortedUnique(pooled.Values)
	switch {
	case len(pooled.Values) > 0:
		pooled.Status = "NOERROR"
	case missing == answered:
		pooled.Status = "NXDOMAIN"
	default:
		pooled.Status = "NODATA"
	}
	return pooled, qs
}
