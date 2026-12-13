package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// TagSnapshot marks the questions a snapshot asks.
const TagSnapshot = "snapshot"

// snapshotTypes are the record types a snapshot reads at the name.
var snapshotTypes = [...]uint16{
	dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeTXT, dns.TypeNS, dns.TypeCAA, dns.TypeHTTPS, dns.TypeSOA,
}

// SnapshotTypeCount is the number of questions in a saved snapshot.
const SnapshotTypeCount = len(snapshotTypes)

// Where a snapshot's records were read.
const (
	SnapAuthoritative = "authoritative" // the zone's own nameservers
	SnapResolver      = "resolver"      // the system resolver, when they could not be found
)

// SnapshotRequest asks for the records published at a name. With Before
// set, the records are also compared with that earlier snapshot.
type SnapshotRequest struct {
	Name string `json:"name"`
	// Before is an earlier snapshot of the same name.
	Before *engine.Result `json:"-"`
}

// SnapRecord is one record a snapshot holds.
type SnapRecord struct {
	Type string `json:"type"`
	Data string `json:"data"`
	TTL  uint32 `json:"ttl"`
}

// Kinds of difference between two snapshots.
const (
	DiffSame    = "same"
	DiffAdded   = "added"
	DiffRemoved = "removed"
	DiffTTL     = "ttl"
)

// SnapDiff is one record as it stands in two snapshots.
type SnapDiff struct {
	Type      string `json:"type"`
	Data      string `json:"data"`
	State     string `json:"state"`
	TTLBefore uint32 `json:"ttl_before,omitempty"`
	TTLAfter  uint32 `json:"ttl_after,omitempty"`
}

// SnapshotTarget returns the canonical hostname used to save and find snapshots.
func SnapshotTarget(name string) (string, error) {
	t, err := engine.ParseTarget(name)
	if err != nil {
		return "", err
	}
	if t.IsIP {
		return "", fmt.Errorf("a snapshot is of a hostname's records, not an address; enter a name such as www.example.com")
	}
	return strings.TrimSuffix(t.Name, "."), nil
}

// ValidateSnapshot checks the input; nothing is sent until it passes.
func ValidateSnapshot(req SnapshotRequest) error {
	host, err := SnapshotTarget(req.Name)
	if err != nil {
		return err
	}
	if req.Before == nil {
		return nil
	}
	if req.Before.Feature != "snapshot" {
		return fmt.Errorf("the saved run to compare with is not a snapshot")
	}
	if !strings.EqualFold(req.Before.Target, host) {
		return fmt.Errorf("the earlier snapshot is of %s, not %s", req.Before.Target, host)
	}
	before, ok := snapshotOf(req.Before)
	if !ok || before.Records == nil {
		return fmt.Errorf("the earlier snapshot holds no records to compare with")
	}
	known := make(map[string]bool, SnapshotTypeCount)
	for _, t := range snapshotTypes {
		known[engine.TypeName(t)] = true
	}
	for _, t := range before.Unread {
		if !known[t] {
			return fmt.Errorf("invalid or repeated unread record type %q in the earlier snapshot", t)
		}
		delete(known, t)
	}
	if len(known) == 0 {
		return fmt.Errorf("the earlier snapshot has no readable record types. Choose a different snapshot")
	}
	return nil
}

// snapshotData is what a snapshot's first finding carries.
type snapshotData struct {
	Records []SnapRecord `json:"records"`
	Source  string       `json:"source"`
	Zone    string       `json:"zone"`
	Unread  []string     `json:"unread"`
	Sources []engine.Source
}

// snapshotOf reads the records out of a snapshot result, fresh or opened
// from history.
func snapshotOf(res *engine.Result) (snapshotData, bool) {
	var d snapshotData
	if res == nil || len(res.Findings) == 0 {
		return d, false
	}
	ev := res.Findings[0].Evidence
	if _, ok := ev["records"]; !ok {
		return d, false
	}
	data, err := json.Marshal(ev)
	if err != nil || json.Unmarshal(data, &d) != nil {
		return d, false
	}
	d.Sources = SourcesOf(res.Findings[0])
	return d, true
}

// Snapshot reads every common record type at a name from the zone's own
// nameservers, so no cache stands in between. With an earlier snapshot it
// also reports what has been added, removed or given a new TTL since.
func Snapshot(ctx context.Context, e *engine.Engine, req SnapshotRequest, emit func(engine.Query)) (*engine.Result, error) {
	if err := ValidateSnapshot(req); err != nil {
		return nil, err
	}
	host, _ := SnapshotTarget(req.Name)
	fqdn := canon(host)
	res := &engine.Result{Feature: "snapshot", Target: host, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	c := &collector{emit: emit}

	// Find who to ask.
	d := walkDelegation(ctx, e, c, fqdn, dns.TypeA)
	last := d.last()
	source, zone := SnapAuthoritative, last.Zone
	var system []engine.Upstream
	fellBack := ""
	if last.Kind == hopFailed {
		var err error
		if system, err = e.Resolve(ctx, engine.Profile{Name: "System", Kind: engine.KindSystem}); err != nil {
			return nil, fmt.Errorf("could not find the nameservers of %s (%s), and there is no system resolver to ask instead: %v", host, last.Why, err)
		}
		source, zone, fellBack = SnapResolver, "", last.Why
	}
	ask := func(t uint16) engine.Query {
		if source == SnapResolver {
			q := e.ExchangeFirst(ctx, engine.Request{Name: fqdn, Type: t}, system)
			q.Resolver, q.Tags = "System resolver", []string{TagSnapshot}
			c.add(q)
			return q
		}
		var q engine.Query
		for i := range last.Servers {
			if i == maxTries {
				break
			}
			addr, err := last.Servers[i].addr(ctx, e)
			if err != nil {
				continue
			}
			q = e.Exchange(ctx, engine.Request{Name: fqdn, Type: t, NoRecursion: true, Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
			q.Resolver, q.Tags = last.Servers[i].Host, []string{TagSnapshot}
			c.add(q)
			if q.OK() {
				return q
			}
		}
		if q.Question == "" {
			q = failedQuery("Nameservers of "+zoneLabel(zone), host+" "+engine.TypeName(t), "no nameserver has an address", TagSnapshot)
			c.add(q)
		}
		return q
	}

	records := []SnapRecord{}
	unread := []string{}
	var asked []engine.Source
	byType := map[string]engine.Source{}
	seen := map[string]bool{}
	for _, t := range snapshotTypes {
		name := engine.TypeName(t)
		q := ask(t)
		s := srcIf(q, "", func(r engine.Record) bool { return canon(r.Name) == fqdn && (r.Type == name || r.Type == "CNAME") })
		asked = append(asked, s)
		byType[name] = s
		if !q.OK() || (q.Rcode != "NOERROR" && q.Rcode != "NXDOMAIN") {
			unread = append(unread, name)
			continue
		}
		for _, r := range q.Answers {
			// An alias answers every question about its name; it is kept once.
			if canon(r.Name) != fqdn || (r.Type != name && r.Type != "CNAME") || seen[r.Type+"\x00"+r.Data] {
				continue
			}
			seen[r.Type+"\x00"+r.Data] = true
			records = append(records, SnapRecord{Type: r.Type, Data: r.Data, TTL: r.TTL})
		}
	}
	order := map[string]int{}
	for i, t := range snapshotTypes {
		order[engine.TypeName(t)] = i
	}
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].Type != records[j].Type {
			return order[records[i].Type] < order[records[j].Type]
		}
		return records[i].Data < records[j].Data
	})
	res.Queries = c.qs

	types := map[string]bool{}
	for _, r := range records {
		types[r.Type] = true
	}
	from := "the nameservers of " + zoneLabel(zone)
	if source == SnapResolver {
		from = "the system resolver"
	}
	head := engine.Finding{Code: "snapshot.capture.records", Coverage: &engine.Coverage{Unit: "record_types", Answered: SnapshotTypeCount - len(unread), Requested: SnapshotTypeCount}, Severity: SevOK,
		Title:       fmt.Sprintf("Snapshot of %s: %s of %s", host, plural(len(records), "record", "records"), plural(len(types), "type", "types")),
		Explanation: fmt.Sprintf("Read from %s on %s. Make the change, then compare with this snapshot to see exactly what differs.", from, res.Started.Format("2 January 2006 at 15:04 UTC")),
		Plain:       fmt.Sprintf("A copy of the %s that %s publishes now has been saved. Make your change, then compare with this copy to see what is different.", plural(len(records), "setting", "settings"), host),
		Evidence:    map[string]any{"records": records, "source": source, "zone": bare(zone), "unread": unread, EvSources: asked}}
	if len(records) == 0 {
		head.Severity = SevInfo
		head.Code = "snapshot.capture.empty"
		head.Title = fmt.Sprintf("Snapshot of %s: no records", host)
		head.Explanation = fmt.Sprintf("Read from %s on %s. There is nothing at this name now; a later comparison will show whatever is added.", from, res.Started.Format("2 January 2006 at 15:04 UTC"))
		head.Plain = fmt.Sprintf("%s has nothing published at the moment, and that has been saved. A later comparison will show anything that gets added.", host)
	}
	if len(unread) == len(snapshotTypes) {
		head.Severity = SevError
		head.Code = "snapshot.capture.failed"
		head.Title = fmt.Sprintf("Could not read the records of %s", host)
		head.Explanation = fmt.Sprintf("None of the questions put to %s got a usable answer, so this is not a snapshot to compare with.", from)
		head.Plain = fmt.Sprintf("The settings of %s could not be read, so no usable copy was saved. Check the name and your connection, then take the snapshot again.", host)
	}
	res.Findings = append(res.Findings, head)
	if source == SnapResolver {
		res.Findings = append(res.Findings, engine.Finding{Code: "snapshot.source.resolver", Severity: SevWarn,
			Title:       "Read through the system resolver, not the zone's nameservers",
			Explanation: capital(fellBack) + ". The resolver may be answering from its cache, so a change can take up to the record's TTL to show here, and the TTLs are the time left in the cache and are not compared.",
			Plain:       "The domain's own servers could not be asked, so this copy was read through this Mac's usual DNS service. It may be slightly out of date, so a very recent change might not show yet.",
			Evidence:    map[string]any{EvSources: walkSources(d, c.qs)}})
	}
	if len(unread) > 0 && len(unread) < len(snapshotTypes) {
		var failed []engine.Source
		for _, t := range unread {
			failed = append(failed, byType[t])
		}
		res.Findings = append(res.Findings, engine.Finding{Code: "snapshot.capture.incomplete", Severity: SevWarn,
			Title:       fmt.Sprintf("%s could not be read", capital(plural(len(unread), "record type", "record types"))),
			Explanation: fmt.Sprintf("The questions for %s got no usable answer, so the snapshot says nothing about them and a comparison leaves them out.", join(unread)),
			Plain:       fmt.Sprintf("%d of the %d kinds of setting could not be read, so this copy is incomplete and a comparison will leave those out. Take the snapshot again for a full copy.", len(unread), len(snapshotTypes)),
			Evidence:    map[string]any{"types": unread, EvSources: failed}})
	}

	if req.Before != nil {
		before, _ := snapshotOf(req.Before)
		now := snapshotData{Records: records, Source: source, Unread: unread}
		res.Findings = append(compareSnapshots(host, req.Before.Started, before, now, byType), res.Findings[1:]...)
		// The new records ride on the first finding, so this run can be
		// the "before" of a later comparison.
		for k, v := range head.Evidence {
			if k != EvSources {
				res.Findings[0].Evidence[k] = v
			}
		}
	}
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}

// soaSerialOf picks the serial out of an SOA record's data.
func soaSerialOf(data string) (serial, rest string) {
	f := strings.Fields(data)
	if len(f) != 7 {
		return "", data
	}
	return f[2], strings.Join(append(append([]string{}, f[:2]...), f[3:]...), " ")
}

// compareSnapshots reports what differs between two snapshots of a name.
// The first finding is the headline and carries every record's state.
func compareSnapshots(host string, taken time.Time, before, now snapshotData, current map[string]engine.Source) []engine.Finding {
	when := taken.UTC().Format("2 January 2006 at 15:04 UTC")
	skip := map[string]bool{}
	for _, t := range append(append([]string{}, before.Unread...), now.Unread...) {
		skip[t] = true
	}
	compareTTL := before.Source == SnapAuthoritative && now.Source == SnapAuthoritative
	// What the earlier snapshot was told, for each record type.
	earlier := func(t string) engine.Source {
		s := engine.Source{For: "Before", Asked: host + " " + t, Of: "The snapshot taken on " + when, Answer: []string{}}
		for _, old := range before.Sources {
			if old.Asked == s.Asked && old.Of != "" {
				s.Of = old.Of + ", in the snapshot taken on " + when
			}
		}
		for _, r := range before.Records {
			if r.Type == t {
				s.Answer = append(s.Answer, fmt.Sprintf("%s. %d %s %s", host, r.TTL, r.Type, r.Data))
			}
		}
		if len(s.Answer) == 0 {
			s.Answer = []string{"No " + t + " record"}
		}
		return s
	}
	latest := func(t string) engine.Source {
		s := current[t]
		s.For = "Now"
		if t == "CNAME" || s.Asked == "" {
			return s
		}
		// An alias is listed under CNAME, not under every type it answered.
		var keep []string
		for _, a := range s.Answer {
			if !strings.Contains(a, " CNAME ") {
				keep = append(keep, a)
			}
		}
		if len(keep) == 0 {
			keep = []string{"No " + t + " record"}
		}
		s.Answer = keep
		return s
	}

	diff := []SnapDiff{}
	old := map[string]SnapRecord{}
	for _, r := range before.Records {
		old[r.Type+"\x00"+r.Data] = r
	}
	nowHas := map[string]bool{}
	for _, r := range now.Records {
		nowHas[r.Type+"\x00"+r.Data] = true
	}
	var serialWas, serialIs string
	for _, r := range before.Records {
		if r.Type == "SOA" {
			serialWas, _ = soaSerialOf(r.Data)
		}
	}
	changed := map[string]bool{}
	ttlChanged := map[string]bool{}
	add := func(d SnapDiff) {
		diff = append(diff, d)
		switch d.State {
		case DiffAdded, DiffRemoved:
			changed[d.Type] = true
		case DiffTTL:
			ttlChanged[d.Type] = true
		}
	}
	for _, r := range now.Records {
		if skip[r.Type] {
			continue
		}
		if r.Type == "SOA" {
			serialIs, _ = soaSerialOf(r.Data)
		}
		o, was := old[r.Type+"\x00"+r.Data]
		switch {
		case !was:
			add(SnapDiff{Type: r.Type, Data: r.Data, State: DiffAdded, TTLAfter: r.TTL})
		case compareTTL && o.TTL != r.TTL:
			add(SnapDiff{Type: r.Type, Data: r.Data, State: DiffTTL, TTLBefore: o.TTL, TTLAfter: r.TTL})
		default:
			add(SnapDiff{Type: r.Type, Data: r.Data, State: DiffSame, TTLBefore: o.TTL, TTLAfter: r.TTL})
		}
	}
	for _, r := range before.Records {
		if !skip[r.Type] && !nowHas[r.Type+"\x00"+r.Data] {
			add(SnapDiff{Type: r.Type, Data: r.Data, State: DiffRemoved, TTLBefore: r.TTL})
		}
	}
	// Keep each type's records together, removed ones beside the rest.
	typeOrder := map[string]int{}
	for i, t := range snapshotTypes {
		typeOrder[engine.TypeName(t)] = i
	}
	sort.SliceStable(diff, func(i, j int) bool { return typeOrder[diff[i].Type] < typeOrder[diff[j].Type] })
	// An SOA record that differs only in its serial is the zone having been
	// edited, not a change at this name: it gets a note of its own.
	serialOnly := false
	if changed["SOA"] && serialWas != "" && serialIs != "" && serialWas != serialIs {
		var a, b string
		for _, r := range before.Records {
			if r.Type == "SOA" {
				_, a = soaSerialOf(r.Data)
			}
		}
		for _, r := range now.Records {
			if r.Type == "SOA" {
				_, b = soaSerialOf(r.Data)
			}
		}
		if a == b {
			serialOnly = true
			delete(changed, "SOA")
		}
	}

	var out []engine.Finding
	var added, removed, ttls int
	for _, d := range diff {
		if d.Type == "SOA" && serialOnly {
			continue
		}
		switch d.State {
		case DiffAdded:
			added++
		case DiffRemoved:
			removed++
		case DiffTTL:
			ttls++
		}
	}
	// list gives the records of one type in one state, written without
	// the trailing dot a hostname carries in DNS.
	list := func(t, state string) []string {
		var v []string
		for _, d := range diff {
			if d.Type == t && d.State == state {
				v = append(v, strings.TrimSuffix(d.Data, "."))
			}
		}
		return v
	}
	for _, tt := range snapshotTypes {
		t := engine.TypeName(tt)
		if !changed[t] {
			continue
		}
		was, is := append(list(t, DiffRemoved), list(t, DiffSame)...), append(list(t, DiffAdded), list(t, DiffSame)...)
		was, is = append(was, list(t, DiffTTL)...), append(is, list(t, DiffTTL)...)
		sort.Strings(was)
		sort.Strings(is)
		f := engine.Finding{Code: "snapshot.records.changed", Severity: SevInfo, Evidence: map[string]any{"type": t, "before": was, "after": is, "added": list(t, DiffAdded), "removed": list(t, DiffRemoved),
			EvSources: []engine.Source{earlier(t), latest(t)}}}
		switch {
		case len(was) == 0:
			f.Code = "snapshot.records.added"
			f.Title = fmt.Sprintf("%s added: %s", plural(len(is), t+" record", t+" records"), strings.Join(is, ", "))
			f.Explanation = fmt.Sprintf("There was no %s record at %s in the earlier snapshot.", t, host)
			f.Plain = fmt.Sprintf("%s now has %s that it did not have before.", host, plural(len(is), plainKind(t)+" entry", plainKind(t)+" entries"))
		case len(is) == 0:
			f.Code = "snapshot.records.removed"
			f.Title = fmt.Sprintf("%s removed: %s", plural(len(was), t+" record", t+" records"), strings.Join(was, ", "))
			f.Explanation = fmt.Sprintf("%s has no %s record now.", host, t)
			f.Plain = fmt.Sprintf("%s no longer has the %s it had before.", host, plural(len(was), plainKind(t)+" entry", plainKind(t)+" entries"))
		default:
			f.Title = fmt.Sprintf("%s records changed", t)
			f.Explanation = fmt.Sprintf("Before: %s. Now: %s.", strings.Join(was, ", "), strings.Join(is, ", "))
			f.Plain = fmt.Sprintf("The %s entries of %s are different from before: there were %d and there are now %d.", plainKind(t), host, len(was), len(is))
		}
		if t == "CNAME" {
			var from, to *service
			for _, v := range was {
				from = serviceByAlias(v)
			}
			for _, v := range is {
				to = serviceByAlias(v)
			}
			switch {
			case from != nil && to != nil && from.Name != to.Name:
				f.Explanation += fmt.Sprintf(" The name has moved from %s to %s, going by dnsview's built-in list.", from.Name, to.Name)
				f.Plain += fmt.Sprintf(" The name has moved from %s to %s.", from.Name, to.Name)
			case to != nil && from == nil:
				f.Explanation += fmt.Sprintf(" The new alias belongs to %s, going by dnsview's built-in list.", to.Name)
				f.Plain += fmt.Sprintf(" It now points at %s.", to.Name)
			case from != nil && to == nil:
				f.Explanation += fmt.Sprintf(" The old alias belonged to %s, going by dnsview's built-in list.", from.Name)
				f.Plain += fmt.Sprintf(" It used to point at %s.", from.Name)
			}
		}
		out = append(out, f)
	}
	if ttls > 0 {
		var lines []string
		var srcs []engine.Source
		for _, tt := range snapshotTypes {
			t := engine.TypeName(tt)
			if !ttlChanged[t] || (t == "SOA" && serialOnly) {
				continue
			}
			srcs = append(srcs, earlier(t), latest(t))
			for _, d := range diff {
				if d.Type == t && d.State == DiffTTL {
					lines = append(lines, fmt.Sprintf("%s %s from %d to %d seconds", t, strings.TrimSuffix(d.Data, "."), d.TTLBefore, d.TTLAfter))
				}
			}
		}
		if len(lines) > 0 {
			out = append(out, engine.Finding{Code: "snapshot.ttl.changed", Severity: SevInfo,
				Title:       fmt.Sprintf("%s changed on %s", capital(plural(len(lines), "TTL", "TTLs")), plural(len(lines), "record that is otherwise the same", "records that are otherwise the same")),
				Explanation: capital(strings.Join(lines, "; ")) + ". A TTL is how long resolvers keep the answer before asking again.",
				Plain:       fmt.Sprintf("How long answers are remembered has changed for %s. The values themselves are the same, so nothing points anywhere new.", plural(len(lines), "entry", "entries")),
				Evidence:    map[string]any{"ttl_changes": lines, EvSources: srcs}})
		} else {
			ttls = 0
		}
	}
	if serialOnly {
		out = append(out, engine.Finding{Code: "snapshot.serial.changed", Severity: SevInfo,
			Title:       fmt.Sprintf("The zone's serial moved from %s to %s", serialWas, serialIs),
			Explanation: "The serial is the zone's version number, so the zone has been edited since the earlier snapshot. That alone is not a change at this name; any that were made are listed above.",
			Plain:       "The domain's settings have been edited somewhere since the earlier copy. That alone does not change this name.",
			Evidence:    map[string]any{"serial_before": serialWas, "serial_after": serialIs, EvSources: []engine.Source{earlier("SOA"), latest("SOA")}}})
	}

	head := engine.Finding{Code: "snapshot.comparison.unchanged", Coverage: &engine.Coverage{Unit: "record_types", Answered: SnapshotTypeCount - len(skip), Requested: SnapshotTypeCount}, Severity: SevOK, Evidence: map[string]any{"diff": diff, "before_started": taken.UTC(), "added": added, "removed": removed, "ttl_changed": ttls, "skipped": keys(skip)}}
	var all []engine.Source
	for _, tt := range snapshotTypes {
		t := engine.TypeName(tt)
		// Include empty answers as evidence even when there are no diff rows.
		// An unread earlier answer must never be labelled as an absent record.
		if !skip[t] {
			all = append(all, earlier(t), latest(t))
		} else {
			all = append(all, current[t])
		}
	}
	head.Evidence[EvSources] = all
	if len(skip) == len(snapshotTypes) {
		head.Severity = SevError
		head.Code = "snapshot.comparison.unavailable"
		head.Title = "Unable to compare snapshots of " + host
		head.Explanation = "No record type was read successfully in both snapshots. Check the answers below and try again."
		head.Plain = "The two copies have no settings that could be checked in both. Try again before drawing conclusions about changes."
		return []engine.Finding{head}
	}
	if added+removed+ttls == 0 {
		head.Title = fmt.Sprintf("Nothing has changed at %s since %s", host, when)
		head.Explanation = "The records match the earlier snapshot."
		head.Plain = "The settings match the earlier copy."
		if len(now.Records) == 0 {
			head.Explanation = "Neither snapshot contained any records at this name."
			head.Plain = "Both checks found no published settings for this name."
		}
		if serialOnly {
			head.Explanation = "The records at this name are the same as in the earlier snapshot, though the zone has been edited elsewhere."
		}
	} else {
		var parts []string
		if added > 0 {
			parts = append(parts, fmt.Sprintf("%d added", added))
		}
		if removed > 0 {
			parts = append(parts, fmt.Sprintf("%d removed", removed))
		}
		if ttls > 0 {
			parts = append(parts, plural(ttls, "TTL changed", "TTLs changed"))
		}
		head.Severity = SevInfo
		head.Code = "snapshot.comparison.changed"
		head.Title = fmt.Sprintf("%s has changed since %s: %s", host, when, strings.Join(parts, ", "))
		head.Plain = fmt.Sprintf("The settings of %s are different from the copy saved on %s: %d added, %d removed and %d kept with a new remembering time. The lines below say which.", host, when, added, removed, ttls)
		head.Explanation = "The findings below say what differs, record type by record type. Both snapshots were read without a cache in between, so this is what the zone publishes, not what a resolver still remembers."
		if !compareTTL {
			head.Explanation = "The findings below say what differs, record type by record type. One of the two snapshots was read through the system resolver, so TTLs are not compared and a recent change may not show yet."
		}
	}
	if len(skip) > 0 {
		head.Code = "snapshot.comparison.partial"
		head.Severity = SevWarn
		if added+removed+ttls == 0 {
			head.Title = "Incomplete comparison of " + host
			head.Explanation = "No changes were found among the record types read in both snapshots."
			head.Plain = "The settings that could be checked in both copies match."
		} else {
			head.Title = "Incomplete comparison: " + head.Title
		}
		head.Explanation += " Record types excluded because a read failed in one or both snapshots: " + join(keys(skip)) + "."
		head.Plain += fmt.Sprintf(" We could only compare %d of the %d kinds of setting.", len(snapshotTypes)-len(skip), len(snapshotTypes))
	}
	return append([]engine.Finding{head}, out...)
}

// plainKind names a record type for someone who does not work with DNS.
func plainKind(t string) string {
	switch t {
	case "A", "AAAA":
		return "address"
	case "CNAME":
		return "alias"
	case "MX":
		return "mail server"
	case "NS":
		return "nameserver"
	case "TXT":
		return "text"
	case "CAA":
		return "certificate permission"
	case "HTTPS":
		return "connection hint"
	case "SOA":
		return "zone details"
	}
	return "other"
}
