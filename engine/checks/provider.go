package checks

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"dnsview/engine"
	"dnsview/external"
)

// Limits on a provider drift check, which asks the zone's own nameservers
// about every record set at the bulk rate.
const (
	// MaxProviderSets is how many record sets one run compares.
	MaxProviderSets = 300
	// maxDriftServers is how many of the zone's nameservers are asked about
	// each record set.
	maxDriftServers = 4
)

// TagDrift marks the questions of a provider drift check.
const TagDrift = "drift"

// What comparing one record set showed.
const (
	DriftMatch     = "match"
	DriftDiffers   = "differs"   // the nameservers serve something else
	DriftMissing   = "missing"   // the nameservers have no such record
	DriftUncertain = "uncertain" // differs, but the type's text form varies between sources
	DriftUnchecked = "unchecked" // no nameserver answered
	DriftSkipped   = "skipped"   // cannot be compared, or over the limit
)

// ProviderRequest asks for the provider view. With no zone it lists the
// account's domains; with one it compares that zone's records with the
// live answers.
type ProviderRequest struct {
	Zone string `json:"zone"`
}

// DriftRow is one record set at the provider beside what the zone's
// nameservers serve.
type DriftRow struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	State    string   `json:"state"`
	Provider []string `json:"provider"`
	Live     []string `json:"live"`
	// ProviderTTL and LiveTTL are compared only when the values match.
	ProviderTTL uint32 `json:"provider_ttl"`
	LiveTTL     uint32 `json:"live_ttl"`
	TTLDiffers  bool   `json:"ttl_differs"`
	// Differing are the nameservers whose answer was not the provider's.
	Differing []string `json:"differing"`
	Note      string   `json:"note,omitempty"`
}

// Provider runs the provider view. It only ever reads from the provider.
func Provider(ctx context.Context, e *engine.Engine, p external.Provider, req ProviderRequest, emit func(engine.Query)) (*engine.Result, error) {
	if strings.TrimSpace(req.Zone) == "" {
		return providerZones(ctx, p)
	}
	t, err := engine.ParseTarget(req.Zone)
	if err != nil {
		return nil, err
	}
	zone := strings.TrimSuffix(t.Name, ".")
	if t.IsIP || !strings.Contains(zone, ".") || strings.ContainsAny(zone, "*_") {
		return nil, fmt.Errorf("%q is not a domain name", req.Zone)
	}
	return providerDrift(ctx, e, p, zone, emit)
}

// ValidateProvider checks the input; nothing is sent until it passes.
func ValidateProvider(req ProviderRequest) error {
	if strings.TrimSpace(req.Zone) == "" {
		return nil
	}
	t, err := engine.ParseTarget(req.Zone)
	if err != nil {
		return err
	}
	zone := strings.TrimSuffix(t.Name, ".")
	if t.IsIP || !strings.Contains(zone, ".") || strings.ContainsAny(zone, "*_") {
		return fmt.Errorf("%q is not a domain name", req.Zone)
	}
	return nil
}

func providerZones(ctx context.Context, p external.Provider) (*engine.Result, error) {
	res := &engine.Result{Feature: "provider", Target: p.Name(), Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()
	rec := &external.Recorder{}
	ctx = rec.Attach(ctx)
	err := p.Check(ctx)
	var zones []external.Zone
	if err == nil {
		zones, err = p.Zones(ctx)
	}
	res.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Findings = append(res.Findings, engine.Finding{Severity: SevError, Title: fmt.Sprintf("Could not list the domains at %s", p.Name()),
			Explanation: capital(err.Error()) + ".",
			Plain:       fmt.Sprintf("The list of domains in the %s account could not be read. Check that the key saved for it is still valid and try again.", p.Name()),
			Evidence:    map[string]any{"provider": p.Name(), "requests": rec.Sent(), EvSources: sentSources("", rec.Sent(), capital(err.Error()))}})
		return res, nil
	}
	locked := 0
	for _, z := range zones {
		if !z.APIAccess {
			locked++
		}
	}
	expl := fmt.Sprintf("Read from %s with your API key. Choose a domain to compare its records there with what its nameservers serve. dnsview only reads; it has no way to change anything at %s.", p.Name(), p.Name())
	if locked > 0 {
		expl += fmt.Sprintf(" %s API access switched off at %s, so %s records cannot be listed until it is turned on there.",
			capital(plural(locked, "domain has", "domains have")), p.Name(), map[bool]string{true: "its", false: "their"}[locked == 1])
	}
	res.Findings = append(res.Findings, engine.Finding{Severity: SevInfo,
		Title:       fmt.Sprintf("%s at %s", capital(plural(len(zones), "domain", "domains")), p.Name()),
		Explanation: expl,
		Plain:       fmt.Sprintf("The %s account holds %s. Pick one to compare the settings saved there with what the internet actually sees. Nothing in the account is changed.", p.Name(), plural(len(zones), "domain", "domains")),
		Evidence:    map[string]any{"provider": p.Name(), "zones": zones, "requests": rec.Sent(), EvSources: sentSources("", rec.Sent(), capLines(zoneLines(zones), 50)...)}})
	return res, nil
}

// providerValue writes a provider record the way a DNS answer would.
func providerValue(r external.ProviderRecord) string {
	if r.Priority >= 0 && (r.Type == "MX" || r.Type == "SRV") {
		return fmt.Sprintf("%d %s", r.Priority, strings.TrimSpace(r.Content))
	}
	return strings.TrimSpace(r.Content)
}

func providerDrift(ctx context.Context, e *engine.Engine, p external.Provider, zone string, emit func(engine.Query)) (*engine.Result, error) {
	res := &engine.Result{Feature: "provider", Target: zone, Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()
	rec := &external.Recorder{}
	pctx := rec.Attach(ctx)
	c := &collector{emit: emit}
	finish := func() (*engine.Result, error) {
		if c.qs != nil {
			res.Queries = c.qs
		}
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}
	fail := func(title string, err error) (*engine.Result, error) {
		res.Findings = append(res.Findings, engine.Finding{Severity: SevError, Title: title, Explanation: capital(err.Error()) + ".",
			Plain:    fmt.Sprintf("The settings for %s could not be read from the %s account, so they could not be compared with what the internet sees. Try again, or check the key saved for the account.", zone, p.Name()),
			Evidence: map[string]any{"provider": p.Name(), "zone": zone, "requests": rec.Sent(), EvSources: sentSources("", rec.Sent(), capital(err.Error()))}})
		return finish()
	}

	records, err := p.Records(pctx, zone)
	if err != nil {
		return fail(fmt.Sprintf("Could not read the records of %s at %s", zone, p.Name()), err)
	}
	provNS, nsErr := p.Nameservers(pctx, zone)

	// Group the provider's records into record sets, in the provider's order.
	type key struct{ name, typ string }
	sets := map[key]*DriftRow{}
	var order []key
	for _, r := range records {
		k := key{r.Name, r.Type}
		row := sets[k]
		if row == nil {
			row = &DriftRow{Name: r.Name, Type: r.Type, State: DriftSkipped, Provider: []string{}, Live: []string{}, Differing: []string{}, ProviderTTL: r.TTL}
			sets[k] = row
			order = append(order, k)
		}
		row.Provider = append(row.Provider, providerValue(r))
	}

	found, servers, err := Authoritative(ctx, e, canon(zone))
	if err != nil {
		return fail(fmt.Sprintf("Could not find the nameservers of %s", zone), err)
	}
	if bare(found) != zone {
		return fail(fmt.Sprintf("%s is not delegated in the DNS", zone),
			fmt.Errorf("the nearest zone with nameservers is %s, so there are no live answers for %s to compare with", zoneLabel(found), zone))
	}
	liveNS := make([]string, len(servers))
	for i, s := range servers {
		liveNS[i] = s.Host
	}
	if len(servers) > maxDriftServers {
		servers = servers[:maxDriftServers]
	}

	// Ask every chosen nameserver about every record set, paced.
	type job struct {
		row    *DriftRow
		server Nameserver
	}
	var jobs []job
	asked := 0
	for _, k := range order {
		row := sets[k]
		qtype, terr := engine.ParseType(row.Type)
		_, nerr := engine.ParseTarget(row.Name)
		switch {
		case row.Type == "ALIAS":
			row.Note = "An ALIAS record is answered as the target's addresses, so it cannot be compared record for record."
			continue
		case terr != nil || nerr != nil || qtype == 0:
			row.Note = "dnsview cannot ask for this record type or name."
			continue
		case asked >= MaxProviderSets:
			row.Note = fmt.Sprintf("Over the limit of %d record sets for one run.", MaxProviderSets)
			continue
		}
		asked++
		row.State = DriftUnchecked
		for _, s := range servers {
			jobs = append(jobs, job{row, s})
		}
	}
	answers := make([]engine.Query, len(jobs))
	sent := make([]bool, len(jobs))
	var wg sync.WaitGroup
	tick := time.NewTicker(bulkInterval)
	defer tick.Stop()
send:
	for i, j := range jobs {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
				break send
			}
		}
		wg.Add(1)
		sent[i] = true
		go func() {
			defer wg.Done()
			qtype, _ := engine.ParseType(j.row.Type)
			q := e.Exchange(ctx, engine.Request{Name: canon(j.row.Name), Type: qtype, NoRecursion: true,
				Upstream: engine.Upstream{Transport: "udp", Addr: j.server.Addr}})
			q.Resolver, q.Tags = authPrefix+j.server.Host, []string{TagDrift}
			answers[i] = q
			c.add(q)
		}()
	}
	wg.Wait()

	for i, j := range jobs {
		if !sent[i] {
			continue
		}
		compareDrift(j.row, j.server.Host, answers[i])
	}

	// rowSources is what one record set's verdict rests on: the values the
	// provider holds, and each nameserver's answer.
	rowSources := func(row *DriftRow) []engine.Source {
		label := row.Name + " " + row.Type
		held := make([]string, len(row.Provider))
		for i, v := range row.Provider {
			held[i] = fmt.Sprintf("%s %d %s %s", row.Name, row.ProviderTTL, row.Type, v)
		}
		out := []engine.Source{srcNote(label+" at "+p.Name(), "Records held for "+zone, p.Name()+" API (https), read with your key", held...)}
		for i, j := range jobs {
			if j.row == row && sent[i] {
				out = append(out, srcFor(label+" as served", answers[i]))
			}
		}
		return out
	}
	labelled := map[string]*DriftRow{}
	for _, k := range order {
		labelled[sets[k].Name+" "+sets[k].Type] = sets[k]
	}
	sourcesOfSets := func(labels ...[]string) []engine.Source {
		var out []engine.Source
		for _, ls := range labels {
			for _, l := range ls {
				if row := labelled[l]; row != nil {
					out = append(out, rowSources(row)...)
				}
			}
		}
		return capSources(out)
	}

	rows := make([]DriftRow, 0, len(order))
	counts := map[string]int{}
	var differs, missing, uncertain, ttls []string
	for _, k := range order {
		row := sets[k]
		row.Differing = sortedUnique(row.Differing)
		label := row.Name + " " + row.Type
		switch row.State {
		case DriftDiffers:
			differs = append(differs, label)
		case DriftMissing:
			missing = append(missing, label)
		case DriftUncertain:
			uncertain = append(uncertain, label)
		case DriftMatch:
			if row.TTLDiffers {
				ttls = append(ttls, label)
			}
		}
		counts[row.State]++
		rows = append(rows, *row)
	}

	compared := counts[DriftMatch] + counts[DriftDiffers] + counts[DriftMissing] + counts[DriftUncertain]
	sev := SevOK
	title := fmt.Sprintf("All %s at %s match the live answers", plural(compared, "record set", "record sets"), p.Name())
	switch {
	case len(rows) == 0:
		sev, title = SevInfo, fmt.Sprintf("%s holds no records for %s", p.Name(), zone)
	case compared == 0:
		sev, title = SevWarn, "None of the record sets could be compared"
	case len(differs)+len(missing) > 0:
		sev = SevWarn
		title = fmt.Sprintf("%d of %s at %s %s not what the nameservers serve", len(differs)+len(missing), plural(compared, "record set", "record sets"), p.Name(),
			map[bool]string{true: "is", false: "are"}[len(differs)+len(missing) == 1])
	case compared == 1:
		title = fmt.Sprintf("The record set at %s matches the live answers", p.Name())
	}
	var parts []string
	for _, pt := range []struct{ key, text string }{
		{DriftMatch, "%d match"}, {DriftDiffers, "%d differ"}, {DriftMissing, "%d are missing from the nameservers"},
		{DriftUncertain, "%d may differ"}, {DriftUnchecked, "%d got no answer"}, {DriftSkipped, "%d were not compared"},
	} {
		if counts[pt.key] > 0 {
			parts = append(parts, fmt.Sprintf(pt.text, counts[pt.key]))
		}
	}
	expl := fmt.Sprintf("Each record set %s holds for %s was asked for at %s (%s). Result: %s. Only records the provider lists are compared; a record that exists on the nameservers alone cannot be seen without a zone transfer, which dnsview does not attempt.",
		p.Name(), zone, plural(len(servers), "of the zone's nameservers", "of the zone's nameservers"), join(nsHostsOf(servers)), strings.Join(parts, ", "))
	if len(rows) == 0 {
		expl = fmt.Sprintf("The %s account lists the domain but no DNS records for it. If its DNS is hosted elsewhere, that is expected.", p.Name())
	}
	plain := fmt.Sprintf("Everything saved for %s at %s is what the internet sees. The account and the live domain agree.", zone, p.Name())
	switch {
	case len(rows) == 0:
		plain = fmt.Sprintf("The %s account lists %s but holds no settings for it. That is expected if the domain's DNS is run by another company.", p.Name(), zone)
	case compared == 0:
		plain = fmt.Sprintf("None of the settings saved for %s at %s could be compared with the live domain, because its servers gave no usable answers. Try again later.", zone, p.Name())
	case len(differs)+len(missing) > 0:
		plain = fmt.Sprintf("%d of the settings saved for %s at %s %s not what the internet sees. A change made in the last few minutes may still be on its way; otherwise the domain may be run from somewhere else.", len(differs)+len(missing), zone, p.Name(),
			map[bool]string{true: "is", false: "are"}[len(differs)+len(missing) == 1])
	}
	res.Findings = append(res.Findings, engine.Finding{Severity: sev, Title: title, Explanation: expl, Plain: plain,
		Evidence: map[string]any{"provider": p.Name(), "zone": zone, "rows": rows, "counts": counts, "servers": nsHostsOf(servers), "requests": rec.Sent(),
			EvSources: append(sentSources("Requests to "+p.Name(), rec.Sent(), fmt.Sprintf("%s in %s for %s", plural(len(records), "record", "records"), plural(len(order), "record set", "record sets"), zone)), sourcesOfSets(allLabels(rows))...)}})

	if len(differs)+len(missing) > 0 {
		var ps []string
		if len(differs) > 0 {
			ps = append(ps, fmt.Sprintf("The nameservers serve different values for %s.", join(differs)))
		}
		if len(missing) > 0 {
			ps = append(ps, fmt.Sprintf("The nameservers have no record for %s.", join(missing)))
		}
		res.Findings = append(res.Findings, engine.Finding{Severity: SevWarn, Title: "Drift between the provider and the live zone",
			Explanation: strings.Join(ps, " ") + " A change made minutes ago may still be on its way to the nameservers. If not, the zone is being served from somewhere other than these records: check the nameserver comparison below.",
			Plain:       fmt.Sprintf("Some settings saved at %s are not live. If they were changed minutes ago, wait and run this again; if not, the domain is probably being served by a different company than the one holding these settings.", p.Name()),
			Evidence:    map[string]any{"differs": differs, "missing": missing, EvSources: sourcesOfSets(differs, missing)}})
	}

	// The nameservers the provider has set, against the ones in use.
	nsFrom := func() []engine.Source {
		out := []engine.Source{}
		if nsErr != nil {
			out = append(out, srcNote("Set at "+p.Name(), "Nameservers set for "+zone, p.Name()+" API (https), read with your key", capital(nsErr.Error())))
		} else {
			out = append(out, srcNote("Set at "+p.Name(), "Nameservers set for "+zone, p.Name()+" API (https), read with your key", orNothing(provNS)...))
		}
		return append(out, srcNote("In use", zone+" NS", "System resolver", orNothing(liveNS)...))
	}
	switch {
	case nsErr != nil:
		res.Findings = append(res.Findings, engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("Could not read the nameservers set at %s", p.Name()),
			Explanation: capital(nsErr.Error()) + ".",
			Plain:       fmt.Sprintf("%s did not say which DNS servers it has set for the domain, so that part could not be compared.", p.Name()),
			Evidence:    map[string]any{"live": liveNS, EvSources: nsFrom()}})
	default:
		sort.Strings(liveNS)
		only, extra := diff(provNS, liveNS), diff(liveNS, provNS)
		ev := map[string]any{"provider": provNS, "live": liveNS, EvSources: nsFrom()}
		if len(only) == 0 && len(extra) == 0 {
			res.Findings = append(res.Findings, engine.Finding{Severity: SevOK, Title: fmt.Sprintf("The nameservers set at %s are the ones in use", p.Name()),
				Explanation: fmt.Sprintf("%s has %s set for the domain, and the zone answers with the same list.", p.Name(), join(provNS)),
				Plain:       fmt.Sprintf("The DNS servers chosen in the %s account are the ones the domain really uses, so the settings there are the live ones.", p.Name()),
				Evidence:    ev})
		} else {
			var ps []string
			if len(only) > 0 {
				ps = append(ps, fmt.Sprintf("%s has %s set, which the zone does not list.", p.Name(), join(only)))
			}
			if len(extra) > 0 {
				ps = append(ps, fmt.Sprintf("The zone lists %s, which %s does not have set.", join(extra), p.Name()))
			}
			res.Findings = append(res.Findings, engine.Finding{Severity: SevWarn, Title: fmt.Sprintf("The nameservers set at %s differ from the ones in use", p.Name()),
				Explanation: strings.Join(ps, " ") + " If the domain's DNS is hosted somewhere else, the records at " + p.Name() + " are not the ones the world sees, and drift above is expected.",
				Plain:       fmt.Sprintf("The DNS servers chosen in the %s account are not the ones the domain really uses. If its DNS is run by another company, the settings at %s have no effect.", p.Name(), p.Name()),
				Evidence:    ev})
		}
	}

	if len(uncertain) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("%s may differ", capital(plural(len(uncertain), "record set", "record sets"))),
			Explanation: fmt.Sprintf("For %s the text %s gives is not the same as the text of the live answer. Records of these types are written in more than one way, so compare them by eye in the table.", join(uncertain), p.Name()),
			Plain:       fmt.Sprintf("%s could not be compared automatically because the same setting can be written in more than one way. Look at %s in the table to be sure they agree.", capital(plural(len(uncertain), "setting", "settings")), map[bool]string{true: "it", false: "them"}[len(uncertain) == 1]),
			Evidence:    map[string]any{"names": uncertain, EvSources: sourcesOfSets(uncertain)}})
	}
	if len(ttls) > 0 {
		res.Findings = append(res.Findings, engine.Finding{Severity: SevInfo, Title: fmt.Sprintf("%s with a different TTL", capital(plural(len(ttls), "record set", "record sets"))),
			Explanation: fmt.Sprintf("The values match, but the nameservers serve a different TTL from the one set at %s for %s. Some providers enforce a minimum TTL.", p.Name(), join(ttls)),
			Plain:       fmt.Sprintf("%s the right value but a different caching time from the one saved at %s. It affects only how quickly future changes spread, and some companies enforce a minimum.", capital(plural(len(ttls), "setting has", "settings have")), p.Name()),
			Evidence:    map[string]any{"names": ttls, EvSources: sourcesOfSets(ttls)}})
	}
	return finish()
}

func nsHostsOf(servers []Nameserver) []string {
	out := make([]string, len(servers))
	for i, s := range servers {
		out[i] = s.Host
	}
	return out
}

// compareDrift folds one nameserver's answer into a record set's row.
func compareDrift(row *DriftRow, host string, q engine.Query) {
	if !q.OK() || (q.Rcode != "NOERROR" && q.Rcode != "NXDOMAIN") {
		return
	}
	var live []string
	var ttl uint32
	take := func(rs []engine.Record) {
		for _, r := range rs {
			if canon(r.Name) != canon(row.Name) {
				continue
			}
			switch {
			case r.Type == row.Type:
				live = append(live, r.Data)
				ttl = r.TTL
			case r.Type == "CNAME":
				live = append(live, "CNAME "+r.Data)
			}
		}
	}
	take(q.Answers)
	if row.Type == "NS" && len(live) == 0 {
		// A delegation to another zone comes back in the authority section.
		take(q.Authority)
	}
	want, got := normSet(row.Type, row.Provider), normSet(row.Type, live)
	state := DriftMatch
	switch {
	case len(got) == 0:
		state = DriftMissing
	case !sameSet(want, got):
		state = DriftDiffers
		if !exactTypes[row.Type] {
			state = DriftUncertain
		}
	}
	if state != DriftMatch {
		row.Differing = append(row.Differing, host)
	}
	// The row shows the worst any nameserver said, and that server's answer.
	rank := map[string]int{DriftUnchecked: 0, DriftMatch: 1, DriftUncertain: 2, DriftMissing: 3, DriftDiffers: 4}
	if rank[state] > rank[row.State] {
		row.State = state
		row.Live = sortedUnique(live)
		row.LiveTTL = ttl
		row.TTLDiffers = state == DriftMatch && ttl != row.ProviderTTL && row.ProviderTTL != 0
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// zoneLines lists the domains a provider's account holds.
func zoneLines(zones []external.Zone) []string {
	out := make([]string, 0, len(zones))
	for _, z := range zones {
		out = append(out, z.Name)
	}
	if len(out) == 0 {
		out = []string{"No domains in the account"}
	}
	return out
}

// allLabels names every record set in a drift table.
func allLabels(rows []DriftRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Name + " " + r.Type
	}
	return out
}

// orNothing keeps a list of answer lines from being empty.
func orNothing(in []string) []string {
	if len(in) == 0 {
		return []string{"None"}
	}
	return in
}
