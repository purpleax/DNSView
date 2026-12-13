package checks

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
	"dnsview/external"
)

// Regional propagation defaults, from SPEC.md (Defaults and external
// services): 20 probes a round, a round every 5 minutes, for at most 24
// hours. Globalping counts one test for each probe, so 12 rounds an hour
// use 240 of the 250 tests an hour allowed without a token.
const (
	RegionalInterval = 5 * time.Minute
	RegionalMaxAge   = 24 * time.Hour
)

// RegionalProbes is how the 20 probes are spread over the continents.
var RegionalProbes = []external.GPLocation{
	{Continent: "AF", Limit: 3}, {Continent: "AS", Limit: 4}, {Continent: "EU", Limit: 4},
	{Continent: "NA", Limit: 4}, {Continent: "OC", Limit: 2}, {Continent: "SA", Limit: 3},
}

// Regions are the table's groups, in the order SPEC.md lists them.
var Regions = []string{"Oceania", "Asia", "Europe", "North America", "South America", "Africa"}

var continentRegion = map[string]string{"OC": "Oceania", "AS": "Asia", "EU": "Europe", "NA": "North America", "SA": "South America", "AF": "Africa"}

// The groups for vantage points that are not probes.
const (
	RegionResolvers     = "Public resolvers"
	RegionAuthoritative = "Authoritative"
)

// regionalResolvers are the public resolvers asked directly.
var regionalResolvers = []string{"google", "quad9", "opendns"}

// TagRegional marks the questions dnsview itself sends in a regional round.
const TagRegional = "regional"

// What a vantage point returned.
const (
	PointNew   = "new"   // the expected value
	PointOld   = "old"   // an answer without the expected value
	PointError = "error" // an error or no answer
)

// RegionalRequest asks which vantage points return a record's new value.
type RegionalRequest struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Expected is the new value, written as it is in the zone. When it is
	// empty the new value is whatever the zone's own nameservers return.
	Expected string `json:"expected"`
	// MovedTo is the cutover watch: in place of one exact value, where the
	// name should now lead. It is a CDN or hosting service on the built-in
	// list, a hostname the name should be an alias of, or a network such
	// as 203.0.113.0/24 its addresses should be in. Not with Expected.
	MovedTo string `json:"moved_to"`
	// Since is when the re-checks began; zero for a single round.
	Since time.Time `json:"-"`
	// OldTTL is the longest TTL seen on an old answer in earlier rounds.
	OldTTL uint32 `json:"-"`
	// Progress holds the earlier rounds of the same run, oldest first. Each
	// round's result carries the progress so far, so the chart is saved to
	// history with it.
	Progress []RegionalRound `json:"-"`
}

// RegionalPoint is one vantage point of a round.
type RegionalPoint struct {
	// Kind is "probe", "resolver" or "authoritative".
	Kind    string `json:"kind"`
	Label   string `json:"label"`
	Region  string `json:"region"`
	Country string `json:"country,omitempty"`
	City    string `json:"city,omitempty"`
	Network string `json:"network,omitempty"`
	// Lat and Lon place a probe on the map.
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	HasPos bool    `json:"has_pos"`
	State  string  `json:"state"`
	// Status is the response code, or NODATA.
	Status string   `json:"status"`
	Answer []string `json:"answer"`
	// TTL is how long the answer may still be cached, when it came with one.
	TTL      uint32 `json:"ttl"`
	HasTTL   bool   `json:"has_ttl"`
	Resolver string `json:"resolver,omitempty"`
	Error    string `json:"error,omitempty"`

	// answered marks a point that gave an answer to judge, and aliases are
	// the names its answer passed through.
	answered bool
	aliases  []string
	// source is the question this point's answer came from, for findings.
	source engine.Source
}

// RegionRow is one line of the table by region.
type RegionRow struct {
	Region string `json:"region"`
	Total  int    `json:"total"`
	New    int    `json:"new"`
	Old    int    `json:"old"`
	Errors int    `json:"errors"`
	// Pct is the share of the points that answered which returned the new
	// value; -1 when none answered.
	Pct int `json:"pct"`
}

// RegionalRound is the outcome of one round, for the re-check timer and the
// progress chart.
type RegionalRound struct {
	At      time.Time      `json:"at"`
	Overall int            `json:"overall"`
	Regions map[string]int `json:"regions"`
	New     int            `json:"new"`
	Old     int            `json:"old"`
	Errors  int            `json:"errors"`
	// Requested includes public resolvers and the probe quota. Missing
	// probe reports are distinct from results that explicitly failed.
	Requested      int `json:"requested"`
	ProbeRequested int `json:"probe_requested"`
	ProbeAnswered  int `json:"probe_answered"`
	// Done requires agreement among all usable replies, including a probe.
	Done bool `json:"done"`
	// Expected is the new value the round looked for, and FromNameservers
	// says it was read from the zone's nameservers and not typed in.
	Expected        string `json:"expected"`
	FromNameservers bool   `json:"from_nameservers"`
	// OldTTL is the longest TTL seen on an old answer so far.
	OldTTL uint32 `json:"old_ttl"`
	// WorstCase is when the last cache that could hold the old value must
	// have let it go. Nil when that cannot be worked out.
	WorstCase *time.Time `json:"worst_case"`
	// Paused is set when Globalping's allowance is used up: when to try
	// again, and Globalping's message.
	Paused      *time.Time `json:"paused"`
	PausedWhy   string     `json:"paused_why,omitempty"`
	ProbesAsked bool       `json:"probes_asked"`
}

// parseRegional validates the request. Nothing is sent until it passes.
func parseRegional(req RegionalRequest) (engine.Target, uint16, string, error) {
	target, qtype, err := parseQuestion(req.Name, req.Type)
	if err != nil {
		return target, 0, "", err
	}
	tname := engine.TypeName(qtype)
	ok := false
	for _, t := range external.GPTypes {
		ok = ok || t == tname
	}
	if !ok {
		return target, 0, "", fmt.Errorf("regional propagation can check %s records; %s is not one of them", strings.Join(external.GPTypes, ", "), tname)
	}
	exp := strings.TrimSpace(req.Expected)
	if strings.TrimSpace(req.MovedTo) != "" {
		if exp != "" {
			return target, 0, "", fmt.Errorf("enter either the exact new value or where the name is moving to, not both")
		}
		if tname != "A" && tname != "AAAA" && tname != "CNAME" {
			return target, 0, "", fmt.Errorf("watching for a move to a new host works with A, AAAA and CNAME records, not %s", tname)
		}
		if _, err := movedReference(req.MovedTo); err != nil {
			return target, 0, "", err
		}
		return target, qtype, "", nil
	}
	switch {
	case exp == "":
		// The zone's nameservers supply the new value.
		return target, qtype, "", nil
	case len(exp) > 2000 || strings.ContainsAny(exp, "\r\n"):
		return target, 0, "", fmt.Errorf("the expected value must be one line of at most 2000 characters")
	}
	if tname == "A" || tname == "AAAA" {
		ip, err := netip.ParseAddr(exp)
		if err != nil || ip.Is4() != (tname == "A") {
			return target, 0, "", fmt.Errorf("%q is not an %s address", exp, map[bool]string{true: "IPv4", false: "IPv6"}[tname == "A"])
		}
	}
	return target, qtype, normValue(tname, exp), nil
}

// ValidateRegional checks a request; nothing is sent until it passes.
func ValidateRegional(req RegionalRequest) error {
	_, _, _, err := parseRegional(req)
	return err
}

// reference is the new value a round looks for.
type reference struct {
	// values are the record values that count as new, normalised.
	values map[string]bool
	// aliases are alias targets that count as new: a name that is an alias
	// into another zone has propagated once a resolver follows that alias,
	// whatever addresses lie behind it.
	aliases map[string]bool
	// empty means the new state is that the record is gone.
	empty bool
	// service, when set, is a CDN or hosting service: an answer that
	// passes through an alias belonging to it counts as new.
	service string
	// prefix, when valid, is a network: an address inside it counts as new.
	prefix netip.Prefix
	// text is the new value as shown to the user.
	text string
}

// movedReference reads the destination of a cutover watch: a service on
// the built-in list, a network, or a hostname to be aliased to.
func movedReference(in string) (reference, error) {
	in = strings.TrimSpace(in)
	if svc := serviceNamed(in); svc != nil {
		if len(svc.Suffixes) == 0 {
			return reference{}, fmt.Errorf("dnsview knows %s by its networks only, not by a hostname its customers alias to; enter the hostname or network it gave you instead", svc.Name)
		}
		return reference{service: svc.Name, text: "an alias that belongs to " + svc.Name}, nil
	}
	if strings.Contains(in, "/") {
		p, err := netip.ParsePrefix(in)
		if err != nil || p.Bits() == 0 {
			return reference{}, fmt.Errorf("%q is not a network such as 203.0.113.0/24", in)
		}
		p = p.Masked()
		return reference{prefix: p, text: "an address in " + p.String()}, nil
	}
	if ip, err := netip.ParseAddr(in); err == nil {
		return reference{values: map[string]bool{ip.String(): true}, text: ip.String()}, nil
	}
	t, err := engine.ParseTarget(in)
	if err != nil || !strings.Contains(strings.TrimSuffix(t.Name, "."), ".") {
		return reference{}, fmt.Errorf("%q is not a service dnsview knows, a hostname or a network; pick a provider or enter the hostname it gave you", in)
	}
	host := hostValue(t.Name)
	return reference{aliases: map[string]bool{host: true}, values: map[string]bool{host: true}, text: "an alias of " + host}, nil
}

// typedReference is the new value the user entered.
func typedReference(expected, shown string) reference {
	return reference{values: map[string]bool{expected: true}, text: shown}
}

// nameserverReference reads the new value from what the zone's own
// nameservers returned: the answer most of them gave.
func nameserverReference(auth []RegionalPoint, tname string) (reference, bool) {
	type group struct {
		ref   reference
		count int
	}
	groups := map[string]*group{}
	var order []string
	for _, p := range auth {
		if !p.answered {
			continue
		}
		ref := reference{values: map[string]bool{}, aliases: map[string]bool{}}
		var shown []string
		for _, v := range p.Answer {
			if !strings.HasPrefix(v, "CNAME ") || tname == "CNAME" {
				ref.values[normValue(tname, v)] = true
			}
			shown = append(shown, v)
		}
		for _, a := range p.aliases {
			ref.aliases[a] = true
		}
		ref.empty = len(p.Answer) == 0
		ref.text = strings.Join(shown, ", ")
		if ref.empty {
			ref.text = "no record"
		}
		key := ref.text + "\n" + strings.Join(p.aliases, "\n")
		if groups[key] == nil {
			groups[key] = &group{ref: ref}
			order = append(order, key)
		}
		groups[key].count++
	}
	var best *group
	for _, k := range order {
		if best == nil || groups[k].count > best.count {
			best = groups[k]
		}
	}
	if best == nil {
		return reference{}, false
	}
	return best.ref, true
}

// judge sets the state of a point that answered.
func judge(p *RegionalPoint, tname string, ref reference) {
	if !p.answered {
		return
	}
	p.State = PointOld
	if ref.empty {
		if len(p.Answer) == 0 {
			p.State = PointNew
		}
		return
	}
	for _, v := range p.Answer {
		if ref.values[normValue(tname, v)] {
			p.State = PointNew
		}
	}
	for _, a := range p.aliases {
		if ref.aliases[a] {
			p.State = PointNew
		}
		if svc := serviceByAlias(a); ref.service != "" && svc != nil && svc.Name == ref.service {
			p.State = PointNew
		}
	}
	// An answer that is only an alias is written "CNAME target".
	for _, v := range p.Answer {
		host := hostValue(strings.TrimPrefix(v, "CNAME "))
		if ref.aliases[host] {
			p.State = PointNew
		}
		if svc := serviceByAlias(host); ref.service != "" && svc != nil && svc.Name == ref.service && (tname == "CNAME" || strings.HasPrefix(v, "CNAME ")) {
			p.State = PointNew
		}
		if ip, err := netip.ParseAddr(v); err == nil && ref.prefix.IsValid() && ref.prefix.Contains(ip) {
			p.State = PointNew
		}
	}
}

// answered records what a point returned, to be judged once the new value
// is known.
func (p *RegionalPoint) took(recs []engine.Record, values []string) {
	p.Answer = sortedUnique(values)
	p.answered = true
	for _, r := range recs {
		if r.Type == "CNAME" {
			p.aliases = append(p.aliases, hostValue(r.Data))
		}
	}
	sort.Strings(p.aliases)
}

// answerValues picks the values of the wanted type out of an answer, or the
// alias when the answer is only an alias. ttl is the lowest TTL among them.
func answerValues(recs []engine.Record, want string) (values []string, ttl uint32, hasTTL bool) {
	var alias []string
	var aliasTTL uint32
	for _, r := range recs {
		switch r.Type {
		case want:
			values = append(values, r.Data)
			if !hasTTL || r.TTL < ttl {
				ttl, hasTTL = r.TTL, true
			}
		case "CNAME":
			alias = append(alias, "CNAME "+r.Data)
			aliasTTL = r.TTL
		}
	}
	if len(values) == 0 && len(alias) > 0 {
		return alias, aliasTTL, true
	}
	return values, ttl, hasTTL
}

func pointFromQuery(p RegionalPoint, q engine.Query, tname string) RegionalPoint {
	p.Answer = []string{}
	switch {
	case !q.OK():
		p.State, p.Error = PointError, q.Error
	case q.Rcode != "NOERROR" && q.Rcode != "NXDOMAIN":
		p.State, p.Status, p.Error = PointError, q.Rcode, "answered "+q.Rcode
	default:
		values, ttl, has := answerValues(q.Answers, tname)
		p.Status, p.TTL, p.HasTTL = q.Rcode, ttl, has
		if q.Rcode == "NOERROR" && len(values) == 0 {
			p.Status = "NODATA"
		}
		p.took(q.Answers, values)
	}
	return p
}

func pointFromProbe(r external.GPResult, tname string) RegionalPoint {
	p := RegionalPoint{Kind: "probe", Region: continentRegion[r.Continent], Country: r.Country, City: r.City, Network: r.Network,
		Lat: r.Latitude, Lon: r.Longitude, HasPos: r.Latitude != 0 || r.Longitude != 0, Resolver: r.Resolver, Answer: []string{}}
	if p.Region == "" {
		p.Region = "Elsewhere"
	}
	p.Label = strings.Trim(r.City+", "+r.Country, ", ")
	if p.Label == "" {
		p.Label = "Probe"
	}
	if r.Network != "" {
		p.Label += " (" + r.Network + ")"
	}
	rcode := strings.ToUpper(r.Rcode)
	switch {
	case r.Status != "finished":
		p.State = PointError
		p.Error = map[string]string{"failed": "the probe's lookup failed", "offline": "the probe went offline", "in-progress": "the probe did not report in time"}[r.Status]
		if p.Error == "" {
			p.Error = "the probe reported " + r.Status
		}
	case rcode != "NOERROR" && rcode != "NXDOMAIN":
		p.State, p.Status, p.Error = PointError, rcode, "its resolver answered "+rcode
		if rcode == "" {
			p.Error = "its resolver gave no response code"
		}
	default:
		recs := make([]engine.Record, len(r.Answers))
		for i, a := range r.Answers {
			recs[i] = engine.Record{Name: a.Name, Type: strings.ToUpper(a.Type), TTL: a.TTL, Data: a.Value}
		}
		values, ttl, has := answerValues(recs, tname)
		p.Status, p.TTL, p.HasTTL = rcode, ttl, has
		if rcode == "NOERROR" && len(values) == 0 {
			p.Status = "NODATA"
		}
		p.took(recs, values)
	}
	return p
}

// Regional runs one round of regional propagation: Globalping probes each
// asking their own resolver, three public resolvers asked directly, and the
// zone's own nameservers as the reference. token is the optional Globalping
// token.
func Regional(ctx context.Context, e *engine.Engine, ext *external.Client, req RegionalRequest, token string, emit func(engine.Query)) (*engine.Result, *RegionalRound, error) {
	target, qtype, expected, err := parseRegional(req)
	if err != nil {
		return nil, nil, err
	}
	tname := engine.TypeName(qtype)
	name := bare(target.Name)
	res := &engine.Result{Feature: "regional", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()
	c := &collector{emit: emit}
	rec := &external.Recorder{}

	var (
		wg        sync.WaitGroup
		gp        *external.GPMeasurement
		gpErr     error
		resolvers []RegionalPoint
		auth      []RegionalPoint
		authErr   error
		zone      string
		authNS    []Nameserver
	)
	probeRequest := external.GPRequest{Name: name, Type: tname, Locations: RegionalProbes}
	wg.Add(3)
	go func() {
		defer wg.Done()
		gp, gpErr = ext.Globalping(rec.Attach(ctx), probeRequest, token)
	}()
	go func() {
		defer wg.Done()
		byID := map[string]engine.Profile{}
		for _, p := range engine.Builtins() {
			byID[p.ID] = p
		}
		resolvers = make([]RegionalPoint, len(regionalResolvers))
		var rw sync.WaitGroup
		for i, id := range regionalResolvers {
			rw.Add(1)
			go func() {
				defer rw.Done()
				p := byID[id]
				pt := RegionalPoint{Kind: "resolver", Label: p.Name, Region: RegionResolvers}
				ups, err := e.Resolve(ctx, p)
				if err != nil {
					pt.State, pt.Error, pt.Answer = PointError, err.Error(), []string{}
					pt.source = srcNote(p.Name, name+" "+tname, p.Name, "Not asked: "+err.Error())
					resolvers[i] = pt
					return
				}
				q := e.ExchangeFirst(ctx, engine.Request{Name: target.Name, Type: qtype}, ups)
				q.Resolver, q.Tags = p.Name, []string{TagRegional}
				c.add(q)
				pt.Resolver = q.Server
				pt.source = srcFor(p.Name, q)
				resolvers[i] = pointFromQuery(pt, q, tname)
			}()
		}
		rw.Wait()
	}()
	go func() {
		defer wg.Done()
		zone, authNS, authErr = Authoritative(ctx, e, target.Name)
		if authErr != nil {
			return
		}
		auth = make([]RegionalPoint, len(authNS))
		var aw sync.WaitGroup
		for i, s := range authNS {
			aw.Add(1)
			go func() {
				defer aw.Done()
				q := e.Exchange(ctx, engine.Request{Name: target.Name, Type: qtype, NoRecursion: true, Upstream: engine.Upstream{Transport: "udp", Addr: s.Addr}})
				q.Resolver, q.Tags = authPrefix+s.Host, []string{TagRegional}
				c.add(q)
				auth[i] = pointFromQuery(RegionalPoint{Kind: "authoritative", Label: s.Host, Region: RegionAuthoritative, source: srcFor(s.Host, q)}, q, tname)
			}()
		}
		aw.Wait()
	}()
	wg.Wait()

	round := &RegionalRound{At: time.Now().UTC(), Regions: map[string]int{}, OldTTL: req.OldTTL, ProbesAsked: gpErr == nil}
	round.ProbeRequested = probeRequest.Probes()
	round.Requested = round.ProbeRequested + len(resolvers)
	var points []RegionalPoint
	if gp != nil {
		sent := rec.Sent()
		for _, r := range gp.Results {
			pt := pointFromProbe(r, tname)
			pt.source = probeSource(pt.Label, r, sent, name+" "+tname)
			points = append(points, pt)
		}
	}

	// The new value: what was typed in, or what the nameservers return.
	ref := typedReference(expected, strings.TrimSpace(req.Expected))
	fromNS := expected == ""
	if strings.TrimSpace(req.MovedTo) != "" {
		ref, _ = movedReference(req.MovedTo)
		fromNS = false
	}
	if fromNS {
		var ok bool
		if ref, ok = nameserverReference(auth, tname); !ok {
			why := "none of them gave an answer"
			if authErr != nil {
				why = authErr.Error()
			}
			return nil, nil, fmt.Errorf("the nameservers for %s could not be asked what they serve now (%s), so there is nothing to compare the world with. Enter the new value you expect instead", name, why)
		}
	}
	round.Expected, round.FromNameservers = ref.text, fromNS
	for i := range points {
		judge(&points[i], tname, ref)
		if points[i].State == PointNew || points[i].State == PointOld {
			round.ProbeAnswered++
		}
	}
	for i := range resolvers {
		judge(&resolvers[i], tname, ref)
	}
	for i := range auth {
		judge(&auth[i], tname, ref)
	}
	// Probes in table order, then by place.
	rank := map[string]int{}
	for i, r := range Regions {
		rank[r] = i
	}
	sort.SliceStable(points, func(i, j int) bool {
		if points[i].Region != points[j].Region {
			ri, iok := rank[points[i].Region]
			rj, jok := rank[points[j].Region]
			if iok != jok {
				return iok
			}
			return ri < rj
		}
		return points[i].Label < points[j].Label
	})
	points = append(points, resolvers...)

	// The table by region, and the totals over every vantage point.
	rows := map[string]*RegionRow{}
	var order []string
	for _, r := range Regions {
		rows[r] = &RegionRow{Region: r}
		order = append(order, r)
	}
	var maxRemaining uint32
	negative := false
	for _, p := range points {
		row := rows[p.Region]
		if row == nil {
			row = &RegionRow{Region: p.Region}
			rows[p.Region] = row
			order = append(order, p.Region)
		}
		row.Total++
		switch p.State {
		case PointNew:
			row.New++
			round.New++
		case PointOld:
			row.Old++
			round.Old++
			if p.HasTTL {
				if p.TTL > maxRemaining {
					maxRemaining = p.TTL
				}
			} else {
				negative = true
			}
		default:
			row.Errors++
			round.Errors++
		}
	}
	pct := func(n, o int) int {
		if n+o == 0 {
			return -1
		}
		return n * 100 / (n + o)
	}
	table := make([]RegionRow, 0, len(order))
	for _, r := range order {
		row := rows[r]
		row.Pct = pct(row.New, row.Old)
		if row.Total > 0 || rank[r] > 0 || r == Regions[0] {
			table = append(table, *row)
		}
		if row.Pct >= 0 {
			round.Regions[r] = row.Pct
		}
	}
	round.Overall = pct(round.New, round.Old)
	if round.Overall < 0 {
		round.Overall = 0
	}
	// Finished only when the probes took part: the three public resolvers
	// alone say little about the rest of the world.
	round.Done = round.Old == 0 && round.ProbeAnswered > 0 && gpErr == nil

	// A cache that holds "no such record" keeps it for the zone's negative
	// TTL, which only the zone's SOA record gives.
	var negTTL uint32
	var negSrc []engine.Source
	if negative && authErr == nil && len(authNS) > 0 {
		q := e.Exchange(ctx, engine.Request{Name: zone, Type: dns.TypeSOA, NoRecursion: true, Upstream: engine.Upstream{Transport: "udp", Addr: authNS[0].Addr}})
		q.Resolver, q.Tags = authPrefix+authNS[0].Host, []string{TagRegional}
		c.add(q)
		negSrc = []engine.Source{srcFor("The zone's negative TTL (the last field of its SOA record)", q)}
		for _, r := range q.Answers {
			if f := strings.Fields(r.Data); r.Type == "SOA" && len(f) == 7 {
				if m, err := strconv.ParseUint(f[6], 10, 32); err == nil {
					negTTL = uint32(m)
					if r.TTL < negTTL {
						negTTL = r.TTL
					}
				}
			}
		}
	}
	if maxRemaining > round.OldTTL {
		round.OldTTL = maxRemaining
	}
	if negTTL > round.OldTTL {
		round.OldTTL = negTTL
	}
	if round.Old > 0 && round.OldTTL > 0 {
		// The caches sampled let go within what is left on their answers; a
		// cache nobody sampled may have fetched the old value just before the
		// change, and holds it for the full TTL from then.
		left := maxRemaining
		if negative && negTTL > left {
			left = negTTL
		}
		worst := round.At.Add(time.Duration(left) * time.Second)
		if !req.Since.IsZero() {
			if t := req.Since.Add(time.Duration(round.OldTTL) * time.Second); t.After(worst) {
				worst = t
			}
		}
		round.WorstCase = &worst
	}

	res.Queries = c.qs
	if res.Queries == nil {
		res.Queries = []engine.Query{}
	}
	res.DurationMS = time.Since(start).Milliseconds()

	// Findings. Each rests on the answers of the vantage points it counts.
	pointSources := func(pts []RegionalPoint, keep func(RegionalPoint) bool) []engine.Source {
		out := []engine.Source{}
		for _, p := range pts {
			if keep == nil || keep(p) {
				out = append(out, p.source)
			}
		}
		return out
	}
	sent := rec.Sent()
	gpSources := func(lines ...string) []engine.Source {
		out := []engine.Source{}
		for _, s := range sent {
			out = append(out, srcSent("", s, lines...))
		}
		if len(out) == 0 {
			out = append(out, srcNote("", "A Globalping measurement of "+name+" "+tname, "Globalping", lines...))
		}
		return out
	}
	answered := round.New + round.Old
	headSources := pointSources(points, nil)
	if fromNS {
		headSources = append(headSources, pointSources(auth, nil)...)
	} else {
		headSources = append(headSources, srcNote("The expected value", "What to look for", "entered in dnsview", ref.text))
	}
	head := engine.Finding{Coverage: &engine.Coverage{Unit: "vantage_points", Answered: answered, Requested: round.Requested}, Evidence: map[string]any{
		"name": name, "type": tname, "expected": ref.text, "from_nameservers": fromNS, "moved_to": strings.TrimSpace(req.MovedTo), "points": points, "reference": auth, "regions": table,
		"round": round, "requests": sent, EvSources: headSources,
	}}
	switch {
	case answered == 0:
		head.Code = "regional.unavailable"
		head.Severity = SevError
		head.Title = "No vantage point gave an answer"
		head.Explanation = fmt.Sprintf("No usable answer was received for %s %s. Propagation is unknown.", name, tname)
		head.Plain = fmt.Sprintf("No place gave a usable reply for %s. Try again in a few minutes.", name)
	case round.Done:
		head.Code = "regional.agreed"
		head.Severity = SevOK
		head.Title = fmt.Sprintf("All usable replies match the new value (%d of %d requested)", answered, round.Requested)
		head.Explanation = fmt.Sprintf("Every vantage point that answered returned %s for %s %s.", ref.text, name, tname)
		head.Plain = fmt.Sprintf("All usable replies for %s show the new value. Places that did not reply remain unconfirmed.", name)
	case round.Old == 0:
		head.Code = "regional.no_probes"
		head.Severity = SevInfo
		head.Title = "Public resolvers agree but no regional probe answered"
		head.Explanation = "All usable replies came from public resolvers. At least one regional probe must answer before this check can finish."
		head.Plain = "The public services that replied see the change. We still need a reply from a regional test point."
	default:
		head.Code = "regional.mixed"
		head.Severity = SevInfo
		head.Title = fmt.Sprintf("%d of %s return the new value (%d%%)", round.New, plural(answered, "vantage point", "vantage points"), round.Overall)
		head.Explanation = fmt.Sprintf("%d still %s an older answer for %s %s. Each keeps it until its cached copy runs out.", round.Old,
			map[bool]string{true: "returns", false: "return"}[round.Old == 1], name, tname)
		head.Plain = fmt.Sprintf("The change to %s has reached %d of the %d places that replied (%d%%). The other replies still show an older value.", name, round.New, answered, round.Overall)
	}
	head.Explanation += fmt.Sprintf(" Coverage: %d of %d requested answered (%d of %d regional probes, %d of %d public resolvers). %d matched, %d failed, %d did not report.",
		answered, round.Requested, round.ProbeAnswered, round.ProbeRequested, answered-round.ProbeAnswered, len(resolvers), round.New, round.Errors, max(0, round.Requested-len(points)))
	res.Findings = append(res.Findings, head)

	// The reference: what the zone's own nameservers serve.
	switch {
	case authErr != nil:
		res.Findings = append(res.Findings, engine.Finding{Code: "regional.reference.failed", Severity: SevWarn, Title: "The authoritative servers could not be asked",
			Explanation: capital(authErr.Error()) + ". Without them there is no reference to say whether the new value is published at all.",
			Plain:       "The servers that hold this domain's records could not be reached, so there is no way to confirm the new value has been published. Try again, and check with the DNS provider if it keeps happening.", Evidence: map[string]any{
				EvSources: []engine.Source{srcNote("", "The nameservers of "+name, "following the delegations from the root", authErr.Error())}}})
	default:
		var has, lacks []string
		for _, a := range auth {
			if a.State == PointNew {
				has = append(has, a.Label)
			} else {
				lacks = append(lacks, a.Label)
			}
		}
		ev := map[string]any{"zone": bare(zone), "serving": has, "not_serving": lacks, EvSources: pointSources(auth, nil)}
		switch {
		case len(lacks) == 0 && fromNS:
			res.Findings = append(res.Findings, engine.Finding{Code: "regional.reference.derived", Severity: SevOK, Title: "The new value is what the nameservers serve now",
				Explanation: fmt.Sprintf("No value was entered, so the world is compared with the answer from the zone's own nameservers (%s). %s for %s all give it.", ref.text, capital(plural(len(has), "nameserver", "nameservers")), zoneLabel(zone)),
				Plain:       fmt.Sprintf("No value was entered, so the rest of the world is compared with what the domain's own %s give now.", plural(len(has), "nameserver", "nameservers")), Evidence: ev})
		case len(lacks) == 0:
			res.Findings = append(res.Findings, engine.Finding{Code: "regional.reference.published", Severity: SevOK, Title: "The authoritative servers all serve the new value",
				Explanation: fmt.Sprintf("%s for %s all answer with the expected value, so every cache will pick it up once its old copy runs out.", capital(plural(len(has), "nameserver", "nameservers")), zoneLabel(zone)),
				Plain:       fmt.Sprintf("The new value is published: all %s for the domain give it, so everywhere else will pick it up as old copies run out.", plural(len(has), "nameserver", "nameservers")), Evidence: ev})
		case len(has) == 0:
			res.Findings = append(res.Findings, engine.Finding{Code: "regional.reference.absent", Severity: SevWarn, Title: "The authoritative servers do not serve the expected value",
				Explanation: fmt.Sprintf("None of the nameservers for %s answers with %s. Until they do, nothing can propagate: check that the change was saved at the DNS host, and that the expected value is written as it is in the zone.", zoneLabel(zone), ref.text),
				Plain:       "The new value has not been published: none of the domain's nameservers give it. Check the change was saved at the DNS provider and that the value entered here is written the same way.", Evidence: ev})
		default:
			res.Findings = append(res.Findings, engine.Finding{Code: "regional.reference.partial", Severity: SevWarn, Title: "Only some authoritative servers serve the new value",
				Explanation: fmt.Sprintf("%s serve it; %s do not yet. Resolvers that ask the ones behind will keep getting the old answer.", join(has), join(lacks)),
				Plain:       fmt.Sprintf("Only %d of the domain's %d nameservers give the new value so far. Wait a few minutes; if it stays that way, ask the DNS provider why the others are behind.", len(has), len(has)+len(lacks)), Evidence: ev})
		}
	}

	if round.WorstCase != nil {
		res.Findings = append(res.Findings, engine.Finding{Code: "regional.cache.estimate", Severity: SevInfo,
			Title:       fmt.Sprintf("Worst case: fully propagated by %s", round.WorstCase.Local().Format("15:04 on 2 January")),
			Explanation: fmt.Sprintf("The old answer carries a TTL of up to %s. A resolver that fetched it just before the change may keep it that long, so the last cache should let go by then. Most finish sooner.", span(int64(round.OldTTL))),
			Plain:       fmt.Sprintf("At the latest, everywhere should see the new value by %s. Most places switch sooner.", round.WorstCase.Local().Format("15:04 on 2 January")),
			Evidence: map[string]any{"old_ttl_s": round.OldTTL, "worst_case": round.WorstCase, EvSources: worstSources(
				pointSources(points, func(p RegionalPoint) bool { return p.State == PointOld }), negSrc, req, round)}})
	}

	// Globalping: what went wrong, or what is left of the allowance.
	var used *external.ErrAllowance
	switch {
	case errors.As(gpErr, &used):
		round.Paused, round.PausedWhy = &used.Reset, used.Message
		res.Findings = append(res.Findings, engine.Finding{Code: "regional.probes.limited", Severity: SevError, Title: "Globalping's allowance is used up",
			Explanation: fmt.Sprintf("Globalping refused this round's probes: %s The allowance refills by the hour; the next try is at %s. This round shows the public resolvers and the authoritative servers only. A Globalping token, set in the Mac app's settings, raises the limit.",
				sentence(used.Message), used.Reset.Local().Format("15:04")),
			Plain:    fmt.Sprintf("The free hourly allowance for the worldwide test points is used up, so this round shows fewer places. It refills at %s; adding a Globalping token in the Mac app's settings raises the limit.", used.Reset.Local().Format("15:04")),
			Evidence: map[string]any{"retry_at": used.Reset, "message": used.Message, EvSources: gpSources("Refused: "+used.Message, "Allowance refills at "+used.Reset.UTC().Format(time.RFC3339))}})
	case gpErr != nil:
		res.Findings = append(res.Findings, engine.Finding{Code: "regional.probes.failed", Severity: SevWarn, Title: "Globalping's probes could not be used",
			Explanation: capital(gpErr.Error()) + ". This round shows the public resolvers and the authoritative servers only.",
			Plain:       "The worldwide test points could not be reached this time, so this round shows fewer places. The next round will try them again.", Evidence: map[string]any{EvSources: gpSources("Failed: " + gpErr.Error())}})
	default:
		lines := []string{fmt.Sprintf("Measurement %s: %s reported", gp.ID, plural(len(gp.Results), "probe", "probes"))}
		if gp.Allowance.Known {
			lines = append(lines, fmt.Sprintf("Allowance: %d of %d tests left this hour", gp.Allowance.Remaining, gp.Allowance.Limit))
		}
		ev := map[string]any{"measurement": gp.ID, "probes": len(gp.Results), "allowance": gp.Allowance,
			EvSources: append(gpSources(lines...), pointSources(points, func(p RegionalPoint) bool { return p.Kind == "probe" })...)}
		expl := fmt.Sprintf("%s reported, each asking the resolver of the network it sits in. This is a sample, not a census: each probe shows what one network's resolver has cached, and each round picks probes afresh.", capital(plural(len(gp.Results), "Globalping probe", "Globalping probes")))
		if gp.Allowance.Known {
			expl += fmt.Sprintf(" Globalping counts one test for each probe: %d of this hour's %d are left.", gp.Allowance.Remaining, gp.Allowance.Limit)
		}
		res.Findings = append(res.Findings, engine.Finding{Code: "regional.probes.sample", Severity: SevInfo, Title: "A sample of networks, not a census", Explanation: expl,
			Plain: fmt.Sprintf("%d test points around the world reported. They are a sample that changes each round, so the percentage is a guide, not an exact count.", len(gp.Results)), Evidence: ev})
	}
	progress := append(append([]RegionalRound{}, req.Progress...), *round)
	res.Findings[0].Evidence["progress"] = progress
	return res, round, nil
}

// sentence ends a message from a service with a full stop.
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasSuffix(s, ".") || strings.HasSuffix(s, "!") || strings.HasSuffix(s, "?") {
		return s
	}
	return s + "."
}

// probeSource is one Globalping probe's report as a source: the request
// that fetched the measurement, the resolver the probe used and the records
// it got back.
func probeSource(label string, r external.GPResult, sent []external.Sent, question string) engine.Source {
	var lines []string
	if r.Status != "finished" {
		lines = append(lines, "Probe status: "+r.Status)
	}
	for _, a := range r.Answers {
		lines = append(lines, fmt.Sprintf("%s %d %s %s", a.Name, a.TTL, strings.ToUpper(a.Type), a.Value))
	}
	if len(r.Answers) == 0 && r.Status == "finished" {
		rcode := strings.ToUpper(r.Rcode)
		if rcode == "" {
			rcode = "no response code"
		}
		lines = append(lines, "No records ("+rcode+")")
	}
	of := "Globalping probe"
	if r.Resolver != "" {
		of += ", asking its own resolver " + r.Resolver
	}
	if len(sent) > 0 {
		last := sent[len(sent)-1]
		of += "; read with " + last.Question + " at " + last.Destination
	}
	return engine.Source{For: label, Asked: question, Of: of, Answer: lines}
}

// worstSources says what the worst-case time was worked out from: the old
// answers and the TTL left on each, the zone's negative TTL when an old
// answer was "no record", and when the re-checks began.
func worstSources(old, neg []engine.Source, req RegionalRequest, round *RegionalRound) []engine.Source {
	out := append(append([]engine.Source{}, old...), neg...)
	if req.OldTTL > 0 {
		out = append(out, srcNote("Earlier rounds", "The longest TTL seen on an old answer", "earlier rounds of this run, kept by dnsview", fmt.Sprintf("%d seconds", req.OldTTL)))
	}
	if !req.Since.IsZero() {
		out = append(out, srcNote("When the re-checks began", "Start of this run", "dnsview's own clock", req.Since.UTC().Format(time.RFC3339)))
	}
	out = append(out, srcNote("This round", "Time of this round", "dnsview's own clock", round.At.Format(time.RFC3339)))
	return out
}
