package checks

import (
	"context"
	"crypto/sha1"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
)

// TagDNSSEC marks the questions the DNSSEC check asks with the DO flag set.
const TagDNSSEC = "dnssec"

// How a zone stands in the chain of trust.
const (
	chainSecure   = "secure"
	chainUnsigned = "unsigned"
	chainBroken   = "broken"
)

// expirySoon is how close to its end a signature gets a warning.
const expirySoon = 7 * 24 * time.Hour

// DNSSECRequest asks whether the answer to one question validates.
type DNSSECRequest struct {
	Name string
	// Type is a record type by name or number. Empty means A.
	Type string
}

// zoneLink is one zone in the chain: the DS records its parent holds, its
// own keys, and the signatures that tie them together.
type zoneLink struct {
	Zone       string
	Answer     string // set instead of Zone on the row for the answer itself
	Parent     string // the zone that vouches for this one; empty for the root
	Status     string
	Problem    string
	Proof      string // for an unsigned zone: how the parent showed there is no DS
	DS         []map[string]any
	Keys       []map[string]any
	Signatures []map[string]any
	dsSrc      *engine.Source // the parent's reply about this zone's DS record
}

func (l *zoneLink) evidence() map[string]any {
	ev := map[string]any{"zone": bare(l.Zone), "status": l.Status}
	if l.Answer != "" {
		delete(ev, "zone")
		ev["answer"] = l.Answer
	}
	if l.Parent != "" {
		ev["vouched_for_by"] = l.Parent
	}
	if l.Problem != "" {
		ev["problem"] = l.Problem
	}
	if l.Proof != "" {
		ev["no_ds_proof"] = l.Proof
	}
	if l.DS != nil {
		ev["ds"] = l.DS
	}
	if l.Keys != nil {
		ev["keys"] = l.Keys
	}
	if l.Signatures != nil {
		ev["signatures"] = l.Signatures
	}
	return ev
}

type expiring struct {
	what string
	when time.Time
	from engine.Source // the response the signature came in
}

// dnssecRun holds the state of one validation.
type dnssecRun struct {
	ctx    context.Context
	e      *engine.Engine
	c      *collector
	now    time.Time
	secure map[string][]*dns.DNSKEY // zones whose keys are trusted
	status map[string]string
	chain  []*zoneLink
	// broken is the first link that failed: a short title and the detail.
	brokenTitle, brokenDetail string
	unsignedAt                string
	soon                      []expiring
	weak                      map[string]string // zone -> algorithm name
	notes                     []engine.Finding
	// asked is every response the validation read, in order, and keySrc
	// the response that gave each zone's keys.
	asked  []engine.Source
	keySrc map[string]engine.Source
}

// note records a response as something the validation rests on. DNSSEC
// records for a name that has none of the type asked for are in the
// authority section, so that is shown when the answer section is empty.
func (r *dnssecRun) note(what string, q engine.Query) engine.Source {
	s := srcHop(what, q)
	r.asked = append(r.asked, s)
	return s
}

// anchorSource is the root zone's trust anchors, which are built in.
func (r *dnssecRun) anchorSource() engine.Source {
	return srcNote("the root zone's trust anchors", ". DS", "the trust anchors built into dnsview ("+engine.RootAnchorsVersion+")", r.e.TrustAnchors()...)
}

// DNSSEC validates the chain of trust from the root's keys down to the
// answer: at each zone the DS record in the parent, the zone's DNSKEY set
// and the signatures over both. It reports the chain as valid, as unsigned,
// or as broken at a named link. emit, if not nil, is called as each response
// arrives.
func DNSSEC(ctx context.Context, e *engine.Engine, req DNSSECRequest, emit func(engine.Query)) (*engine.Result, error) {
	target, qtype, err := parseQuestion(req.Name, req.Type)
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "dnssec", Target: target.Input, Started: time.Now().UTC(), Findings: []engine.Finding{}}
	start := time.Now()
	c := &collector{emit: emit}
	question := bare(target.Name) + " " + engine.TypeName(qtype)
	r := &dnssecRun{ctx: ctx, e: e, c: c, now: time.Now(), secure: map[string][]*dns.DNSKEY{}, status: map[string]string{}, weak: map[string]string{}, keySrc: map[string]engine.Source{}}
	finish := func() (*engine.Result, error) {
		res.Queries = c.qs
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}

	d := walkDelegation(ctx, e, c, target.Name, qtype)
	last := d.last()
	if last.Kind == hopFailed {
		res.Findings = append(res.Findings, engine.Finding{Code: "dnssec.validation",
			Severity: SevError,
			Title:    fmt.Sprintf("Could not reach the nameservers for %s", bare(target.Name)),
			Explanation: fmt.Sprintf("Following the delegations from the root stopped at %s, so there is nothing to validate: %s. Run a trace for the full path.",
				zoneLabel(last.Zone), last.Why),
			Plain:    fmt.Sprintf("The servers that hold the records for %s could not be reached, so its protection against forged answers could not be checked. Ask whoever runs the domain's DNS to look at it.", bare(target.Name)),
			Evidence: map[string]any{"zone": bare(last.Zone), "why": last.Why, EvSources: walkSources(d, c.qs)},
		})
		return finish()
	}

	state := r.ensure(".", nil, d.hops[0].Servers, 0)
	for i := 1; i < len(d.hops) && state == chainSecure; i++ {
		state = r.ensure(d.hops[i].Zone, d.hops[i-1].Servers, d.hops[i].Servers, 0)
	}
	answerNote := ""
	if state == chainSecure {
		state, answerNote = r.answer(last.Servers, target.Name, qtype, question)
	}

	var zones []string
	chain := []map[string]any{}
	for _, l := range r.chain {
		chain = append(chain, l.evidence())
		if l.Status == chainSecure && l.Answer == "" {
			zones = append(zones, zoneLabel(l.Zone))
		}
	}
	ev := map[string]any{"chain": chain, "question": question, "trust_anchors": engine.RootAnchorsVersion,
		EvSources: append([]engine.Source{r.anchorSource()}, r.asked...)}
	switch state {
	case chainSecure:
		res.Findings = append(res.Findings, engine.Finding{Code: "dnssec.validation",
			Severity: SevOK,
			Title:    fmt.Sprintf("%s is signed and validates from the root", question),
			Explanation: fmt.Sprintf("Every link holds: %s. Each zone's keys match the DS record its parent publishes, and %s",
				strings.Join(zones, " → "), answerNote),
			Plain:    fmt.Sprintf("Answers for %s are signed (DNSSEC), so they cannot be tampered with on the way to a visitor. Every signature was checked and is valid.", bare(target.Name)),
			Evidence: ev,
		})
	case chainUnsigned:
		ev["unsigned_at"] = bare(r.unsignedAt)
		res.Findings = append(res.Findings, engine.Finding{Code: "dnssec.validation",
			Severity: SevInfo,
			Title:    fmt.Sprintf("%s is not signed with DNSSEC", zoneLabel(r.unsignedAt)),
			Explanation: fmt.Sprintf("The parent zone has no DS record for %s, so resolvers do not validate answers from it. That is common and not a fault: lookups work, they are just not protected against forged answers.",
				zoneLabel(r.unsignedAt)),
			Plain:    fmt.Sprintf("Answers for %s are not signed, so nothing proves they were not altered on the way. That is common and nothing is broken; signing (DNSSEC) is an optional extra protection that the domain's DNS host can switch on.", bare(target.Name)),
			Evidence: ev,
		})
	default:
		ev["broken_link"] = r.brokenTitle
		res.Findings = append(res.Findings, engine.Finding{Code: "dnssec.validation",
			Severity:    SevError,
			Title:       "DNSSEC validation fails: " + r.brokenTitle,
			Explanation: r.brokenDetail + " Resolvers that validate, such as Google, Quad9 and Cloudflare, answer SERVFAIL for this name until the link is fixed; resolvers that do not validate still answer.",
			Plain:       fmt.Sprintf("The signing that protects %s against forged answers is broken. Many internet providers will refuse to load the site or deliver its email until the domain's DNS host repairs it.", bare(target.Name)),
			Evidence:    ev,
		})
	}
	res.Findings = append(res.Findings, r.notes...)

	sort.Slice(r.soon, func(i, j int) bool { return r.soon[i].when.Before(r.soon[j].when) })
	if len(r.soon) > 0 && state != chainBroken {
		s := r.soon[0]
		res.Findings = append(res.Findings, engine.Finding{Code: "dnssec.expiry",
			Severity: SevWarn,
			Title:    fmt.Sprintf("A signature expires on %s", stamp(s.when)),
			Explanation: fmt.Sprintf("The signature over %s runs out in %s. Signatures are normally renewed well before that; if this one is not, validation starts failing at that moment.",
				s.what, roughly(s.when.Sub(r.now))),
			Plain: fmt.Sprintf("One of the signatures that protects the domain runs out in %s, on %s. They are normally renewed automatically; if this one is not, the domain stops working for many visitors, so check with the DNS host.", roughly(s.when.Sub(r.now)), stamp(s.when)),
			Evidence: map[string]any{"expires": stamp(s.when), "signature_over": s.what, "others_expiring_soon": len(r.soon) - 1,
				EvSources: []engine.Source{s.from, srcNote("time left", "the expiry time in the RRSIG record over "+s.what, "worked out by dnsview from this Mac's clock",
					"expires "+stamp(s.when), "checked "+stamp(r.now))}},
		})
	}
	if len(r.weak) > 0 {
		zs := keys(r.weak)
		var parts []string
		var weakSrc []engine.Source
		for _, z := range zs {
			parts = append(parts, fmt.Sprintf("%s uses %s", zoneLabel(z), r.weak[z]))
			if from, ok := r.keySrc[z]; ok {
				weakSrc = append(weakSrc, from)
			}
		}
		res.Findings = append(res.Findings, engine.Finding{Code: "dnssec.weak",
			Severity:    SevWarn,
			Title:       "An outdated signing algorithm is in use",
			Explanation: strings.Join(parts, "; ") + ". Algorithms based on SHA-1 are being retired and some validators already treat zones signed with them as unsigned. Move to ECDSA P-256 (13) or RSA/SHA-256 (8).",
			Plain:       "The domain is signed with an old method that is being retired, and some services already ignore it. Ask the DNS host to move to a current one.",
			Evidence:    map[string]any{"zones": r.weak, EvSources: weakSrc},
		})
	}
	return finish()
}

func stamp(t time.Time) string { return t.UTC().Format("2 January 2006 15:04 UTC") }

func stamp32(v uint32) string { return stamp(time.Unix(int64(v), 0)) }

func roughly(d time.Duration) string {
	if d < 48*time.Hour {
		return plural(int(d.Hours()), "hour", "hours")
	}
	return plural(int(d.Hours()/24), "day", "days")
}

func algName(a uint8) string {
	if s, ok := dns.AlgorithmToString[a]; ok {
		return fmt.Sprintf("%s (%d)", s, a)
	}
	return fmt.Sprintf("algorithm %d", a)
}

func digestName(h uint8) string {
	if s, ok := dns.HashToString[h]; ok {
		return fmt.Sprintf("%s (%d)", s, h)
	}
	return fmt.Sprintf("digest type %d", h)
}

// ask puts one question, with the DNSSEC flag set and recursion off, to the
// first of the servers that gives a response.
func (r *dnssecRun) ask(servers []nsHost, name string, qtype uint16) (engine.Query, bool) {
	var lastQ engine.Query
	tried := 0
	for i := range servers {
		if tried == maxTries || r.ctx.Err() != nil {
			break
		}
		addr, err := servers[i].addr(r.ctx, r.e)
		if err != nil {
			continue
		}
		tried++
		q := r.e.Exchange(r.ctx, engine.Request{Name: name, Type: qtype, NoRecursion: true, DNSSEC: true,
			Upstream: engine.Upstream{Transport: "udp", Addr: addr}})
		q.Resolver = servers[i].Host
		q.Tags = []string{TagDNSSEC}
		ok := q.OK() && (q.Rcode == "NOERROR" || q.Rcode == "NXDOMAIN")
		if !ok {
			q.Tags = append(q.Tags, TagFailed)
		}
		r.c.add(q)
		if ok {
			return q, true
		}
		lastQ = q
	}
	if tried == 0 {
		lastQ = failedQuery("", bare(name)+" "+engine.TypeName(qtype), "none of the zone's nameservers has an address")
	}
	return lastQ, false
}

func whyFailed(q engine.Query) string {
	if q.Error != "" {
		return q.Error
	}
	return fmt.Sprintf("%s answered %s", q.Resolver, q.Rcode)
}

// split separates the records of one type owned by name from a section,
// together with the signatures that cover them.
func split(section []dns.RR, name string, t uint16) (set []dns.RR, sigs []*dns.RRSIG) {
	for _, rr := range section {
		if canon(rr.Header().Name) != name {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok {
			if sig.TypeCovered == t {
				sigs = append(sigs, sig)
			}
			continue
		}
		if dns.RRToType(rr) == t {
			set = append(set, rr)
		}
	}
	return set, sigs
}

// verify checks an RRset against its signatures and a zone's keys. It
// returns a row per signature for the evidence, whether one signature is
// good, and otherwise the most telling reason none is.
func (r *dnssecRun) verify(from engine.Source, what string, set []dns.RR, sigs []*dns.RRSIG, zoneKeys []*dns.DNSKEY) (rows []map[string]any, ok bool, reason string) {
	if len(sigs) == 0 {
		return nil, false, "there is no signature (RRSIG) over it"
	}
	rank := 0
	note := func(level int, msg string) string {
		if level > rank {
			rank, reason = level, msg
		}
		return msg
	}
	for _, sig := range sigs {
		row := map[string]any{
			"covers": what, "key_tag": sig.KeyTag, "algorithm": algName(sig.Algorithm), "signer": bare(sig.SignerName),
			"signed": stamp32(sig.Inception), "expires": stamp32(sig.Expiration),
		}
		var key *dns.DNSKEY
		for _, k := range zoneKeys {
			if k.KeyTag() == sig.KeyTag && k.Algorithm == sig.Algorithm {
				key = k
			}
		}
		exp, inc := time.Unix(int64(sig.Expiration), 0), time.Unix(int64(sig.Inception), 0)
		switch {
		case key == nil:
			row["problem"] = note(1, fmt.Sprintf("it was signed with key %d, which is not among the keys that may sign it", sig.KeyTag))
		case !sig.ValidPeriod(r.now) && r.now.After(exp):
			row["problem"] = note(4, fmt.Sprintf("the signature by key %d expired on %s", sig.KeyTag, stamp(exp)))
		case !sig.ValidPeriod(r.now):
			row["problem"] = note(3, fmt.Sprintf("the signature by key %d is not valid until %s", sig.KeyTag, stamp(inc)))
		default:
			if err := sig.Verify(key, set, &dns.SignOption{}); err != nil {
				row["problem"] = note(2, fmt.Sprintf("the signature by key %d does not match the records", sig.KeyTag))
			} else {
				ok = true
				// Some hosts sign on the fly with signatures a day or two
				// long, so "soon" is also measured against the lifetime.
				if left := exp.Sub(r.now); left < expirySoon && left < exp.Sub(inc)/4 {
					r.soon = append(r.soon, expiring{what, exp, from})
				}
			}
		}
		row["valid"] = row["problem"] == nil
		rows = append(rows, row)
	}
	if ok {
		reason = ""
	}
	return rows, ok, reason
}

func (r *dnssecRun) fail(l *zoneLink, title, detail string) string {
	if l != nil {
		l.Status, l.Problem = chainBroken, title
		r.status[l.Zone] = chainBroken
	}
	if r.brokenTitle == "" {
		r.brokenTitle, r.brokenDetail = title, detail
	}
	return chainBroken
}

// ensure establishes whether a zone's keys can be trusted: its parent must
// publish a signed DS record that matches one of the zone's keys, and that
// key must sign the zone's DNSKEY set. parentSide are servers that answer
// for the parent zone, zoneSide servers that answer for the zone itself.
func (r *dnssecRun) ensure(zone string, parentSide, zoneSide []nsHost, depth int) string {
	if st, done := r.status[zone]; done {
		return st
	}
	l := &zoneLink{Zone: zone, Status: chainSecure}
	var dsSet []dns.RR

	if zone == "." {
		l.Parent = "the trust anchors built into dnsview"
		for _, line := range r.e.TrustAnchors() {
			if rr, err := dns.New(line); err == nil {
				dsSet = append(dsSet, rr)
			}
		}
	} else {
		if depth > 8 {
			return r.fail(nil, "the signatures of "+bare(zone)+" lead in a circle", "The zones involved name each other as the signer of their DS records, so no chain to the root can be built.")
		}
		q, ok := r.ask(parentSide, zone, dns.TypeDS)
		dsSrc := r.note("the DS record for "+zoneLabel(zone)+", held by its parent", q)
		l.dsSrc = &dsSrc
		if !ok {
			r.chain = append(r.chain, l)
			return r.fail(l, fmt.Sprintf("the DS record for %s could not be fetched", bare(zone)),
				fmt.Sprintf("The parent zone's nameservers gave no usable response when asked for the DS record of %s: %s.", bare(zone), whyFailed(q)))
		}
		m := q.Message()
		var sigs []*dns.RRSIG
		dsSet, sigs = split(m.Answer, zone, dns.TypeDS)
		if len(dsSet) == 0 {
			return r.unsigned(l, m, zone, parentSide, zoneSide, depth)
		}
		if len(sigs) == 0 {
			r.chain = append(r.chain, l)
			return r.fail(l, fmt.Sprintf("the DS record for %s is not signed", bare(zone)),
				fmt.Sprintf("The parent zone returned a DS record for %s with no signature over it, so it cannot be trusted.", bare(zone)))
		}
		signer := canon(sigs[0].SignerName)
		if signer == zone || !within(zone, signer) {
			r.chain = append(r.chain, l)
			return r.fail(l, fmt.Sprintf("the DS record for %s is signed by the wrong zone", bare(zone)),
				fmt.Sprintf("A DS record must be signed by the parent zone, but this one is signed by %s.", zoneLabel(signer)))
		}
		switch r.ensure(signer, parentSide, parentSide, depth+1) {
		case chainBroken:
			return chainBroken
		case chainUnsigned:
			l.Status = chainUnsigned
			r.status[zone] = chainUnsigned
			r.chain = append(r.chain, l)
			return chainUnsigned
		}
		l.Parent = zoneLabel(signer)
		rows, ok, why := r.verify(dsSrc, bare(zone)+" DS", dsSet, sigs, r.secure[signer])
		l.Signatures = append(l.Signatures, rows...)
		if !ok {
			r.chain = append(r.chain, l)
			return r.fail(l, fmt.Sprintf("the DS record for %s is not validly signed by %s", bare(zone), zoneLabel(signer)),
				fmt.Sprintf("The parent, %s, publishes a DS record for %s, but %s.", zoneLabel(signer), bare(zone), why))
		}
	}
	r.chain = append(r.chain, l)
	for _, rr := range dsSet {
		ds := rr.(*dns.DS)
		l.DS = append(l.DS, map[string]any{"key_tag": ds.KeyTag, "algorithm": algName(ds.Algorithm), "digest": digestName(ds.DigestType)})
	}

	q, ok := r.ask(zoneSide, zone, dns.TypeDNSKEY)
	keySrc := r.note("the keys of "+zoneLabel(zone), q)
	r.keySrc[zone] = keySrc
	var keySet []dns.RR
	var keySigs []*dns.RRSIG
	if ok {
		keySet, keySigs = split(q.Message().Answer, zone, dns.TypeDNSKEY)
	}
	if len(keySet) == 0 {
		why := "they returned none"
		if !ok {
			why = whyFailed(q)
		}
		return r.fail(l, fmt.Sprintf("%s publishes no DNSKEY records", zoneLabel(zone)),
			fmt.Sprintf("The DS record held by %s promises that %s is signed, but the zone's nameservers gave no keys to check that with: %s.", l.Parent, zoneLabel(zone), why))
	}
	var all, matched []*dns.DNSKEY
	var tags []string
	for _, rr := range keySet {
		k := rr.(*dns.DNSKEY)
		all = append(all, k)
		role := "zone-signing key (ZSK)"
		if k.Flags&dns.FlagSEP != 0 {
			role = "key-signing key (KSK)"
		}
		row := map[string]any{"key_tag": k.KeyTag(), "flags": k.Flags, "role": role, "algorithm": algName(k.Algorithm)}
		for i, d := range dsSet {
			ds := d.(*dns.DS)
			if ds.KeyTag != k.KeyTag() || ds.Algorithm != k.Algorithm {
				continue
			}
			if made := k.ToDS(ds.DigestType); made != nil && strings.EqualFold(made.Digest, ds.Digest) {
				matched = append(matched, k)
				row["matches_ds"] = true
				l.DS[i]["matches_key"] = true
				break
			}
		}
		l.Keys = append(l.Keys, row)
		tags = append(tags, fmt.Sprint(k.KeyTag()))
		switch k.Algorithm {
		case dns.RSAMD5, dns.DSA, dns.RSASHA1, dns.DSANSEC3SHA1, dns.RSASHA1NSEC3SHA1:
			r.weak[zone] = algName(k.Algorithm)
		}
	}
	if len(matched) == 0 {
		var dsTags []string
		for _, d := range dsSet {
			dsTags = append(dsTags, fmt.Sprint(d.(*dns.DS).KeyTag))
		}
		return r.fail(l, fmt.Sprintf("the DS for %s matches no DNSKEY in the zone", zoneLabel(zone)),
			fmt.Sprintf("The DS record held by %s points at key %s, but %s publishes key %s. This usually means the keys were changed at the DNS host without updating the DS record at the registrar, or the other way round.",
				l.Parent, join(dsTags), zoneLabel(zone), join(tags)))
	}
	rows, good, why := r.verify(keySrc, bare(zone)+" DNSKEY", keySet, keySigs, matched)
	l.Signatures = append(l.Signatures, rows...)
	if !good {
		return r.fail(l, fmt.Sprintf("the DNSKEY set of %s is not validly signed", zoneLabel(zone)),
			fmt.Sprintf("The key the DS record points at has to sign the zone's whole set of keys, but %s.", why))
	}
	r.secure[zone] = all
	r.status[zone] = chainSecure
	return chainSecure
}

// unsigned records a zone its parent holds no DS record for, and how well
// the parent proved that.
func (r *dnssecRun) unsigned(l *zoneLink, m *dns.Msg, zone string, parentSide, zoneSide []nsHost, depth int) string {
	l.Status = chainUnsigned
	r.status[zone] = chainUnsigned
	r.unsignedAt = zone
	l.Proof = "the parent gave no signed proof"
	signer := ""
	for _, rr := range m.Ns {
		if sig, ok := rr.(*dns.RRSIG); ok {
			signer = canon(sig.SignerName)
			break
		}
	}
	if signer != "" && signer != zone && within(zone, signer) && r.ensure(signer, parentSide, parentSide, depth+1) == chainSecure {
		l.Parent = zoneLabel(signer)
		from := engine.Source{}
		if l.dsSrc != nil {
			from = *l.dsSrc
		}
		l.Proof = r.noDS(from, m, zone, r.secure[signer])
	}
	r.chain = append(r.chain, l)

	// A zone can publish keys without its parent pointing at them.
	if q, ok := r.ask(zoneSide, zone, dns.TypeDNSKEY); ok {
		keySrc := r.note("the keys of "+zoneLabel(zone), q)
		if set, _ := split(q.Message().Answer, zone, dns.TypeDNSKEY); len(set) > 0 {
			for _, rr := range set {
				k := rr.(*dns.DNSKEY)
				l.Keys = append(l.Keys, map[string]any{"key_tag": k.KeyTag(), "flags": k.Flags, "algorithm": algName(k.Algorithm)})
			}
			r.notes = append(r.notes, engine.Finding{Code: "dnssec.keys",
				Severity: SevInfo,
				Title:    fmt.Sprintf("DNSSEC keys are published for %s, but nothing points at them", zoneLabel(zone)),
				Explanation: fmt.Sprintf("The zone has DNSKEY records, so it is signed at the DNS host, but its parent has no DS record for it. Until the DS record is added at the registrar, resolvers treat %s as unsigned.",
					zoneLabel(zone)),
				Plain:    fmt.Sprintf("Signing has been set up for %s at its DNS host but not finished: the company the domain is registered with has not been given the signing keys, so the protection is not yet in effect.", zoneLabel(zone)),
				Evidence: map[string]any{"keys": l.Keys, EvSources: noDSSources(l, keySrc)},
			})
		}
	}
	return chainUnsigned
}

// noDS reads a signed denial from the authority section: an NSEC or NSEC3
// record that shows the zone has no DS record.
func (r *dnssecRun) noDS(from engine.Source, m *dns.Msg, zone string, zoneKeys []*dns.DNSKEY) string {
	hasDS := func(types []uint16) bool {
		for _, t := range types {
			if t == dns.TypeDS {
				return true
			}
		}
		return false
	}
	for _, rr := range m.Ns {
		owner := canon(rr.Header().Name)
		switch n := rr.(type) {
		case *dns.NSEC:
			set, sigs := split(m.Ns, owner, dns.TypeNSEC)
			if _, ok, _ := r.verify(from, "NSEC", set, sigs, zoneKeys); ok && owner == zone && !hasDS(n.TypeBitMap) {
				return "a signed NSEC record shows there is no DS"
			}
		case *dns.NSEC3:
			set, sigs := split(m.Ns, owner, dns.TypeNSEC3)
			if _, ok, _ := r.verify(from, "NSEC3", set, sigs, zoneKeys); !ok || n.Hash != 1 {
				continue
			}
			hash := nsec3Hash(zone, n.Iterations, n.Salt)
			first, _, _ := strings.Cut(strings.ToLower(owner), ".")
			next := strings.ToLower(n.NextDomain)
			switch {
			case first == hash && !hasDS(n.TypeBitMap):
				return "a signed NSEC3 record shows there is no DS"
			case n.Flags&1 == 1 && covers(first, next, hash):
				return "a signed NSEC3 opt-out record covers the name, so unsigned delegations are allowed here"
			}
		}
	}
	return "the parent gave no signed proof"
}

// covers reports whether hash falls between an NSEC3 record's owner and
// next hashes, allowing for the last record wrapping round to the first.
func covers(owner, next, hash string) bool {
	if owner < next {
		return owner < hash && hash < next
	}
	return hash > owner || hash < next
}

// nsec3Hash is the RFC 5155 hash of a name: SHA-1 over the name in wire
// form and the salt, repeated, in base32hex.
func nsec3Hash(name string, iterations uint16, saltHex string) string {
	var wire []byte
	for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".") {
		if label != "" {
			wire = append(wire, byte(len(label)))
			wire = append(wire, label...)
		}
	}
	wire = append(wire, 0)
	salt, _ := hex.DecodeString(saltHex)
	sum := sha1.Sum(append(wire, salt...))
	for i := uint16(0); i < iterations; i++ {
		sum = sha1.Sum(append(sum[:], salt...))
	}
	return strings.ToLower(base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// answer validates the response to the question itself. It returns the
// final state and, when that is secure, the end of the headline sentence.
func (r *dnssecRun) answer(servers []nsHost, name string, qtype uint16, question string) (string, string) {
	q, ok := r.ask(servers, name, qtype)
	ansSrc := r.note("the answer to "+question, q)
	if !ok {
		return r.fail(nil, "the signed answer could not be fetched", fmt.Sprintf("The zone's nameservers gave no usable response for %s with DNSSEC records requested: %s.", question, whyFailed(q))), ""
	}
	m := q.Message()
	row := &zoneLink{Zone: name, Answer: question, Status: chainSecure}
	r.chain = append(r.chain, row)
	stop := func(state, title, detail string) (string, string) {
		row.Status = state
		if state == chainBroken && title != "" {
			row.Problem = title
			r.fail(nil, title, detail)
		}
		return state, ""
	}
	// check validates one RRset from a section. It returns the state, and
	// for a good signature a sentence saying who signed.
	check := func(section []dns.RR, owner string, t uint16, what string, must bool) (string, string) {
		set, sigs := split(section, owner, t)
		if len(set) == 0 || (len(sigs) == 0 && !must) {
			return chainSecure, ""
		}
		if len(sigs) == 0 {
			return stop(chainBroken, what+" has no signature",
				fmt.Sprintf("The zone is signed, so every answer from it must carry a signature (RRSIG), but %s came back without one.", what))
		}
		signer := canon(sigs[0].SignerName)
		if !within(owner, signer) {
			return stop(chainBroken, what+" is signed by the wrong zone",
				fmt.Sprintf("%s is signed by %s, which the name does not belong to.", capital(what), zoneLabel(signer)))
		}
		if st := r.ensure(signer, servers, servers, 0); st != chainSecure {
			return stop(st, "", "")
		}
		row.Parent = zoneLabel(signer)
		rows, good, why := r.verify(ansSrc, what, set, sigs, r.secure[signer])
		row.Signatures = append(row.Signatures, rows...)
		if !good {
			return stop(chainBroken, fmt.Sprintf("%s is not validly signed by %s", what, zoneLabel(signer)),
				fmt.Sprintf("The chain down to %s is sound, but for %s %s.", zoneLabel(signer), what, why))
		}
		for _, sig := range rows {
			if sig["valid"] == true {
				return chainSecure, fmt.Sprintf("the answer is signed by %s with key %v.", zoneLabel(signer), sig["key_tag"])
			}
		}
		return chainSecure, ""
	}

	type rrKey struct {
		owner string
		t     uint16
	}
	sets := func(section []dns.RR) []rrKey {
		seen := map[rrKey]bool{}
		var order []rrKey
		for _, rr := range section {
			k := rrKey{canon(rr.Header().Name), dns.RRToType(rr)}
			if _, isSig := rr.(*dns.RRSIG); !isSig && !seen[k] {
				seen[k] = true
				order = append(order, k)
			}
		}
		return order
	}

	if len(m.Answer) > 0 {
		note := ""
		for _, k := range sets(m.Answer) {
			what := fmt.Sprintf("the %s record set of %s", engine.TypeName(k.t), bare(k.owner))
			// Records further along an alias chain may live in an unsigned
			// zone; only the name asked for must be signed here.
			st, got := check(m.Answer, k.owner, k.t, what, k.owner == name)
			if st != chainSecure {
				return st, ""
			}
			if note == "" {
				note = got
			}
			if k.owner == name && k.t == dns.TypeCNAME && qtype != dns.TypeCNAME {
				target := ""
				for _, rr := range m.Answer {
					if cn, ok := rr.(*dns.CNAME); ok && canon(rr.Header().Name) == name {
						target = bare(cn.Target)
					}
				}
				r.notes = append(r.notes, engine.Finding{Code: "dnssec.cname",
					Severity:    SevInfo,
					Title:       fmt.Sprintf("%s is an alias for %s", bare(name), target),
					Explanation: "The alias record itself validates. The name it points at has its own chain of trust; run the DNSSEC check on it to validate the final answer.",
					Plain:       fmt.Sprintf("%s hands visitors on to %s. The hand-over is signed and valid; the name it points at is protected separately.", bare(name), target),
					Evidence:    map[string]any{"cname": target, EvSources: []engine.Source{ansSrc}},
				})
			}
		}
		return chainSecure, note
	}

	// No records: the denial has to be signed too.
	signed := false
	for _, k := range sets(m.Ns) {
		if k.t != dns.TypeSOA && k.t != dns.TypeNSEC && k.t != dns.TypeNSEC3 {
			continue
		}
		what := fmt.Sprintf("the %s record that shows %s does not exist", engine.TypeName(k.t), question)
		if st, _ := check(m.Ns, k.owner, k.t, what, true); st != chainSecure {
			return st, ""
		}
		signed = signed || k.t != dns.TypeSOA
	}
	if !signed {
		return stop(chainBroken, fmt.Sprintf("the answer that %s does not exist is not signed", question),
			"The zone is signed, so it has to prove a missing name or record with signed NSEC or NSEC3 records, and the response had none.")
	}
	kind := "has no records of that type"
	if q.Rcode == "NXDOMAIN" {
		kind = "does not exist"
	}
	r.notes = append(r.notes, engine.Finding{Code: "dnssec.response",
		Severity:    SevInfo,
		Title:       fmt.Sprintf("%s %s, and that answer is signed", bare(name), kind),
		Explanation: "The zone's signed NSEC or NSEC3 records and their signatures validate. dnsview checks those signatures; it does not re-derive the full proof of which names the records cover.",
		Plain:       fmt.Sprintf("%s %s, and that answer is signed too, so nobody can fake it.", bare(name), kind),
		Evidence:    map[string]any{"rcode": q.Rcode, EvSources: []engine.Source{ansSrc}},
	})
	return chainSecure, "the answer that there are no such records is signed."
}

// noDSSources is what the "keys published but nothing points at them"
// finding rests on: the parent's reply about the DS record and the zone's
// own keys.
func noDSSources(l *zoneLink, keys engine.Source) []engine.Source {
	if l.dsSrc != nil {
		return []engine.Source{*l.dsSrc, keys}
	}
	return []engine.Source{keys}
}
