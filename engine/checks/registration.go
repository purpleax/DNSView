package checks

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"codeberg.org/miekg/dns"

	"dnsview/engine"
	"dnsview/external"
)

// RegistrationRequest asks what the registry holds for a domain.
type RegistrationRequest struct {
	Name string `json:"name"`
}

// ValidateRegistration checks the input; nothing is sent until it passes.
func ValidateRegistration(req RegistrationRequest) error {
	_, err := external.Registrable(req.Name)
	return err
}

// Days before expiry at which the registration finding turns to a warning
// and to an error.
const (
	expiryWarnDays  = 30
	expiryErrorDays = 7
)

// holdStatuses are registry status codes that take a domain out of the DNS
// or mean it is on its way to being deleted.
var holdStatuses = []string{"clienthold", "serverhold", "redemptionperiod", "pendingdelete", "inactive"}

// statusKey puts RDAP's "client hold" and WHOIS's "clientHold" in one form.
func statusKey(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "_", ""))
}

// fetchRegistration asks RDAP first and falls back to WHOIS when the
// registry has no RDAP server or the server fails. why says, when WHOIS was
// used, what stopped RDAP.
func fetchRegistration(ctx context.Context, ext *external.Client, domain string) (reg *external.Registration, why string, err error) {
	reg, err = ext.RDAP(ctx, domain)
	switch {
	case err == nil:
		return reg, "", nil
	case errors.Is(err, external.ErrNotRegistered):
		return nil, "", err
	case errors.Is(err, external.ErrNoRDAP):
		why = fmt.Sprintf("The IANA list names no RDAP server for .%s", domain[strings.LastIndex(domain, ".")+1:])
	default:
		why = "RDAP did not work (" + err.Error() + ")"
	}
	reg, werr := ext.Whois(ctx, domain)
	if werr != nil {
		if errors.Is(werr, external.ErrNotRegistered) {
			return nil, why, werr
		}
		return nil, why, fmt.Errorf("%s, and WHOIS did not work either: %w", why, werr)
	}
	return reg, why, nil
}

// Registration fetches a domain's registration data, RDAP first and WHOIS
// as the fallback, and compares the registry's nameservers with the ones
// the parent zone delegates to.
func Registration(ctx context.Context, e *engine.Engine, ext *external.Client, req RegistrationRequest, emit func(engine.Query)) (*engine.Result, error) {
	domain, err := external.Registrable(req.Name)
	if err != nil {
		return nil, err
	}
	res := &engine.Result{Feature: "registration", Target: domain, Started: time.Now().UTC(), Findings: []engine.Finding{}, Queries: []engine.Query{}}
	start := time.Now()
	c := &collector{emit: emit}
	rec := &external.Recorder{}
	finish := func() (*engine.Result, error) {
		if c.qs != nil {
			res.Queries = c.qs
		}
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	}

	reg, why, err := fetchRegistration(rec.Attach(ctx), ext, domain)
	if errors.Is(err, external.ErrNotRegistered) {
		res.Findings = append(res.Findings, engine.Finding{Code: "registration.absent",
			Severity:    SevWarn,
			Title:       fmt.Sprintf("%s is not registered", domain),
			Explanation: "The registry answered that it has no such domain. It may never have been registered, or it has expired and been released.",
			Plain:       fmt.Sprintf("Nobody owns %s at the moment: it was never registered, or its registration ran out and it was released. Anyone could register it.", domain),
			Evidence:    map[string]any{"domain": domain, "requests": rec.Sent(), EvSources: sentSources("", rec.Sent(), "The registry answered that it has no such domain.")},
		})
		return finish()
	}
	if err != nil {
		res.Findings = append(res.Findings, engine.Finding{Code: "registration.failed",
			Severity:    SevError,
			Title:       fmt.Sprintf("Could not get registration data for %s", domain),
			Explanation: capital(err.Error()) + ".",
			Plain:       fmt.Sprintf("The ownership record for %s could not be read, so its registrar and expiry date are not known. Try again later, or check with the company the domain is registered with.", domain),
			Evidence:    map[string]any{"domain": domain, "requests": rec.Sent(), EvSources: sentSources("", rec.Sent(), capital(err.Error()))},
		})
		return finish()
	}

	// Each finding names the registry's reply and the fields read from it.
	day := func(label string, t *time.Time) string {
		if t == nil {
			return label + ": not given"
		}
		return label + ": " + t.UTC().Format("2006-01-02 15:04 UTC")
	}
	orNone := func(v string) string {
		if v == "" {
			return "not given"
		}
		return v
	}
	rf := registrationFinding(reg, why, time.Now())
	rf.Evidence = withSources(rf.Evidence, sentSources("Registry record", rec.Sent(),
		"Registrar: "+orNone(reg.Registrar), day("Created", reg.Created), day("Last changed", reg.Updated), day("Expires", reg.Expires))...)
	res.Findings = append(res.Findings, rf)
	if f, ok := statusFinding(reg); ok {
		lines := make([]string, len(reg.Status))
		for i, st := range reg.Status {
			lines[i] = "Status: " + st
		}
		f.Evidence = withSources(f.Evidence, sentSources("Registry record", rec.Sent(), lines...)...)
		res.Findings = append(res.Findings, f)
	}
	df := delegationFinding(ctx, e, c, reg)
	nsLines := make([]string, len(reg.Nameservers))
	for i, n := range reg.Nameservers {
		nsLines[i] = "Nameserver: " + n
	}
	if len(nsLines) == 0 {
		nsLines = []string{"No nameservers listed"}
	}
	df.Evidence = withSources(df.Evidence, append(sentSources("Registry record", rec.Sent(), nsLines...), delegationSources(c.qs, canon(reg.Domain))...)...)
	res.Findings = append(res.Findings, df)
	how := "RDAP, the registries' structured replacement for WHOIS"
	if reg.Source == "whois" {
		how = "WHOIS on port 43. " + why + ", so WHOIS was used instead; its text has no fixed format, so check the raw answer for anything not shown above"
	}
	res.Findings = append(res.Findings, engine.Finding{
		Severity:    SevInfo,
		Title:       fmt.Sprintf("Data from %s", reg.Server),
		Explanation: fmt.Sprintf("Fetched over %s.", how),
		Plain:       fmt.Sprintf("The ownership details above were read from %s, the official record keeper for this kind of domain.", reg.Server),
		Evidence: map[string]any{"source": reg.Source, "server": reg.Server, "requests": rec.Sent(), "raw": reg.Raw,
			EvSources: sentSources("", rec.Sent(), fmt.Sprintf("A reply of %d characters from %s, kept in full as \"raw\" in this evidence.", len(reg.Raw), reg.Server))},
	})
	return finish()
}

// ExpiryText is how an expiry date is written in findings and on the watch
// list.
func ExpiryText(t time.Time) string { return t.UTC().Format("2 January 2006") }

func registrationFinding(reg *external.Registration, why string, now time.Time) engine.Finding {
	f := engine.Finding{Severity: SevOK, Evidence: map[string]any{"registration": reg, "can_watch_expiry": reg.Expires != nil}}
	who := "Registrar not given"
	if reg.Registrar != "" {
		who = "Registered through " + reg.Registrar
	}
	held := "The company the domain is registered with is not named"
	if reg.Registrar != "" {
		held = "The domain is registered with " + reg.Registrar
	}
	if reg.Created != nil {
		held += " and has been since " + ExpiryText(*reg.Created)
	}
	held += "."
	var parts []string
	if reg.Created != nil {
		parts = append(parts, "It was first registered on "+ExpiryText(*reg.Created)+".")
	}
	switch {
	case reg.Expires == nil:
		f.Severity = SevInfo
		f.Title = who + "; the registry gives no expiry date"
		parts = append(parts, "This registry does not publish an expiry date, so dnsview cannot warn before the domain lapses. Check it with the registrar.")
		f.Plain = held + " Its record does not say when the registration runs out, so check the renewal date there."
	default:
		days := int(reg.Expires.Sub(now).Hours() / 24)
		f.Evidence["days_left"] = days
		switch {
		case reg.Expires.Before(now):
			f.Severity = SevError
			f.Title = fmt.Sprintf("%s; expired on %s", who, ExpiryText(*reg.Expires))
			parts = append(parts, "The registration has passed its expiry date. Registries keep an expired domain for a grace period, then remove it; renew it now.")
			f.Plain = held + fmt.Sprintf(" The registration ran out on %s. Renew it now, before the domain is taken away and the website and email stop for good.", ExpiryText(*reg.Expires))
		case days < expiryErrorDays:
			f.Severity = SevError
			f.Title = fmt.Sprintf("%s; expires in %s, on %s", who, plural(days, "day", "days"), ExpiryText(*reg.Expires))
			parts = append(parts, "Renew it now. When a domain lapses its website and mail stop.")
			f.Plain = held + fmt.Sprintf(" The registration runs out in %s, on %s. Renew it now: if it lapses, the website and email stop working.", plural(days, "day", "days"), ExpiryText(*reg.Expires))
		case days < expiryWarnDays:
			f.Severity = SevWarn
			f.Title = fmt.Sprintf("%s; expires in %d days, on %s", who, days, ExpiryText(*reg.Expires))
			parts = append(parts, "Renew it soon, or check that auto-renew is on at the registrar.")
			f.Plain = held + fmt.Sprintf(" The registration runs out in %d days, on %s. Renew it soon, or check that automatic renewal is switched on.", days, ExpiryText(*reg.Expires))
		default:
			f.Title = fmt.Sprintf("%s; expires on %s", who, ExpiryText(*reg.Expires))
			parts = append(parts, fmt.Sprintf("It expires in %d days.", days))
			f.Plain = held + fmt.Sprintf(" The registration is paid up until %s, %d days from now.", ExpiryText(*reg.Expires), days)
		}
	}
	if reg.Updated != nil {
		parts = append(parts, "The registry record last changed on "+ExpiryText(*reg.Updated)+".")
	}
	f.Explanation = strings.Join(parts, " ")
	return f
}

func statusFinding(reg *external.Registration) (engine.Finding, bool) {
	if len(reg.Status) == 0 {
		return engine.Finding{}, false
	}
	var held []string
	for _, s := range reg.Status {
		for _, h := range holdStatuses {
			if statusKey(s) == h {
				held = append(held, s)
			}
		}
	}
	f := engine.Finding{Severity: SevInfo, Evidence: map[string]any{"status": reg.Status}}
	if len(held) > 0 {
		f.Severity = SevWarn
		f.Title = "Registry status: " + strings.Join(held, ", ")
		f.Explanation = "This status takes the domain out of the DNS or means it is being deleted. Names under it will stop resolving until the registrar lifts it. All status codes: " + strings.Join(reg.Status, ", ") + "."
		f.Plain = "The domain has been put on hold or is being deleted, so its website and email stop working. Contact the company it is registered with to have the hold lifted."
		return f, true
	}
	f.Title = "Registry status: " + strings.Join(reg.Status, ", ")
	f.Explanation = "None of these stops the domain from resolving. Codes with \"prohibited\" are locks that guard against unwanted transfers, changes or deletion."
	f.Plain = "Nothing in the domain's status stops it from working."
	for _, st := range reg.Status {
		if strings.Contains(strings.ToLower(st), "transferprohibited") || strings.Contains(strings.ToLower(st), "transfer prohibited") {
			f.Plain = "The domain is locked against being transferred away, and nothing in its status stops it from working."
			break
		}
	}
	return f, true
}

// delegationFinding compares the nameservers the registry lists with the
// ones the parent zone hands out now.
func delegationFinding(ctx context.Context, e *engine.Engine, c *collector, reg *external.Registration) engine.Finding {
	fqdn := canon(reg.Domain)
	d := walkDelegation(ctx, e, c, fqdn, dns.TypeNS)
	var live []string
	found := false
	for _, h := range d.hops {
		if h.Zone == fqdn {
			live, found = hostNames(h.Servers), true
		}
	}
	sort.Strings(live)
	ev := map[string]any{"registry": reg.Nameservers, "delegation": live}
	switch {
	case !found:
		last := d.last()
		why := last.Why
		if last.Kind == hopNXDomain {
			why = fmt.Sprintf("the servers for %s say the name does not exist", zoneLabel(last.Zone))
		} else if why == "" {
			why = fmt.Sprintf("the servers for %s answered without delegating it", zoneLabel(last.Zone))
		}
		sev := SevWarn
		if len(reg.Nameservers) == 0 {
			sev = SevInfo
		}
		return engine.Finding{Severity: sev, Title: "The domain is not delegated in the DNS",
			Explanation: fmt.Sprintf("Following the delegations from the root did not reach nameservers for %s: %s. A registered domain with no delegation does not resolve.", reg.Domain, why),
			Plain:       fmt.Sprintf("%s is registered but is not connected to any DNS service, so its website and email cannot be found. Set its nameservers at the company it is registered with.", reg.Domain),
			Evidence:    ev}
	case len(reg.Nameservers) == 0:
		return engine.Finding{Severity: SevInfo, Title: "The registry data lists no nameservers to compare",
			Explanation: fmt.Sprintf("The parent zone delegates %s to %s.", reg.Domain, join(live)),
			Plain:       fmt.Sprintf("The ownership record does not say which DNS servers %s uses, so it could not be compared with the %s actually in use.", reg.Domain, plural(len(live), "server", "servers")),
			Evidence:    ev}
	}
	missing, extra := diff(reg.Nameservers, live), diff(live, reg.Nameservers)
	if len(missing) == 0 && len(extra) == 0 {
		return engine.Finding{Severity: SevOK, Title: "Registry nameservers match the live delegation",
			Explanation: fmt.Sprintf("The registry lists %s, and the parent zone delegates to the same %s.", join(reg.Nameservers), plural(len(live), "server", "servers")),
			Plain:       fmt.Sprintf("The DNS servers named in the ownership record are the same %s the internet actually uses for %s, as they should be.", plural(len(live), "server", "servers"), reg.Domain),
			Evidence:    ev}
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, fmt.Sprintf("The registry lists %s, which the parent zone does not delegate to.", join(missing)))
	}
	if len(extra) > 0 {
		parts = append(parts, fmt.Sprintf("The parent zone delegates to %s, which the registry data does not list.", join(extra)))
	}
	ev["only_registry"], ev["only_delegation"] = missing, extra
	return engine.Finding{Severity: SevWarn, Title: "Registry nameservers differ from the live delegation",
		Explanation: strings.Join(parts, " ") + " A nameserver change at the registrar can take a few hours to reach the parent zone; if it has been longer, check the nameservers set at the registrar.",
		Plain:       fmt.Sprintf("The DNS servers named in the ownership record of %s are not the ones the internet is using for it. A recent change can take a few hours to arrive; if nothing was changed recently, check the nameserver settings at the company the domain is registered with.", reg.Domain),
		Evidence:    ev}
}

// ExpiryWatch reads a domain's expiry date for the watch list. The state's
// value is the date, so a renewal shows in the change log.
func ExpiryWatch(ctx context.Context, ext *external.Client, domain string) WatchState {
	reg, _, err := fetchRegistration(ctx, ext, domain)
	switch {
	case errors.Is(err, external.ErrNotRegistered):
		return WatchState{Status: "NOT REGISTERED", Values: []string{}}
	case err != nil:
		return WatchState{Error: err.Error()}
	case reg.Expires == nil:
		return WatchState{Error: fmt.Sprintf("%s gives no expiry date for %s", reg.Server, domain)}
	}
	return WatchState{Status: "REGISTERED", Values: []string{"expires " + reg.Expires.UTC().Format("2006-01-02")}}
}

// delegationSources picks, from a walk down from the root, the answer that
// shows who a zone is delegated to: the last one holding NS records for it,
// which is the parent zone's referral. With none, it is the last answer of
// the walk, which shows why the walk stopped.
func delegationSources(qs []engine.Query, fqdn string) []engine.Source {
	isNS := func(r engine.Record) bool { return r.Type == "NS" && canon(r.Name) == fqdn }
	for i := len(qs) - 1; i >= 0; i-- {
		q := qs[i]
		var recs []engine.Record
		for _, r := range append(append([]engine.Record{}, q.Authority...), q.Answers...) {
			if isNS(r) {
				recs = append(recs, r)
			}
		}
		if len(recs) > 0 {
			return []engine.Source{srcSection(q, "Live delegation", recs)}
		}
	}
	if len(qs) == 0 {
		return []engine.Source{srcNote("Live delegation", bare(fqdn)+" NS", "the root and parent nameservers", "No question could be sent.")}
	}
	return []engine.Source{srcFor("Live delegation (where the walk stopped)", qs[len(qs)-1])}
}
