package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"dnsview/engine"
)

// Registration is what a registry says about a domain, from RDAP or WHOIS.
type Registration struct {
	Domain string `json:"domain"`
	// Source is "rdap" or "whois".
	Source string `json:"source"`
	// Server is the registry server that answered.
	Server      string `json:"server"`
	Registrar   string `json:"registrar"`
	RegistrarID string `json:"registrar_id,omitempty"`
	// Created, Updated and Expires are nil when the registry did not give
	// them or gave them in a form that could not be read.
	Created     *time.Time `json:"created"`
	Updated     *time.Time `json:"updated"`
	Expires     *time.Time `json:"expires"`
	Status      []string   `json:"status"`
	Nameservers []string   `json:"nameservers"`
	// Signed says whether the registry holds DS records for the domain. Nil
	// when it did not say.
	Signed *bool `json:"signed"`
	// Raw is the registry's answer as it came.
	Raw string `json:"raw"`
}

// ErrNoRDAP means the IANA list names no RDAP server for the domain's
// top-level domain, so WHOIS is the only source.
var ErrNoRDAP = errors.New("no RDAP server is listed for this top-level domain")

// ErrNotRegistered means the registry answered that it has no such domain.
var ErrNotRegistered = errors.New("the registry has no such domain")

// Registrable returns the part of a hostname that is registered with a
// registry, such as example.co.uk for www.example.co.uk. It uses the public
// suffix list built into the program; nothing is sent.
func Registrable(name string) (string, error) {
	t, err := engine.ParseTarget(name)
	if err != nil {
		return "", err
	}
	if t.IsIP {
		return "", fmt.Errorf("registration data is for domain names; %s is an IP address", t.Input)
	}
	host := strings.TrimSuffix(t.Name, ".")
	if host == "" || !strings.Contains(host, ".") {
		return "", fmt.Errorf("%q is a top-level domain; enter a domain under it", t.Input)
	}
	if strings.Contains(host, "*") || strings.Contains(host, "_") {
		return "", fmt.Errorf("%q is not a domain name that can be registered", t.Input)
	}
	// The registry's suffix: skip suffixes run by private companies, such as
	// github.io, since the registry of .io is the one to ask.
	suffix := host
	for {
		ps, icann := publicsuffix.PublicSuffix(suffix)
		suffix = ps
		if icann || !strings.Contains(ps, ".") {
			break
		}
		suffix = ps[strings.Index(ps, ".")+1:]
	}
	if host == suffix {
		return "", fmt.Errorf("%q is a public suffix; enter a domain under it", t.Input)
	}
	rest := strings.TrimSuffix(host, "."+suffix)
	if i := strings.LastIndex(rest, "."); i >= 0 {
		rest = rest[i+1:]
	}
	return rest + "." + suffix, nil
}

// rdapBootstrap is the IANA list of RDAP servers by top-level domain.
type rdapBootstrap struct {
	Services [][][]string `json:"services"`
}

// bootstrapTTL is how long the IANA list is kept in memory.
const bootstrapTTL = 24 * time.Hour

func (c *Client) rdapServers(ctx context.Context) (*rdapBootstrap, error) {
	c.mu.Lock()
	if c.bootstrap != nil && time.Since(c.bootAt) < bootstrapTTL {
		b := c.bootstrap
		c.mu.Unlock()
		return b, nil
	}
	c.mu.Unlock()
	var b rdapBootstrap
	if _, err := c.getJSON(ctx, call{url: c.o.RDAPBootstrap, limit: 4 << 20}, &b); err != nil {
		return nil, fmt.Errorf("could not fetch the IANA list of RDAP servers: %w", err)
	}
	c.mu.Lock()
	c.bootstrap, c.bootAt = &b, time.Now()
	c.mu.Unlock()
	return &b, nil
}

// rdapBase picks the RDAP server for a domain: the entry with the longest
// matching suffix, and its https address when it has one.
func (c *Client) rdapBase(b *rdapBootstrap, domain string) string {
	best, bestLen := "", -1
	for _, svc := range b.Services {
		if len(svc) < 2 {
			continue
		}
		for _, tld := range svc[0] {
			tld = strings.ToLower(strings.Trim(tld, "."))
			if domain != tld && !strings.HasSuffix(domain, "."+tld) {
				continue
			}
			if n := strings.Count(tld, "."); n > bestLen {
				pick := ""
				for _, u := range svc[1] {
					if strings.HasPrefix(u, "https://") {
						pick = u
						break
					}
					if c.o.AllowHTTP && strings.HasPrefix(u, "http://") && pick == "" {
						pick = u
					}
				}
				if pick != "" {
					best, bestLen = pick, n
				}
			}
		}
	}
	return best
}

// rdapDomain is the part of an RDAP domain object dnsview reads (RFC 9083).
type rdapDomain struct {
	LDHName string   `json:"ldhName"`
	Status  []string `json:"status"`
	Events  []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Entities []struct {
		Roles     []string        `json:"roles"`
		Handle    string          `json:"handle"`
		VCard     json.RawMessage `json:"vcardArray"`
		PublicIDs []struct {
			Type       string `json:"type"`
			Identifier string `json:"identifier"`
		} `json:"publicIds"`
	} `json:"entities"`
	SecureDNS *struct {
		DelegationSigned *bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

// vcardName reads the "fn" (full name) property of a jCard.
func vcardName(raw json.RawMessage) string {
	var card []json.RawMessage
	if json.Unmarshal(raw, &card) != nil || len(card) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(card[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		var name, value string
		if len(p) >= 4 && json.Unmarshal(p[0], &name) == nil && name == "fn" && json.Unmarshal(p[3], &value) == nil {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// RDAP asks the registry's RDAP server about a registrable domain. It
// returns ErrNoRDAP when the top-level domain has no RDAP server and
// ErrNotRegistered when the registry has no such domain.
func (c *Client) RDAP(ctx context.Context, domain string) (*Registration, error) {
	b, err := c.rdapServers(ctx)
	if err != nil {
		return nil, err
	}
	base := c.rdapBase(b, domain)
	if base == "" {
		return nil, ErrNoRDAP
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	u := base + "domain/" + url.PathEscape(domain)
	host := u
	if pu, err := url.Parse(u); err == nil {
		host = pu.Host
	}
	header := map[string][]string{"Accept": {"application/rdap+json, application/json"}}
	data, _, err := c.do(ctx, call{method: "GET", url: u, header: header, limit: 2 << 20})
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) && se.Status == 404 {
			return nil, ErrNotRegistered
		}
		return nil, err
	}
	var d rdapDomain
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("%s sent an answer that is not RDAP", host)
	}
	reg := &Registration{Domain: domain, Source: "rdap", Server: host, Status: []string{}, Nameservers: []string{}, Raw: indent(data)}
	reg.Status = append(reg.Status, d.Status...)
	for _, ev := range d.Events {
		t := parseDate(ev.Date)
		switch strings.ToLower(ev.Action) {
		case "registration":
			reg.Created = t
		case "expiration":
			reg.Expires = t
		case "last changed":
			reg.Updated = t
		}
	}
	for _, ns := range d.Nameservers {
		if n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns.LDHName), ".")); n != "" {
			reg.Nameservers = append(reg.Nameservers, n)
		}
	}
	sort.Strings(reg.Nameservers)
	for _, e := range d.Entities {
		isRegistrar := false
		for _, r := range e.Roles {
			if strings.EqualFold(r, "registrar") {
				isRegistrar = true
			}
		}
		if !isRegistrar {
			continue
		}
		reg.Registrar = vcardName(e.VCard)
		if reg.Registrar == "" {
			reg.Registrar = e.Handle
		}
		for _, id := range e.PublicIDs {
			if strings.Contains(strings.ToLower(id.Type), "iana") {
				reg.RegistrarID = id.Identifier
			}
		}
	}
	if d.SecureDNS != nil {
		reg.Signed = d.SecureDNS.DelegationSigned
	}
	return reg, nil
}

// indent lays JSON out for reading; text that is not JSON is returned as is.
func indent(data []byte) string {
	var v any
	if json.Unmarshal(data, &v) != nil {
		return string(data)
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return string(data)
	}
	return string(out)
}

// dateLayouts are the date forms registries use, most common first.
var dateLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05Z0700",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05 MST",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"02-Jan-2006 15:04:05 MST",
	"02-Jan-2006",
	"2006.01.02 15:04:05",
	"2006.01.02",
	"2006/01/02 15:04:05",
	"2006/01/02",
	"02.01.2006 15:04:05",
	"02.01.2006",
	"02/01/2006",
	"20060102",
	"January 2 2006",
	"2 January 2006",
	"Mon Jan 2 15:04:05 MST 2006",
	"Mon Jan 2 2006",
}

// parseDate reads a registry date. It returns nil for a form it does not
// know rather than guess.
func parseDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}
