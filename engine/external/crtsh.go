package external

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"dnsview/engine"
)

// CertName is one hostname seen in certificates logged for a domain.
type CertName struct {
	Name string `json:"name"`
	// Certs is how many logged certificates name it.
	Certs int `json:"certs"`
	// FirstSeen is the earliest start date and LastExpiry the latest end
	// date among those certificates. Either may be nil.
	FirstSeen  *time.Time `json:"first_seen"`
	LastExpiry *time.Time `json:"last_expiry"`
}

// CertSearch is the outcome of one certificate transparency search.
type CertSearch struct {
	Domain string `json:"domain"`
	// Names are the hostnames at or under the domain, sorted.
	Names []CertName `json:"names"`
	// Wildcards are names such as *.example.com. They cover any name one
	// level down, so they are listed but cannot be resolved.
	Wildcards []CertName `json:"wildcards"`
	// Entries is how many certificate entries the service returned.
	Entries int `json:"entries"`
}

// ErrCertSearchDown means crt.sh did not give a usable answer. The service
// is often overloaded, so this is reported as its own case.
type ErrCertSearchDown struct{ Why string }

func (e *ErrCertSearchDown) Error() string { return "crt.sh is not answering: " + e.Why }

type crtEntry struct {
	NameValue string `json:"name_value"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// CertNames searches the public certificate transparency logs, through
// crt.sh, for names under a domain. It sends one request.
func (c *Client) CertNames(ctx context.Context, domain string) (*CertSearch, error) {
	t, err := engine.ParseTarget(domain)
	if err != nil {
		return nil, err
	}
	domain = strings.TrimSuffix(t.Name, ".")
	if t.IsIP || !strings.Contains(domain, ".") || strings.ContainsAny(domain, "*_") {
		return nil, fmt.Errorf("enter a domain name, such as example.com")
	}
	// "%.example.com" matches every logged name that ends in .example.com.
	q := url.Values{"q": {"%." + domain}, "output": {"json"}}
	base := c.o.CrtSh
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	var entries []crtEntry
	_, err = c.getJSON(ctx, call{url: base + "?" + q.Encode(), limit: 48 << 20, timeout: 90 * time.Second}, &entries)
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) {
			return nil, &ErrCertSearchDown{Why: fmt.Sprintf("it answered HTTP %d", se.Status)}
		}
		return nil, &ErrCertSearchDown{Why: strings.TrimPrefix(err.Error(), "crt.sh: ")}
	}

	found := map[string]*CertName{}
	for _, e := range entries {
		from, to := parseDate(e.NotBefore), parseDate(e.NotAfter)
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			// Certificates also carry e-mail addresses and unrelated names;
			// keep hostnames at or under the domain only.
			if name != domain && !strings.HasSuffix(name, "."+domain) {
				continue
			}
			if strings.Contains(strings.TrimPrefix(name, "*."), "*") {
				continue
			}
			if pt, err := engine.ParseTarget(name); err != nil || pt.IsIP {
				continue
			}
			n := found[name]
			if n == nil {
				n = &CertName{Name: name}
				found[name] = n
			}
			n.Certs++
			if from != nil && (n.FirstSeen == nil || from.Before(*n.FirstSeen)) {
				n.FirstSeen = from
			}
			if to != nil && (n.LastExpiry == nil || to.After(*n.LastExpiry)) {
				n.LastExpiry = to
			}
		}
	}
	out := &CertSearch{Domain: domain, Names: []CertName{}, Wildcards: []CertName{}, Entries: len(entries)}
	for _, n := range found {
		if strings.HasPrefix(n.Name, "*.") {
			out.Wildcards = append(out.Wildcards, *n)
		} else {
			out.Names = append(out.Names, *n)
		}
	}
	sort.Slice(out.Names, func(i, j int) bool { return out.Names[i].Name < out.Names[j].Name })
	sort.Slice(out.Wildcards, func(i, j int) bool { return out.Wildcards[i].Name < out.Wildcards[j].Name })
	return out, nil
}
