package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"dnsview/engine"
)

// porkbunReads are the only paths the Porkbun client may ask, all with GET.
// Porkbun's write calls (create, edit, delete, updateNs and the rest) are
// POST requests to other paths; nothing in dnsview can form one.
var porkbunReads = []*regexp.Regexp{
	regexp.MustCompile(`^/ping$`),
	regexp.MustCompile(`^/domain/listAll$`),
	regexp.MustCompile(`^/dns/retrieve/[a-z0-9.-]+$`),
	regexp.MustCompile(`^/domain/getNs/[a-z0-9.-]+$`),
}

// porkbunPageSize is how many domains Porkbun returns in one listing.
const porkbunPageSize = 1000

type porkbun struct {
	c           *Client
	key, secret string
}

// NewPorkbun returns the read-only Porkbun provider. The key and secret are
// sent only to Porkbun, in request headers, and are never logged.
func NewPorkbun(c *Client, key, secret string) Provider {
	return &porkbun{c: c, key: key, secret: secret}
}

func (p *porkbun) Name() string { return "Porkbun" }

type porkbunStatus struct {
	Status  string `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// read sends one GET to one of the allowed read paths.
func (p *porkbun) read(ctx context.Context, path string, query url.Values, out any) error {
	allowed := false
	for _, re := range porkbunReads {
		if re.MatchString(path) {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("dnsview only reads from Porkbun; %q is not one of its read calls", path)
	}
	u := strings.TrimSuffix(p.c.o.Porkbun, "/") + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	header := http.Header{"Accept": {"application/json"}}
	header.Set("X-API-Key", p.key)
	header.Set("X-Secret-API-Key", p.secret)
	pu, _ := url.Parse(u)
	shown := "GET " + path
	if pu != nil {
		shown = "GET " + pu.Path
	}
	data, _, err := p.c.do(ctx, call{method: http.MethodGet, url: u, header: header, pinned: true, shown: shown, limit: 8 << 20})
	if err != nil {
		var se *StatusError
		if !errors.As(err, &se) {
			return err
		}
		var st porkbunStatus
		json.Unmarshal(se.Body, &st)
		return porkbunError(se.Status, st)
	}
	var st porkbunStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return errors.New("Porkbun sent an answer that is not the JSON expected")
	}
	if !strings.EqualFold(st.Status, "SUCCESS") {
		return porkbunError(http.StatusOK, st)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("Porkbun sent an answer that is not the JSON expected")
	}
	return nil
}

// porkbunError puts Porkbun's error codes into words.
func porkbunError(status int, st porkbunStatus) error {
	code := strings.ToUpper(st.Code)
	switch {
	case strings.Contains(code, "INVALID_API_KEYS") || status == http.StatusUnauthorized:
		return errors.New("Porkbun did not accept the API key; check the key and secret in Settings")
	case strings.Contains(code, "API_ACCESS"):
		return errors.New("API access is switched off for this domain at Porkbun; turn it on in the domain's details there to list its records")
	case strings.Contains(code, "RATE_LIMIT") || status == http.StatusTooManyRequests:
		return errors.New("Porkbun is limiting requests; wait a minute and try again")
	}
	msg := strings.TrimSpace(st.Message)
	if msg == "" {
		msg = fmt.Sprintf("HTTP %d", status)
	}
	// Porkbun's message is shown as text; keep it short.
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return fmt.Errorf("Porkbun answered with an error: %s", msg)
}

func (p *porkbun) Check(ctx context.Context) error {
	var out struct {
		CredentialsValid *bool `json:"credentialsValid"`
	}
	if err := p.read(ctx, "/ping", nil, &out); err != nil {
		return err
	}
	if out.CredentialsValid != nil && !*out.CredentialsValid {
		return errors.New("Porkbun did not accept the API key; check the key and secret in Settings")
	}
	return nil
}

// flag reads a value Porkbun sends as true, 1, "1" or "true".
type flag bool

func (f *flag) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	*f = flag(s == "1" || strings.EqualFold(s, "true"))
	return nil
}

// text reads a value Porkbun sends as a string or a number.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = text(s)
		return nil
	}
	*t = text(strings.TrimSpace(string(b)))
	return nil
}

func (p *porkbun) Zones(ctx context.Context) ([]Zone, error) {
	zones := []Zone{}
	for start := 0; start < 10*porkbunPageSize; start += porkbunPageSize {
		var out struct {
			Domains []struct {
				Domain     string `json:"domain"`
				Status     string `json:"status"`
				ExpireDate string `json:"expireDate"`
				AutoRenew  flag   `json:"autoRenew"`
				APIAccess  flag   `json:"apiAccess"`
			} `json:"domains"`
		}
		var q url.Values
		if start > 0 {
			q = url.Values{"start": {strconv.Itoa(start)}}
		}
		if err := p.read(ctx, "/domain/listAll", q, &out); err != nil {
			return nil, err
		}
		for _, d := range out.Domains {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.Domain), "."))
			if t, err := engine.ParseTarget(name); err != nil || t.IsIP {
				continue
			}
			zones = append(zones, Zone{Name: name, Status: d.Status, Expires: parseDate(d.ExpireDate), AutoRenew: bool(d.AutoRenew), APIAccess: bool(d.APIAccess)})
		}
		if len(out.Domains) < porkbunPageSize {
			break
		}
	}
	sort.Slice(zones, func(i, j int) bool { return zones[i].Name < zones[j].Name })
	return zones, nil
}

// zonePath validates a domain before it becomes part of a request path.
func zonePath(zone string) (string, error) {
	t, err := engine.ParseTarget(zone)
	if err != nil {
		return "", err
	}
	name := strings.TrimSuffix(t.Name, ".")
	if t.IsIP || !strings.Contains(name, ".") || strings.ContainsAny(name, "*_") {
		return "", fmt.Errorf("%q is not a domain name", zone)
	}
	return name, nil
}

func (p *porkbun) Records(ctx context.Context, zone string) ([]ProviderRecord, error) {
	name, err := zonePath(zone)
	if err != nil {
		return nil, err
	}
	var out struct {
		Records []struct {
			ID      text   `json:"id"`
			Name    string `json:"name"`
			Type    string `json:"type"`
			Content string `json:"content"`
			TTL     text   `json:"ttl"`
			Prio    text   `json:"prio"`
			Notes   text   `json:"notes"`
		} `json:"records"`
	}
	if err := p.read(ctx, "/dns/retrieve/"+name, nil, &out); err != nil {
		return nil, err
	}
	recs := []ProviderRecord{}
	for _, r := range out.Records {
		rec := ProviderRecord{ID: string(r.ID), Name: strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), ".")),
			Type: strings.ToUpper(strings.TrimSpace(r.Type)), Content: r.Content, Priority: -1, Notes: string(r.Notes)}
		if rec.Name == "" {
			rec.Name = name
		}
		if n, err := strconv.ParseUint(string(r.TTL), 10, 32); err == nil {
			rec.TTL = uint32(n)
		}
		if rec.Type == "MX" || rec.Type == "SRV" {
			rec.Priority = 0
			if n, err := strconv.Atoi(string(r.Prio)); err == nil && n >= 0 {
				rec.Priority = n
			}
		}
		recs = append(recs, rec)
	}
	return recs, nil
}

func (p *porkbun) Nameservers(ctx context.Context, zone string) ([]string, error) {
	name, err := zonePath(zone)
	if err != nil {
		return nil, err
	}
	var out struct {
		NS []string `json:"ns"`
	}
	if err := p.read(ctx, "/domain/getNs/"+name, nil, &out); err != nil {
		return nil, err
	}
	ns := []string{}
	for _, n := range out.NS {
		if n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), ".")); n != "" {
			ns = append(ns, n)
		}
	}
	sort.Strings(ns)
	return ns, nil
}
