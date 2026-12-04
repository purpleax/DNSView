package external

import (
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"dnsview/engine"
)

// whoisLimit is the most of a WHOIS answer that is read.
const whoisLimit = 256 << 10

// whoisQueries holds the query form of registries whose WHOIS server gives
// only a status line for a bare domain name. %s is the domain.
var whoisQueries = map[string]string{
	// DENIC answers with the domain's nameservers only when asked this way.
	"whois.denic.de": "-T dn,ace %s",
}

// whoisAsk sends one question to a WHOIS server on port 43 and reads the
// answer until the server closes the connection (RFC 3912).
func (c *Client) whoisAsk(ctx context.Context, host, query string) (string, error) {
	addr := net.JoinHostPort(host, whoisPort)
	if c.o.WhoisAddr != nil {
		if a := c.o.WhoisAddr(host); a != "" {
			addr = a
		}
	}
	c.note(ctx, host+":"+whoisPort, "whois", query)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("%s: %s", host, plainError(err))
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", fmt.Errorf("%s: %s", host, plainError(err))
	}
	data, err := io.ReadAll(io.LimitReader(conn, whoisLimit))
	if err != nil && len(data) == 0 {
		return "", fmt.Errorf("%s: %s", host, plainError(err))
	}
	// WHOIS has no declared character set; keep what is valid text.
	return strings.ToValidUTF8(strings.ReplaceAll(string(data), "\r\n", "\n"), "?"), nil
}

// whoisField splits a "key: value" line. Keys are returned in lower case.
func whoisField(line string) (key, value string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ">>>") {
		return "", "", false
	}
	i := strings.Index(line, ":")
	if i <= 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(strings.Trim(line[:i], ".[] ")))
	return key, strings.TrimSpace(line[i+1:]), true
}

// The names registries give each field, in lower case.
var (
	whoisRegistrar = set("registrar", "sponsoring registrar", "registrar name", "registrar organization")
	whoisCreated   = set("creation date", "created", "created on", "registered on", "registered", "registration date",
		"domain registration date", "registration time", "created date", "domain record activated")
	whoisExpires = set("registry expiry date", "expiry date", "expiration date", "registrar registration expiration date",
		"expires", "expires on", "expire", "paid-till", "renewal date", "expiration time", "expire date", "validity", "free-date")
	whoisUpdated = set("updated date", "last updated", "last modified", "changed", "modified", "last-update", "last update")
	whoisStatus  = set("domain status", "status", "state")
	whoisNS      = set("name server", "nserver", "nameserver", "name servers", "nameservers")
)

func set(keys ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// parseWhois reads the fields dnsview shows out of a registry's WHOIS text.
// WHOIS has no fixed format, so this recognises the field names registries
// commonly use and leaves anything else to the raw text.
func parseWhois(domain, server, text string) *Registration {
	reg := &Registration{Domain: domain, Source: "whois", Server: server, Status: []string{}, Nameservers: []string{}, Raw: text}
	seenNS, seenStatus := map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := whoisField(line)
		if !ok || value == "" {
			continue
		}
		switch {
		case whoisRegistrar[key]:
			if reg.Registrar == "" {
				reg.Registrar = value
			}
		case key == "registrar iana id":
			reg.RegistrarID = value
		case whoisCreated[key]:
			if reg.Created == nil {
				reg.Created = parseDate(value)
			}
		case whoisExpires[key]:
			if reg.Expires == nil {
				reg.Expires = parseDate(value)
			}
		case whoisUpdated[key]:
			if reg.Updated == nil {
				reg.Updated = parseDate(value)
			}
		case whoisStatus[key]:
			// "clientTransferProhibited https://icann.org/epp#..." keeps the code only.
			if f := strings.Fields(value); len(f) > 0 && !seenStatus[f[0]] {
				seenStatus[f[0]] = true
				reg.Status = append(reg.Status, strings.TrimSuffix(f[0], ","))
			}
		case whoisNS[key]:
			// "ns1.example.net 192.0.2.1" keeps the name only.
			f := strings.Fields(value)
			if len(f) == 0 {
				continue
			}
			ns := strings.ToLower(strings.TrimSuffix(f[0], "."))
			if t, err := engine.ParseTarget(ns); err == nil && !t.IsIP && strings.Contains(ns, ".") && !seenNS[ns] {
				seenNS[ns] = true
				reg.Nameservers = append(reg.Nameservers, ns)
			}
		case key == "dnssec":
			v := strings.ToLower(value)
			signed := strings.HasPrefix(v, "signed") || v == "yes"
			if signed || strings.HasPrefix(v, "unsigned") || v == "no" {
				reg.Signed = &signed
			}
		case key == "dnskey":
			yes := true
			reg.Signed = &yes
		}
	}
	sort.Strings(reg.Nameservers)
	return reg
}

// whoisMissing reports whether a WHOIS answer says the domain is not
// registered.
func whoisMissing(text string) bool {
	t := strings.ToLower(text)
	for _, s := range []string{"no match for", "not found", "no entries found", "status: free", "no data found", "domain not found", "is available for registration", "no such domain"} {
		if strings.Contains(t, s) {
			return true
		}
	}
	return false
}

// Whois asks the registry's WHOIS server about a registrable domain. The
// server is the one whois.iana.org names for the top-level domain.
func (c *Client) Whois(ctx context.Context, domain string) (*Registration, error) {
	root, err := c.whoisAsk(ctx, c.o.WhoisRoot, domain)
	if err != nil {
		return nil, fmt.Errorf("could not ask IANA which WHOIS server to use: %w", err)
	}
	server := ""
	for _, line := range strings.Split(root, "\n") {
		if key, value, ok := whoisField(line); ok && (key == "refer" || key == "whois") && value != "" {
			server = strings.ToLower(strings.TrimSuffix(value, "."))
			break
		}
	}
	if server == "" {
		return nil, fmt.Errorf("IANA lists no WHOIS server for .%s", domain[strings.LastIndex(domain, ".")+1:])
	}
	// The name comes from a network answer: accept a hostname and nothing else.
	if t, err := engine.ParseTarget(server); err != nil || t.IsIP || !strings.Contains(server, ".") || strings.ContainsAny(server, "*_") {
		return nil, fmt.Errorf("IANA named a WHOIS server that is not a valid hostname")
	}
	query := domain
	if form, ok := whoisQueries[server]; ok {
		query = fmt.Sprintf(form, domain)
	}
	text, err := c.whoisAsk(ctx, server, query)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("%s sent an empty answer; it may be limiting requests", server)
	}
	reg := parseWhois(domain, server, text)
	if whoisMissing(text) && reg.Registrar == "" && len(reg.Nameservers) == 0 && reg.Expires == nil {
		return nil, ErrNotRegistered
	}
	return reg, nil
}
