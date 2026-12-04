package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"codeberg.org/miekg/dns"
)

// Profile kinds.
const (
	KindSystem        = "system"        // this Mac's own resolver
	KindAuthoritative = "authoritative" // the zone's nameservers, found per name
	KindServer        = "server"        // a resolver at fixed addresses
)

// Profile is a resolver: where it is and how to talk to it.
type Profile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Transport is "udp", "tcp", "dot", "doh" or "doq". Server profiles only.
	Transport string `json:"transport,omitempty"`
	// Addresses are tried in order. Each is an IP or hostname, optionally
	// with a port. A hostname is looked up through the system resolver.
	Addresses []string `json:"addresses"`
	// ServerName is the name the certificate must match, for the encrypted
	// transports. Empty means the hostname or IP in the address.
	ServerName string `json:"server_name,omitempty"`
	// Path is the DNS over HTTPS path. Empty means /dns-query.
	Path string `json:"path,omitempty"`
	// Builtin profiles ship with dnsview and cannot be removed.
	Builtin bool `json:"builtin"`
	// Default puts the profile in the default comparison set.
	Default bool `json:"default"`
	// Operator names the third party that runs a public resolver, so the
	// UI can say where lookups go.
	Operator string `json:"operator,omitempty"`
}

// Usable reports whether the profile can be queried. The built-in Home
// profile is not until it is given an address.
func (p Profile) Usable() bool {
	return p.Kind != KindServer || len(p.Addresses) > 0
}

// Builtins returns the resolver profiles that ship with dnsview. The
// addresses are the ones listed in SPEC.md (Defaults and external services),
// plus dns.opendns.com for OpenDNS over TLS, and were checked against each
// service on 4 December 2026.
func Builtins() []Profile {
	public := func(id, name, operator, transport, serverName string, def bool, addrs ...string) Profile {
		return Profile{ID: id, Name: name, Kind: KindServer, Transport: transport, Addresses: addrs,
			ServerName: serverName, Builtin: true, Default: def, Operator: operator}
	}
	google := []string{"8.8.8.8", "8.8.4.4"}
	quad9 := []string{"9.9.9.9", "149.112.112.112"}
	opendns := []string{"208.67.222.222", "208.67.220.220"}
	return []Profile{
		{ID: "system", Name: "System", Kind: KindSystem, Addresses: []string{}, Builtin: true, Default: true},
		{ID: "home", Name: "Home", Kind: KindServer, Transport: "udp", Addresses: []string{}, Builtin: true, Default: true},
		{ID: "authoritative", Name: "Authoritative", Kind: KindAuthoritative, Addresses: []string{}, Builtin: true, Default: true},
		public("google", "Google", "Google", "udp", "", true, google...),
		public("quad9", "Quad9", "Quad9", "udp", "", true, quad9...),
		public("opendns", "OpenDNS", "Cisco OpenDNS", "udp", "", true, opendns...),
		public("google-tcp", "Google (TCP)", "Google", "tcp", "", false, google...),
		public("google-dot", "Google (DNS over TLS)", "Google", "dot", "dns.google", false, google...),
		public("google-doh", "Google (DNS over HTTPS)", "Google", "doh", "dns.google", false, google...),
		public("quad9-tcp", "Quad9 (TCP)", "Quad9", "tcp", "", false, quad9...),
		public("quad9-dot", "Quad9 (DNS over TLS)", "Quad9", "dot", "dns.quad9.net", false, quad9...),
		public("quad9-doh", "Quad9 (DNS over HTTPS)", "Quad9", "doh", "dns.quad9.net", false, quad9...),
		public("quad9-doq", "Quad9 (DNS over QUIC)", "Quad9", "doq", "dns.quad9.net", false, quad9...),
		public("opendns-tcp", "OpenDNS (TCP)", "Cisco OpenDNS", "tcp", "", false, opendns...),
		public("opendns-dot", "OpenDNS (DNS over TLS)", "Cisco OpenDNS", "dot", "dns.opendns.com", false, opendns...),
		public("opendns-doh", "OpenDNS (DNS over HTTPS)", "Cisco OpenDNS", "doh", "doh.opendns.com", false, opendns...),
	}
}

// ValidateProfile checks a profile and returns it in normal form.
func ValidateProfile(p Profile) (Profile, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 60 {
		return p, fmt.Errorf("a resolver needs a name of 1 to 60 characters")
	}
	for _, r := range p.Name {
		if r < 0x20 || r == 0x7f {
			return p, fmt.Errorf("resolver name %q has control characters", p.Name)
		}
	}
	switch p.Kind {
	case KindSystem, KindAuthoritative:
		p.Transport, p.Addresses, p.ServerName, p.Path = "", []string{}, "", ""
		return p, nil
	case KindServer:
	default:
		return p, fmt.Errorf("unknown resolver kind %q", p.Kind)
	}
	t, err := ParseTransport(p.Transport)
	if err != nil {
		return p, err
	}
	p.Transport = t
	if len(p.Addresses) > 8 {
		return p, fmt.Errorf("resolver %q has more than 8 addresses", p.Name)
	}
	addrs := []string{}
	for _, a := range p.Addresses {
		if strings.TrimSpace(a) == "" {
			continue
		}
		host, port, err := splitHostPort(a)
		if err != nil {
			return p, err
		}
		if port != "" {
			host = net.JoinHostPort(host, port)
		}
		addrs = append(addrs, host)
	}
	p.Addresses = addrs
	p.ServerName = strings.TrimSpace(p.ServerName)
	if p.ServerName != "" {
		host, port, err := splitHostPort(p.ServerName)
		if err != nil || port != "" {
			return p, fmt.Errorf("server name %q must be a hostname or IP address without a port", p.ServerName)
		}
		p.ServerName = host
	}
	encrypted := t == "dot" || t == "doh" || t == "doq"
	if !encrypted {
		p.ServerName = ""
	}
	p.Path = strings.TrimSpace(p.Path)
	if t != "doh" {
		p.Path = ""
	} else if p.Path != "" {
		if !strings.HasPrefix(p.Path, "/") || len(p.Path) > 200 || strings.ContainsAny(p.Path, " \t\r\n?#\\") {
			return p, fmt.Errorf("DNS over HTTPS path %q must start with / and have no spaces, ? or #", p.Path)
		}
	}
	return p, nil
}

// ParseResolverSpec reads a resolver written on one line: an IP address or
// hostname, optionally with a port, optionally prefixed with a scheme.
//
//	9.9.9.9                      UDP
//	tcp://9.9.9.9                TCP
//	tls://dns.quad9.net          DNS over TLS
//	https://dns.quad9.net/dns-query   DNS over HTTPS
//	quic://dns.quad9.net         DNS over QUIC
func ParseResolverSpec(spec string) (Profile, error) {
	s := strings.TrimSpace(spec)
	p := Profile{Name: s, Kind: KindServer, Transport: "udp"}
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		switch strings.ToLower(scheme) {
		case "udp", "tcp":
			p.Transport = strings.ToLower(scheme)
		case "tls", "dot":
			p.Transport = "dot"
		case "https", "doh":
			p.Transport = "doh"
		case "quic", "doq":
			p.Transport = "doq"
		default:
			return p, fmt.Errorf("unknown resolver scheme %q; use udp, tcp, tls, https or quic", scheme)
		}
		s = rest
		if p.Transport == "doh" {
			if i := strings.Index(s, "/"); i >= 0 {
				s, p.Path = s[:i], s[i:]
			}
		} else {
			s = strings.TrimSuffix(s, "/")
		}
	}
	if s == "" {
		return p, fmt.Errorf("resolver address is empty")
	}
	p.Addresses = []string{s}
	return ValidateProfile(p)
}

// Resolve turns a profile into the upstreams to try, in order. A hostname
// address is looked up through the system resolver, which shows in the
// request log like any other query. The authoritative profile cannot be
// resolved here: it depends on the name being looked up.
func (e *Engine) Resolve(ctx context.Context, p Profile) ([]Upstream, error) {
	switch p.Kind {
	case KindSystem:
		servers, err := e.SystemServers()
		if err != nil {
			return nil, err
		}
		ups := make([]Upstream, len(servers))
		for i, s := range servers {
			ups[i] = Upstream{Transport: "udp", Addr: s}
		}
		return ups, nil
	case KindAuthoritative:
		return nil, fmt.Errorf("the authoritative servers depend on the name being looked up")
	}
	if len(p.Addresses) == 0 {
		return nil, fmt.Errorf("resolver %q has no address yet; add one in Settings", p.Name)
	}
	var ups []Upstream
	var firstErr error
	for _, a := range p.Addresses {
		host, port, err := splitHostPort(a)
		if err != nil {
			return nil, err
		}
		if port == "" {
			port = defaultPort(p.Transport)
		}
		u := Upstream{Transport: p.Transport, TLSName: p.ServerName, Path: p.Path}
		if _, err := netip.ParseAddr(host); err == nil {
			u.Addr = net.JoinHostPort(host, port)
		} else {
			ip, err := e.LookupHost(ctx, host)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			u.Addr = net.JoinHostPort(ip, port)
			if u.TLSName == "" && p.Transport != "udp" && p.Transport != "tcp" {
				u.TLSName = host
			}
		}
		ups = append(ups, u)
	}
	if len(ups) == 0 {
		return nil, firstErr
	}
	return ups, nil
}

// LookupHost finds an address for a server's hostname through the system
// resolver: IPv4 first, then IPv6.
func (e *Engine) LookupHost(ctx context.Context, host string) (string, error) {
	servers, err := e.SystemServers()
	if err != nil {
		return "", fmt.Errorf("cannot look up %s: %v", host, err)
	}
	ups := make([]Upstream, len(servers))
	for i, s := range servers {
		ups[i] = Upstream{Transport: "udp", Addr: s}
	}
	name := strings.ToLower(strings.TrimSuffix(host, ".")) + "."
	var lastErr string
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := e.ExchangeFirst(ctx, Request{Name: name, Type: t}, ups)
		if !q.OK() {
			lastErr = q.Error
			continue
		}
		for _, r := range q.Answers {
			if r.Type == TypeName(t) {
				return r.Data, nil
			}
		}
	}
	if lastErr != "" {
		return "", fmt.Errorf("cannot look up %s: %s", host, lastErr)
	}
	return "", fmt.Errorf("%s has no address in DNS", host)
}
