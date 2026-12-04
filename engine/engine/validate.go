package engine

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"golang.org/x/net/idna"
)

// idnProfile converts an international name to its xn-- form the way
// browsers do for lookups. It is not strict about ASCII characters, so
// underscore labels such as _dmarc survive; checkLabel judges those.
var idnProfile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.BidiRule(), idna.StrictDomainName(false))

// Target is a validated lookup input: either a hostname or an IP address.
type Target struct {
	// Input is what the user entered, trimmed.
	Input string
	// Name is the fully qualified name to query. For an IP address it is
	// the reverse-lookup name under in-addr.arpa or ip6.arpa.
	Name string
	// IsIP is true when the input was an IP address.
	IsIP bool
}

// ParseTarget validates input as a hostname or IP address. Nothing is sent
// anywhere until this succeeds.
func ParseTarget(input string) (Target, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return Target{}, fmt.Errorf("enter a hostname or IP address")
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Zone() != "" {
			return Target{}, fmt.Errorf("%q has an interface zone; enter the address without it", s)
		}
		return Target{Input: s, Name: dnsutil.ReverseAddr(ip.Unmap()), IsIP: true}, nil
	}
	if s == "." {
		return Target{Input: s, Name: "."}, nil
	}
	name := strings.TrimSuffix(s, ".")
	if !isASCII(name) {
		ascii, err := idnProfile.ToASCII(name)
		if err != nil || !isASCII(ascii) {
			return Target{}, fmt.Errorf("%q is not a valid international hostname", s)
		}
		name = strings.TrimSuffix(ascii, ".")
	}
	if len(name) > 253 {
		return Target{}, fmt.Errorf("name is %d characters; the limit is 253", len(name))
	}
	for _, label := range strings.Split(name, ".") {
		if err := checkLabel(label); err != nil {
			return Target{}, fmt.Errorf("%q is not a valid hostname: %v", s, err)
		}
	}
	return Target{Input: s, Name: strings.ToLower(name) + "."}, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func checkLabel(label string) error {
	if label == "" {
		return fmt.Errorf("it has an empty label")
	}
	if len(label) > 63 {
		return fmt.Errorf("label %q is longer than 63 characters", label[:20]+"…")
	}
	if label == "*" {
		return nil
	}
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return fmt.Errorf("character %q is not allowed", r)
		}
	}
	return nil
}

// ParseType converts a record type given by name ("MX"), by number ("65") or
// in the generic form ("TYPE65") to its numeric value.
func ParseType(s string) (uint16, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return 0, fmt.Errorf("record type is empty")
	}
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		if n == 0 {
			return 0, fmt.Errorf("record type 0 is not valid")
		}
		return uint16(n), nil
	}
	t, err := dnsutil.StringToType(s)
	if err != nil || t == 0 {
		return 0, fmt.Errorf("unknown record type %q", s)
	}
	switch t {
	case dns.TypeAXFR, dns.TypeIXFR:
		return 0, fmt.Errorf("zone transfers are not supported")
	case dns.TypeOPT, dns.TypeTSIG:
		return 0, fmt.Errorf("%s is not a type that can be queried", s)
	}
	return t, nil
}

// TypeName returns the text form of a record type, "TYPE<n>" when unknown.
func TypeName(t uint16) string { return dnsutil.TypeToString(t) }

// ParseTransport validates a transport name. An empty string means UDP.
// "tls", "https" and "quic" are accepted for dot, doh and doq.
func ParseTransport(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "udp":
		return "udp", nil
	case "tcp":
		return "tcp", nil
	case "dot", "tls":
		return "dot", nil
	case "doh", "https":
		return "doh", nil
	case "doq", "quic":
		return "doq", nil
	}
	return "", fmt.Errorf("unknown transport %q; use udp, tcp, dot, doh or doq", s)
}

// defaultPort is the standard port for each transport.
func defaultPort(transport string) string {
	switch transport {
	case "dot", "doq":
		return "853"
	case "doh":
		return "443"
	}
	return "53"
}

// splitHostPort separates an address into host and port. The host may be an
// IPv4 or IPv6 address, bracketed or not, or a hostname. The port is empty
// when none was given.
func splitHostPort(s string) (host, port string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", fmt.Errorf("server address is empty")
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return ip.Unmap().String(), "", nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		host, port = ap.Addr().Unmap().String(), strconv.Itoa(int(ap.Port()))
	} else if strings.Contains(s, ":") {
		if host, port, err = net.SplitHostPort(s); err != nil {
			return "", "", fmt.Errorf("server %q is not an address; use an IP or hostname, optionally with :port", s)
		}
	} else {
		host = s
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("server port %q is not valid", port)
		}
	}
	if _, err := netip.ParseAddr(host); err != nil {
		t, err := ParseTarget(host)
		if err != nil || t.IsIP || t.Name == "." || strings.Contains(host, "*") || strings.Contains(host, "_") {
			return "", "", fmt.Errorf("server %q is not an IP address or hostname", s)
		}
		host = strings.TrimSuffix(t.Name, ".")
	}
	return host, port, nil
}
