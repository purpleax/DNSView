package checks

import (
	"net/netip"
	"strconv"
	"strings"
)

// unquoteTXT joins the quoted strings of a TXT record's text form into the
// text they carry, undoing \" and \DDD escapes. Text that is not quoted is
// returned as it is.
func unquoteTXT(data string) string {
	s := strings.TrimSpace(data)
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var out strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '"':
			in = !in
		case !in:
			// White space between the strings.
		case ch == '\\' && i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]):
			n, _ := strconv.Atoi(s[i+1 : i+4])
			out.WriteByte(byte(n))
			i += 3
		case ch == '\\' && i+1 < len(s):
			out.WriteByte(s[i+1])
			i++
		default:
			out.WriteByte(ch)
		}
	}
	return out.String()
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func hostValue(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// normValue puts one record value into a form in which the same record
// compares equal whether it came from a DNS answer, a provider's API or
// what someone typed: addresses in their short form, hostnames in lower
// case without the final dot, TXT without its quoting.
func normValue(typ, data string) string {
	data = strings.TrimSpace(data)
	f := strings.Fields(data)
	switch strings.ToUpper(typ) {
	case "A", "AAAA":
		if ip, err := netip.ParseAddr(data); err == nil {
			return ip.String()
		}
		return strings.ToLower(data)
	case "CNAME", "NS", "PTR", "ALIAS", "DNAME":
		return hostValue(data)
	case "MX":
		if len(f) == 2 {
			return f[0] + " " + hostValue(f[1])
		}
	case "SRV":
		if len(f) == 4 {
			return strings.Join(f[:3], " ") + " " + hostValue(f[3])
		}
	case "TXT", "SPF":
		return unquoteTXT(data)
	case "CAA":
		if len(f) >= 3 {
			return f[0] + " " + strings.ToLower(f[1]) + " " + unquoteTXT(strings.Join(f[2:], " "))
		}
	case "SOA":
		if len(f) == 7 {
			return hostValue(f[0]) + " " + hostValue(f[1]) + " " + strings.Join(f[2:], " ")
		}
	}
	return strings.ToLower(strings.Join(f, " "))
}

// exactTypes are the record types normValue understands well enough that a
// difference is a real difference. For the rest, such as TLSA or HTTPS,
// the text form varies between sources, so a mismatch is reported with less
// certainty.
var exactTypes = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "NS": true, "PTR": true, "MX": true, "SRV": true, "TXT": true, "CAA": true}

func normSet(typ string, values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, normValue(typ, v))
	}
	return sortedUnique(out)
}
