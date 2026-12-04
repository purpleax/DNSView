package engine

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"codeberg.org/miekg/dns/dnsconf"
)

// FlushCommand clears the macOS DNS cache. dnsview only displays it: running
// it needs admin rights.
const FlushCommand = "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder"

// SystemResolver is one resolver entry from "scutil --dns".
type SystemResolver struct {
	Number int `json:"number"`
	// Domain is set on a split-DNS rule: names under it go to this resolver.
	Domain        string   `json:"domain,omitempty"`
	SearchDomains []string `json:"search_domains"`
	Nameservers   []string `json:"nameservers"`
	Port          int      `json:"port,omitempty"`
	// Interface is the network interface, such as en0 or utun4.
	Interface string `json:"interface,omitempty"`
	// Options holds flags such as "mdns" for multicast DNS.
	Options   string `json:"options,omitempty"`
	Flags     string `json:"flags,omitempty"`
	Reach     string `json:"reach,omitempty"`
	Reachable bool   `json:"reachable"`
	Order     int    `json:"order,omitempty"`
	// Scoped resolvers apply only to traffic bound to their interface.
	Scoped bool `json:"scoped"`
}

// SystemMatch says which resolver a name would use on this Mac, and why.
type SystemMatch struct {
	Name        string          `json:"name"`
	Resolver    *SystemResolver `json:"resolver"`
	Explanation string          `json:"explanation"`
}

// SystemInfo is the This Mac view.
type SystemInfo struct {
	Resolvers     []SystemResolver `json:"resolvers"`
	SearchDomains []string         `json:"search_domains"`
	FlushCommand  string           `json:"flush_command"`
	Match         *SystemMatch     `json:"match,omitempty"`
}

var (
	resolverLine = regexp.MustCompile(`^resolver #(\d+)$`)
	fieldLine    = regexp.MustCompile(`^([a-z_ ]+?)(\[\d+\])?\s*:\s*(.*)$`)
	ifLine       = regexp.MustCompile(`\(([^)]+)\)`)
)

// ParseScutil reads the output of "scutil --dns".
func ParseScutil(out string) []SystemResolver {
	var (
		list   []SystemResolver
		cur    *SystemResolver
		scoped bool
	)
	flush := func() {
		if cur != nil {
			list = append(list, *cur)
			cur = nil
		}
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "DNS configuration") {
			flush()
			scoped = strings.Contains(line, "scoped")
			continue
		}
		if m := resolverLine.FindStringSubmatch(line); m != nil {
			flush()
			n, _ := strconv.Atoi(m[1])
			cur = &SystemResolver{Number: n, Scoped: scoped, SearchDomains: []string{}, Nameservers: []string{}}
			continue
		}
		m := fieldLine.FindStringSubmatch(line)
		if cur == nil || m == nil {
			continue
		}
		val := strings.TrimSpace(m[3])
		switch strings.TrimSpace(m[1]) {
		case "search domain":
			cur.SearchDomains = append(cur.SearchDomains, val)
		case "nameserver":
			cur.Nameservers = append(cur.Nameservers, val)
		case "domain":
			cur.Domain = strings.ToLower(strings.TrimSuffix(val, "."))
		case "port":
			cur.Port, _ = strconv.Atoi(val)
		case "if_index":
			if im := ifLine.FindStringSubmatch(val); im != nil {
				cur.Interface = im[1]
			}
		case "options":
			cur.Options = val
		case "flags":
			cur.Flags = val
		case "order":
			cur.Order, _ = strconv.Atoi(val)
		case "reach":
			cur.Reach = val
			cur.Reachable = strings.Contains(val, "Reachable") && !strings.Contains(val, "Not Reachable")
		}
	}
	flush()
	return list
}

// primary returns the default resolver: the first unscoped entry that is
// not a split-DNS rule and has nameservers.
func primary(list []SystemResolver) *SystemResolver {
	for i := range list {
		r := &list[i]
		if !r.Scoped && r.Domain == "" && len(r.Nameservers) > 0 {
			return r
		}
	}
	return nil
}

// MatchResolver works out which resolver macOS would use for a name. A
// split-DNS rule wins when the name is under its domain, the longest domain
// first and then the lowest order; everything else goes to the default.
func MatchResolver(list []SystemResolver, name string) SystemMatch {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	m := SystemMatch{Name: n}
	var best *SystemResolver
	for i := range list {
		r := &list[i]
		if r.Scoped || r.Domain == "" {
			continue
		}
		if n != r.Domain && !strings.HasSuffix(n, "."+r.Domain) {
			continue
		}
		if best == nil || len(r.Domain) > len(best.Domain) || (len(r.Domain) == len(best.Domain) && r.Order < best.Order) {
			best = r
		}
	}
	if best != nil {
		m.Resolver = best
		switch {
		case strings.Contains(best.Options, "mdns"):
			m.Explanation = fmt.Sprintf("%s is under %q, which this Mac answers with multicast DNS (Bonjour) on the local network rather than asking a DNS server.", n, best.Domain)
		case len(best.Nameservers) == 0:
			m.Explanation = fmt.Sprintf("%s matches the rule for %q, which has no nameservers, so it will not resolve.", n, best.Domain)
		default:
			via := ""
			if best.Interface != "" {
				via = " through " + best.Interface
			}
			m.Explanation = fmt.Sprintf("%s matches the split-DNS rule for %q, so it goes to %s%s instead of the default resolver.", n, best.Domain, strings.Join(best.Nameservers, ", "), via)
		}
		return m
	}
	if p := primary(list); p != nil {
		m.Resolver = p
		via := ""
		if p.Interface != "" {
			via = " through " + p.Interface
		}
		m.Explanation = fmt.Sprintf("No split-DNS rule covers %s, so it goes to the default resolver, %s%s.", n, strings.Join(p.Nameservers, ", "), via)
		return m
	}
	m.Explanation = "This Mac has no default resolver right now; it may be offline."
	return m
}

// runScutil is replaced in tests.
var runScutil = func(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	return string(out), err
}

// System reads this Mac's resolver configuration. If name is not empty the
// result also says which resolver that name would use.
func (e *Engine) System(ctx context.Context, name string) (*SystemInfo, error) {
	out, err := runScutil(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot read this Mac's DNS configuration with scutil: %v", err)
	}
	info := &SystemInfo{Resolvers: ParseScutil(out), SearchDomains: []string{}, FlushCommand: FlushCommand}
	if info.Resolvers == nil {
		info.Resolvers = []SystemResolver{}
	}
	seen := map[string]bool{}
	for _, r := range info.Resolvers {
		for _, d := range r.SearchDomains {
			if !r.Scoped && !seen[d] {
				seen[d] = true
				info.SearchDomains = append(info.SearchDomains, d)
			}
		}
	}
	sort.SliceStable(info.Resolvers, func(i, j int) bool {
		a, b := info.Resolvers[i], info.Resolvers[j]
		if a.Scoped != b.Scoped {
			return !a.Scoped
		}
		return a.Number < b.Number
	})
	if strings.TrimSpace(name) != "" {
		t, err := ParseTarget(name)
		if err != nil {
			return nil, err
		}
		m := MatchResolver(info.Resolvers, t.Name)
		info.Match = &m
	}
	return info, nil
}

// SystemServers returns the system resolver addresses as host:port. They
// come from "scutil --dns", which is what macOS itself uses; /etc/resolv.conf
// is the fallback if scutil cannot be run.
func (e *Engine) SystemServers() ([]string, error) {
	if len(e.system) > 0 {
		return e.system, nil
	}
	if out, err := runScutil(context.Background()); err == nil {
		if p := primary(ParseScutil(out)); p != nil {
			port := "53"
			if p.Port > 0 {
				port = strconv.Itoa(p.Port)
			}
			if servers := hostPorts(p.Nameservers, port); len(servers) > 0 {
				return servers, nil
			}
		}
	}
	if conf, err := dnsconf.FromFile("/etc/resolv.conf"); err == nil {
		port := conf.Port
		if port == "" {
			port = "53"
		}
		if servers := hostPorts(conf.Servers, port); len(servers) > 0 {
			return servers, nil
		}
	}
	return nil, fmt.Errorf("this Mac has no system resolver configured; it may be offline. Choose another resolver to query one directly")
}

func hostPorts(addrs []string, port string) []string {
	var out []string
	for _, s := range addrs {
		if _, err := netip.ParseAddr(s); err == nil {
			out = append(out, net.JoinHostPort(s, port))
		}
	}
	return out
}
