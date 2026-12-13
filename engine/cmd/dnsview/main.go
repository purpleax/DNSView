// Command dnsview is the engine binary: the CLI and, with "serve", the local
// API server the Mac app talks to.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"dnsview/engine"
)

const version = "1.9.0"

const usage = `dnsview looks up DNS records and shows the full response.

Usage:
  dnsview <name-or-ip> [flags]          same as "dnsview lookup"
  dnsview lookup <name-or-ip> [flags]
  dnsview compare <name-or-ip> [flags]  ask several resolvers and show differences
  dnsview trace <name-or-ip> [flags]    follow the delegations from the root
  dnsview propagation <name-or-ip> [flags]  compare the zone's own nameservers
  dnsview dnssec <name-or-ip> [flags]   validate the DNSSEC chain from the root
  dnsview health <name>                 check the zone's nameservers and records
  dnsview email <domain> [flags]        explain SPF, DKIM, DMARC, MTA-STS and BIMI
  dnsview edge <name-or-ip> [flags]     follow aliases to the final addresses
  dnsview bulk <name>... [flags]        the same lookup for many names
  dnsview bench [name]... [flags]       time the system and public resolvers
  dnsview registration <domain>         registrar, expiry and registry nameservers
  dnsview subdomains <domain>           names seen in certificate transparency logs
  dnsview vendors <domain>              companies its DNS, mail and TXT records point to
  dnsview report <domain> [flags]       discovery report: hosting, vendors, email, DNS
  dnsview security <domain> [flags]     security: every protection that shows from outside
  dnsview cutover <name> [flags]        is a hostname ready to move to a new CDN or host
  dnsview web <name-or-url>             a site's response headers and certificate; connects to the site
  dnsview hosts <name-or-url> --new H   the same request to the current host and to another, compared
  dnsview snapshot <name> [flags]       the records at a name now; compare with an earlier snapshot
  dnsview provider [domain]             your zones at Porkbun; records against live answers
  dnsview watch [command]               the watch list: list, add, remove, check, log
  dnsview domains [command]             local saved domains, groups, tags and notes
  dnsview history [text]                runs saved by the app; show <id>, clear
  dnsview system [name]                 this Mac's resolvers; which one a name would use
  dnsview profiles                      list the built-in resolvers
  dnsview serve                         run the local API for the app
  dnsview version

Lookup flags:
  -t, --type TYPE     record type by name or number; repeat or separate with
                      commas (default A; an IP address is looked up in reverse)
      --all           all common types: %s
  -s, --server RESOLVER  resolver to ask (default: system resolver)
      --tcp           use TCP instead of UDP
      --raw           print dig-style text
      --json          print the same JSON the API returns

Compare flags:
  -t, --type TYPE     one record type (default A)
  -r, --resolver RESOLVER  resolver to include; repeat for more
                      (default: system, authoritative, google, quad9, opendns)
      --json          print the same JSON the API returns

Email flags:
  -s, --selector NAME DKIM selector to look up; repeat or separate with commas
                      (default: the common selector names)
      --exact         check the name exactly as entered; without it a name
                      such as www.example.com is checked at example.com
      --json          print the same JSON the API returns

Edge flags:
      --owner         also look up each address's reverse name and network
                      owner; the owner lookup goes to Team Cymru
      --subnet NET    client subnet to send to the name's own nameservers,
                      such as 203.0.113.0/24; repeat to compare several
      --json          print the same JSON the API returns

Bulk flags:
  -f, --file FILE     read names from a file, one to a line; - is standard input
  -t, --type TYPE     record type; repeat or separate with commas (default A)
  -s, --server RESOLVER  resolver to ask (default: system resolver)
      --tcp           use TCP instead of UDP
      --csv           print the table as CSV
      --json          print the same JSON the API returns
  At most 500 names and 20 questions a second.

Cutover flags:
      --to PROVIDER   the CDN or host it is moving to, by its name on the built-in list
      --target HOST   the hostname the new provider says to point it at
      --json          print the same JSON the API returns
  Both are optional. With neither, the certificate checks report what is published.

Snapshot flags:
      --json          print the snapshot as JSON; save it to a file to compare with later
      --compare FILE  an earlier snapshot saved with --json; prints what has changed since

Report flags:
      --subdomains    add its subdomains; asks crt.sh, a third party
      --web           contact the site and redirects for headers, certificates, security.txt, home page and sign-in checks
      --registration  add registrar and expiry; asks the domain's registry
      --owner         place hosts by network too; asks Team Cymru
      --all           all four, for a complete report

Security flags:
      --web           contact the site and redirects for headers, certificates, security.txt, home page and sign-in checks
      --owner         place hosts by network too; asks Team Cymru
      --all           both, for a complete check

Bench flags:
  -r, --resolver RESOLVER  resolver to measure; repeat for more (default: system,
                      and google, quad9 and opendns over UDP, TLS and HTTPS)
  -f, --file FILE     read names of your own from a file; - is standard input
      --rounds N      rounds of each test, 1 to 5 (default 3)
      --csv           print the table as CSV
      --json          print the same JSON the API returns
  Names given are measured alongside the built-in popular ones, 30 in all.

Health takes --json only. Trace, propagation and dnssec flags:
  -t, --type TYPE     one record type (default A)
      --json          print the same JSON the API returns

Regional propagation (asks Globalping; one round of 20 probes):
  dnsview propagation <name> --regional [--expect VALUE] [-t TYPE]
                      which regions already return the new value. Without
                      --expect, that is what the zone's nameservers return
  dnsview propagation <name> --regional --moved-to WHERE
                      cutover watch: which regions already lead to WHERE, a
                      provider on the built-in list, a hostname the name
                      should alias to, or a network such as 203.0.113.0/24

Registration, subdomains, provider and --regional call third parties, and
only when you run them: the registry's RDAP or WHOIS server, crt.sh,
api.porkbun.com and api.globalping.io. They take --json.
  dnsview provider reads {"porkbun": {"api_key": "…", "secret_key": "…"}}
  from standard input; the key is used once and never saved. It only reads.
  --regional reads an optional {"globalping": {"token": "…"}} the same way.

Saved domains (local only):
  dnsview domains [list] [--json]
  dnsview domains add <name> [--group NAME] [--tags a,b] [--notes TEXT] [--favourite]
  dnsview domains edit <name> [same options, or --unfavourite]
  dnsview domains remove <name>
  Edits change only supplied fields. Use an empty string to clear a field.

Watch commands:
  dnsview watch                         list the watched names and their last answers
  dnsview watch add <name> [-t TYPE] [-r ID]  watch one record type (default A)
                      through a resolver from "dnsview profiles" (default system)
  dnsview watch add <domain> -t EXPIRY  watch the registration's expiry date,
                      read from the registry once a day
  dnsview watch check [id]...           ask now and report what changed
  dnsview watch remove <id>
  dnsview watch log                     every change seen, newest first
  Names are re-checked on their interval only while the app is open.

History commands:
  dnsview domains [command]             local saved domains, groups, tags and notes
  dnsview history [text] [--feature NAME] [--limit N]  list saved runs, newest first
  dnsview history show <id>             print one saved run as Markdown
  dnsview history clear --yes           remove every saved run
  Runs made in the app are saved. Runs made in the terminal are not.

Every command that prints a result takes --md to print it as Markdown, and
the watch and history commands take --json.

A RESOLVER is a built-in ID from "dnsview profiles", or an address:
  9.9.9.9   9.9.9.9:5353   tcp://9.9.9.9   tls://dns.quad9.net
  https://dns.quad9.net/dns-query   quic://dns.quad9.net

Named types: %s
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is the whole program with its inputs and outputs passed in, so tests
// can drive it. It returns the exit code: 0 on success, 1 when a query
// failed, 2 for a usage error.
func run(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	if !notFeatures[args[0]] {
		for _, a := range args {
			if a == "--md" {
				return markdown(args, stdin, stdout, stderr)
			}
		}
	}
	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, "dnsview", version)
		return 0
	case "serve":
		return serve(args[1:], stdin, stdout, stderr)
	case "lookup":
		return lookup(args[1:], stdout, stderr, engine.Options{})
	case "compare":
		return compare(args[1:], stdout, stderr, engine.Options{})
	case "trace":
		return trace(args[1:], stdout, stderr, engine.Options{})
	case "propagation":
		return propagation(args[1:], stdin, stdout, stderr, engine.Options{})
	case "registration":
		return registration(args[1:], stdout, stderr, engine.Options{})
	case "subdomains":
		return subdomains(args[1:], stdout, stderr, engine.Options{})
	case "vendors":
		return vendors(args[1:], stdout, stderr, engine.Options{})
	case "cutover":
		return cutover(args[1:], stdout, stderr, engine.Options{})
	case "web":
		return web(args[1:], stdout, stderr, engine.Options{})
	case "hosts":
		return hosts(args[1:], stdout, stderr, engine.Options{})
	case "snapshot":
		return snapshot(args[1:], stdout, stderr, engine.Options{})
	case "report":
		return report(args[1:], stdout, stderr, engine.Options{})
	case "security":
		return security(args[1:], stdout, stderr, engine.Options{})
	case "provider":
		return provider(args[1:], stdin, stdout, stderr, engine.Options{})
	case "dnssec":
		return dnssec(args[1:], stdout, stderr, engine.Options{})
	case "health":
		return health(args[1:], stdout, stderr, engine.Options{})
	case "email":
		return email(args[1:], stdout, stderr, engine.Options{})
	case "edge":
		return edge(args[1:], stdout, stderr, engine.Options{})
	case "bulk":
		return bulk(args[1:], stdin, stdout, stderr, engine.Options{})
	case "bench":
		return bench(args[1:], stdin, stdout, stderr, engine.Options{})
	case "system":
		return system(args[1:], stdout, stderr)
	case "profiles":
		return profiles(args[1:], stdout, stderr)
	case "domains":
		return domains(args[1:], stdout, stderr)
	case "history":
		return history(args[1:], stdout, stderr)
	case "watch":
		return watchCmd(args[1:], stdout, stderr, engine.Options{})
	}
	return lookup(args, stdout, stderr, engine.Options{})
}

func printUsage(w io.Writer) {
	common := make([]string, len(engine.CommonTypes))
	for i, t := range engine.CommonTypes {
		common[i] = engine.TypeName(t)
	}
	fmt.Fprintf(w, usage, strings.Join(common, " "), strings.Join(engine.ListedTypes, " "))
}

type lookupFlags struct {
	names  []string
	types  []string
	all    bool
	server string
	tcp    bool
	raw    bool
	json   bool
}

// parseLookup reads flags that may come before or after the name.
func parseLookup(args []string) (lookupFlags, error) {
	var f lookupFlags
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		value := func() (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", name)
			}
			i++
			return args[i], nil
		}
		switch {
		case name == "-t" || name == "--type":
			v, err := value()
			if err != nil {
				return f, err
			}
			for _, t := range strings.Split(v, ",") {
				if t = strings.TrimSpace(t); t != "" {
					f.types = append(f.types, t)
				}
			}
		case name == "-s" || name == "--server":
			v, err := value()
			if err != nil {
				return f, err
			}
			f.server = v
		case a == "--all":
			f.all = true
		case a == "--tcp":
			f.tcp = true
		case a == "--raw":
			f.raw = true
		case a == "--json":
			f.json = true
		case strings.HasPrefix(a, "-") && a != "-":
			return f, fmt.Errorf("unknown flag %s", a)
		default:
			f.names = append(f.names, a)
		}
	}
	if len(f.names) != 1 {
		return f, fmt.Errorf("give exactly one name or IP address")
	}
	if f.raw && f.json {
		return f, fmt.Errorf("--raw and --json cannot be used together")
	}
	return f, nil
}

func lookup(args []string, stdout, stderr io.Writer, opts engine.Options) int {
	f, err := parseLookup(args)
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		fmt.Fprintln(stderr, `Run "dnsview --help" for usage.`)
		return 2
	}
	req := engine.LookupRequest{Name: f.names[0], Types: f.types, All: f.all, Server: f.server}
	if p, ok := builtin(f.server); ok {
		req.Server, req.Profile = "", &p
	}
	if f.tcp {
		req.Transport = "tcp"
		if req.Profile != nil {
			fmt.Fprintln(stderr, "dnsview: --tcp cannot be combined with a built-in resolver; use its -tcp profile, such as google-tcp")
			return 2
		}
	}
	eng := engine.New(opts)
	res, err := eng.Lookup(context.Background(), req, nil)
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		return 2
	}

	switch {
	case f.json:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(res)
	case f.raw:
		for i, q := range res.Queries {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			if !q.OK() {
				fmt.Fprintf(stdout, ";; %s: %s\n", q.Question, q.Error)
				continue
			}
			fmt.Fprint(stdout, clean(q.Raw, true))
		}
	default:
		printTable(stdout, res)
	}

	for _, q := range res.Queries {
		if !q.OK() {
			return 1
		}
	}
	return 0
}

func printTable(w io.Writer, res *engine.Result) {
	for i, q := range res.Queries {
		if i > 0 {
			fmt.Fprintln(w)
		}
		if !q.OK() {
			fmt.Fprintf(w, "%s  FAILED\n  %s\n", q.Question, q.Error)
			continue
		}
		note := ""
		if q.Truncated {
			note = "  truncated over UDP, retried over TCP"
		}
		fmt.Fprintf(w, "%s  %s  %s (%s)  %s ms  %d bytes  flags: %s%s\n",
			q.Question, q.Rcode, q.Server, q.Transport, formatMS(q.RTTMS), q.Size, strings.Join(q.Flags, " "), note)
		if len(q.Answers) == 0 {
			fmt.Fprintf(w, "  %s\n", emptyReason(q))
			continue
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		for _, r := range q.Answers {
			fmt.Fprintf(tw, "  %s\t%d\t%s\t%s\n", clean(r.Name, false), r.TTL, r.Type, clean(r.Data, false))
		}
		tw.Flush()
	}
}

func emptyReason(q engine.Query) string {
	switch q.Rcode {
	case "NOERROR":
		return "no records of this type"
	case "NXDOMAIN":
		return "the name does not exist"
	}
	return "no answer (" + q.Rcode + ")"
}

func formatMS(ms float64) string {
	if ms >= 10 {
		return fmt.Sprintf("%.0f", ms)
	}
	return fmt.Sprintf("%.1f", ms)
}

// clean makes record content safe to print: control characters, which a TXT
// record could use to rewrite the terminal, are shown as \xNN.
func clean(s string, keepNewlines bool) string {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' && keepNewlines, r == '\t':
			sb.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			fmt.Fprintf(&sb, "\\x%02x", r)
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
