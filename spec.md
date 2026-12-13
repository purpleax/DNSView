# dnsview Plan

Dec 4, 2026 · @Guy Brown

## Goal and scope

dnsview is a local macOS tool that answers three questions about any name on one screen: what DNS says, which servers say it, and why they differ.

In scope:

- Lookups for every common record type, with full response detail
- Side-by-side comparison across resolvers and authoritative servers
- Delegation trace, propagation checks and DNSSEC chain validation
- Zone health, email-record and edge/CDN analysis
- On-demand resolver performance benchmarks
- Registration data (WHOIS/RDAP) and subdomain discovery from certificate transparency logs
- A website's response headers and certificate, read on request by connecting to the site, and a comparison of a new host with the current one
- A read-only comparison against zones held at a DNS provider, starting with Porkbun
- A watch list with change history and notifications
- A native Mac app with a window and menu bar icon, plus a full command-line mode

Out of scope:

- Running as a DNS server, proxy or ad blocker
- Changing records at any provider; the provider view is read-only
- Zone transfer attempts and subdomain brute-forcing
- Background agents; checks run only while the app is open
- Windows and Linux builds; the target is macOS on Apple Silicon

## Stack

Chosen: option C, a Go engine wrapped in a native Swift app with a window and a menu bar icon. Go has the only mature library that exposes raw DNS responses; Swift supplies the Mac shell, notifications and Keychain access.

| Option | Strengths | Weaknesses |
| --- | --- | --- |
| A. Go binary + embedded browser UI | Full protocol control through the `miekg/dns` library; one file to run; pattern already proven with mdview; a CLI mode comes free | Not a native window; no menu bar icon; watch list only runs while the binary runs |
| B. Native SwiftUI app | Native look, menu bar presence, system notifications | No mature Swift DNS library; Apple's resolver APIs hide flags, signatures and raw answers; more Xcode friction |
| C. Go engine + native Swift shell (chosen) | Native window and menu bar on top of the Go engine | Two toolchains, a packaging step and code signing |
| D. Wrapper around `dig` | Fastest to start | Parses text output; depends on the installed `dig` version; awkward for DNSSEC and encrypted transports |

Supporting choices:

| Component | Choice | Why |
| --- | --- | --- |
| DNS engine | `miekg/dns` | Builds and parses any query; supports UDP, TCP, DNS over TLS, EDNS options and DNSSEC records. Confirm the current module path and version at build time |
| DNS over HTTPS | Go standard `net/http` | A DoH query is a DNS message sent in an HTTPS request, so no extra library is needed |
| DNS over QUIC | `quic-go` | The DNS library does not carry QUIC; this is the standard Go implementation |
| Storage | SQLite through `modernc.org/sqlite` | Pure Go, so the engine stays a single file with no C toolchain |
| UI | One embedded HTML file, vanilla JS, shown in a `WKWebView` | One UI serves the app window; no frontend build step |
| Mac shell | SwiftUI app with `WKWebView` window and `MenuBarExtra` | Starts the Go engine as a bundled helper on a localhost port and hands it the launch token |
| Notifications | `UserNotifications` framework from the shell | Proper system notifications with the app's name and icon |
| Secrets | macOS Keychain | Provider API keys never sit in SQLite or config files |
| Signing | Developer ID plus notarisation, helper binary signed with hardened runtime | Lets colleagues open the app without Gatekeeper warnings; needs a paid Apple Developer Program membership |

The engine is its own Go package with no UI code. The same engine binary is the CLI, so `dnsview` in a terminal works without the app running.

## Features

Fifteen feature areas, each a view in the UI and a subcommand in the CLI.

### 1. Lookup

- Record types: A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV, PTR, HTTPS/SVCB, DS, DNSKEY, TLSA, plus any type by number
- "All common types" in one click, run in parallel
- Reverse lookup when the input is an IP address
- Response detail: status code, flags, TTL, response time, answering server, size, truncation
- Toggle between a readable table and raw `dig`-style text

### 2. Resolver comparison

- One name queried against several resolvers at once, shown as a grid with differences highlighted
- Default set: the system resolver, your home resolver, the zone's authoritative servers, Google, Quad9 and OpenDNS
- Editable resolver profiles, each with address and transport: UDP, TCP, DNS over TLS, DNS over HTTPS or DNS over QUIC
- Flags answers that look filtered, such as `0.0.0.0` or a refused answer from one resolver only

### 3. Delegation trace

- Walks root, TLD and authoritative servers in order, like `dig +trace`
- Shows the referral, glue records and response time at each hop
- Flags lame delegations, where a listed nameserver does not answer for the zone

### 4. Propagation check

Two views of one change: whether the authoritative servers agree, and how far the new answer has spread by region.

At the source:

- Queries every authoritative nameserver directly and compares answers and SOA serial numbers
- Compares the nameserver set at the parent zone against the set the zone itself publishes

By region:

- You enter the name and record type, and optionally the new value you expect; dnsview shows which vantage points already return it. With no value entered, the new value is what the zone's own nameservers return now
- Vantage points: [Globalping](https://globalping.io/) probes spread across regions, each asking its own local resolver; Google, Quad9 and OpenDNS queried directly; and the authoritative servers as the reference
- World map with a marker per probe: green for the new value, amber for the old one, red for an error or no answer
- Table grouped by region (Oceania, Asia, Europe, North America, South America, Africa) with percentage propagated, the answer seen and its remaining TTL
- Agreement is the share of usable replies matching the expected value. Coverage shows usable replies against requested measurements for regional probes and public resolvers separately. Explicit failures and unreported requests are listed separately. Authoritative answers provide the reference and do not count towards either measure
- Re-checks on a timer until at least one regional probe answers and all usable replies match the expected value. Public resolvers alone cannot finish the job. The completion notification includes probe coverage and applies only to responding locations
- Progress chart of overall and per-region percentage over time, saved to history
- Worst-case completion time, calculated from the old record's TTL
- Default of 20 probes every 5 minutes, sized to stay inside Globalping's free allowance; the build must confirm how tests are counted. An optional Globalping token, held in the Keychain, raises the limits
- The map is an SVG embedded in the app, so no map tiles are fetched
- Cutover watch: in place of one exact value, a round can look for where the name should now lead: a CDN or hosting service picked from the built-in list (an answer counts once it passes through an alias that belongs to it), a hostname the name should be an alias of, or a network such as `203.0.113.0/24` the addresses should be in. It works for A, AAAA and CNAME records and cannot be combined with an exact value. Services dnsview knows only by their networks cannot be picked; the hostname or network is entered instead

The regional view is a sample, not a census: each probe reports what one network's resolver has cached.

### 5. DNSSEC

- Validates the chain from the root down: DS, DNSKEY and RRSIG at each level
- Shows algorithm, key tags and signature expiry dates
- Names the exact link where a broken chain fails

### 6. Zone health

- Nameserver count, reachability over UDP and TCP, and consistency
- SOA value sanity checks
- CNAME at the apex, MX pointing at a CNAME, missing CAA
- Dangling CNAMEs that point at a name that no longer exists, a subdomain-takeover risk
- Wildcard detection

### 7. Email records

- SPF parsed into a tree with the lookup count against the limit of 10
- DKIM by selector, DMARC policy explained in plain words
- MTA-STS and BIMI presence

### 8. Edge and CDN view

- CNAME chain flattened to final addresses
- Reverse DNS and network owner for each address, looked up on request through a DNS-based ASN service
- Names the CDN, website platform or cloud host behind the name, from a built-in list matched against the aliases and the network owners; nothing is fetched for this. In the page the owner lookup is ticked by default and can be unticked; on the command line it stays off unless `--owner` is given
- Every tab opens with a short description, in plain words, of what it is for
- Multi-CDN and steering: when a service is named, the name's own nameservers are asked five more times, following the aliases at each zone's nameservers, to see whether the answers move between CDNs or pass through a traffic manager
- Vendors: names the companies a domain's NS, MX and TXT records point to (DNS host, mail provider, services in its SPF record, services it has proved ownership to), from built-in lists. TXT records are shown in full
- Cutover readiness: for a hostname about to be pointed at a new CDN or host, checks four things through the system resolver and the name's own nameservers, and changes nothing. No request goes to another service
  - TTL: the TTL its own nameservers publish for the record, which is how long a cutover or a rollback takes to reach everyone; 300 seconds or less passes
  - Alias: whether the name is the top of its zone, where a CNAME is not allowed, and what its DNS host offers there (ALIAS, ANAME or CNAME flattening) from a built-in list; below the top, whether MX or TXT records at the same name would be displaced by a CNAME
  - CAA: the closest CAA records at or above the name, compared with the certificate authorities the new provider uses, from a built-in list; with no provider known, the authorities allowed are listed
  - Certificate ahead of time: whether an `_acme-challenge` record exists and which provider it hands the proof to
  - The new provider is optional: it is picked from the built-in list of CDNs and hosting services, or worked out from the target hostname the provider gave, which is also checked to lead to an address. No provider is treated specially
  - The built-in lists of certificate authorities and of DNS hosts' apex features are written from public documentation and can fall behind; findings that rest on them say so
- Before and after snapshot: reads the records at a hostname (A, AAAA, CNAME, MX, TXT, NS, CAA, HTTPS and SOA) from the zone's own nameservers, so no cache is in between, and saves the result in history like any other run. Nothing goes to another service
  - Compare with now: against a saved snapshot of the same name, the records are read again and each is marked added, removed, TTL changed or the same, with a finding for each record type that differs showing the earlier and the current answer
  - An SOA record that differs only in its serial is reported as the zone having been edited, not as a change at the name. A changed CNAME says which provider it moved from and to, when the built-in list knows them
  - If the nameservers cannot be found the system resolver is asked instead; the result says so, and TTLs are then not compared
  - Compare only record types successfully read in both snapshots. An empty answer counts as a successful read. A partial comparison warns and lists omitted types alongside any observed changes. With no shared readable types, the comparison reports an error and the CLI exits with code 1
  - A comparison carries the latest reading. The picker offers readings with at least one usable answer, even if a previous comparison had no overlap. Fully unreadable runs remain in history for diagnosis and cannot be used as baselines
  - On the command line a snapshot is saved with `--json` and compared with `--compare FILE`, since the command line does not write to history
- Web check: fetches one address over HTTPS (or HTTP, if that is what was entered) and follows up to 5 redirects, each of which is shown. Only the status, the response headers and the certificate are read; the body is not. It names the CDN, hosting platform, security products and server software the headers give away, from a built-in list, says when more than one layer answered, and reports the certificate's issuer, names and expiry, with a problem if a browser would refuse it or it has expired and a warning under 14 days. A cookie is recognised by its name; its value is never shown
- Compare hosts: asks the host a site's DNS points at and another host, entered as an address or hostname, for the same address, 3 times each on fresh connections, connecting to the other host directly while naming the site. It compares the status, the redirect target, the headers that do not change with every request, who answered, the certificate the new host presents for the name, and the middle time to first byte. Redirects are reported, not followed. No DNS record is changed
- Both of these connect to the website itself, which no other feature does. They run only when Run is pressed in their own section, or when the report's website box, which starts unticked, is ticked. Each request is sent with the User-Agent `dnsview/<version>` and nothing else about the user or the Mac, never through a proxy, and is written to the request log
- Discovery report: a complete check of a domain on one page. It runs the hosting, vendor, email, DNSSEC and health checks, and keeps every finding, not only the problems. It opens with a summary in plain words and a list of what needs attention, then a security section, then one tile per area (website, email, DNS, subdomains, services in use, registration). After the summary it lists every vendor found anywhere in the report, grouped by what it does (CDN, hosting, DNS, receiving and sending email, security, website software, other services), with none left out: a domain that uses several CDNs across its names shows them all. The technical evidence for every statement is numbered and listed at the end. It is exportable as Markdown in the same order. Its subdomains (crt.sh), registration (the registry), network-owner lookup (Team Cymru) and the website's headers and certificate (the site itself) are each included only when ticked; all four are ticked by default in the page and off on the command line, where `--all` turns on all four
- Every finding in every check carries a `plain` sentence beside its technical title and explanation: what it means for someone who does not work with DNS, without record types or protocol terms. The discovery report leads with it
- Security: every protection of a domain that shows from outside, as its own section and as the security section of the discovery report. It runs the hosting, vendor and DNSSEC checks and, when the website box is ticked, the web check, and makes four kinds of request of its own: the CAA records, the DMARC record, an address lookup of eight usual sign-in subdomains (login, sso, auth, id, accounts, identity, signin, idp), one fetch of `/.well-known/security.txt` from the website, and requests for the site's sign-in pages. Sign-in pages are found three ways: links on the home page whose text or address says log in or sign in (at most 4, on the domain itself), seven usual addresses (`/login`, `/signin`, `/sign-in`, `/account/login`, `/user/login`, `/auth/login`, `/wp-login.php`) and the sign-in subdomains that exist; at most 14 are requested, and only the status, headers and certificate of each are read. An address that cannot exist is asked for first, and the usual addresses are tried only when the site answers it with 404 or 410. When the site refuses it (401, 403 or 429) the bot-management row says requests are being refused, without naming a product. What the sign-in pages give away counts towards bot management, web firewall and the content-policy rows, since bot defence is often switched on only there. A sign-in link that leaves the domain is not followed; its hostname names the sign-in provider when it belongs to one. Each kind of protection is one row with plain wording, the products or settings seen and a state (found, partial, none visible, not checked):
  - the sign-in pages found and checked
  - bot management and web firewalls, from response headers and cookie names, and from the alias or network a firewall service is reached through
  - attack absorption, from every delivery network in front of the site
  - human and identity checks, bot-defence scripts and browser-policy monitoring, from the services named in the content security policy and reporting headers
  - encryption (protocol version and certificate), browser protections (four response headers counted, further hardening headers listed) and cookie flags (Secure, HttpOnly, SameSite)
  - email filtering, from the mail records, and the forged-mail policy, from the DMARC record, with the service its reports are sent to
  - signed DNS answers, from the DNSSEC check, and certificate control, from the CAA records
  - the sign-in provider, when a sign-in subdomain is an alias to an identity provider
  - the security contact, from security.txt (contact and expiry lines)
  - other security services the domain has proved its ownership to
- The security check never sends a request that looks like an attack, so a product that leaves no trace on an ordinary response is reported as "none visible from outside", never as missing. Its built-in lists hold only marks a vendor documents or that carry the vendor's own name; they were checked on 6 December 2026
- Overview opens with a card for each area giving its headline: hosting (from the aliases only), email, DNS provider (named from the nameservers with a built-in list) and DNSSEC run with the lookup; registration, subdomains and the network-owner check wait for a button on their card, because they contact a third party
- EDNS Client Subnet testing: send a chosen source subnet to see how answers change by region

### 9. Bulk

- Paste a list of names, pick record types, get one results table
- Export to CSV or JSON

### 10. Watch and history

- Saved names re-checked on an interval while dnsview is running
- Change log with before and after, and a macOS notification on change
- The Mac app polls the oldest pending changes in batches of up to 200 every 30 seconds. Each banner covers one change or a summary of the remaining changes after the first four. A successful submission acknowledges just the changes covered by that banner
- Failed submissions retry on the next poll. If the engine misses an acknowledgement, the running app retries it without resubmitting the banner. Regional acknowledgements identify the run by start time
- While permission is undecided, alerts stay pending. With notifications disabled, changes are acknowledged silently and remain available in the change log
- Every lookup stored locally and searchable
- Export any result as Markdown or JSON

### 11. This Mac

- Current resolvers per network interface, search domains and split-DNS rules, read from `scutil --dns`
- Shows which resolver a given name would actually use, including VPN and tailnet rules
- Displays the cache-flush command to copy, since running it needs admin rights

### 12. Performance

- On-demand benchmark of the system resolver, every saved profile and the public set
- Test names are a mix of popular domains and your own list
- Measures cached and uncached latency; uncached queries use a random label so no resolver can answer from cache
- Reports median, 95th percentile, timeout and failure rate per resolver and per transport
- Ranked table and chart, saved to history so runs can be compared over time

### 13. Subdomain discovery

- Lists names seen for a domain in public certificate transparency logs, run on request only
- Names the CDN, website platform or cloud host of each name found, and sums them up as a CDN map of the domain. Names are placed by their aliases and, when the owner lookup is ticked (the default in the page; off on the command line), by the network of their first address, asked of Team Cymru once for each /24 or /64 and for at most 64 networks a run
- Resolves each found name and flags those that no longer resolve or point at a dangling target
- Passive only: no brute-forcing and no queries against the target beyond normal lookups

### 14. Registration data

- RDAP first, WHOIS as fallback: registrar, creation and expiry dates, status codes, registry nameservers
- Compares the registry's nameserver list with the live delegation
- Domain expiry can be added to the watch list

### 15. Provider view

- Read-only list of your zones and records at Porkbun, using an API key held in the Keychain
- Compares provider records with live authoritative answers and flags drift
- Hidden unless a key is configured, so colleagues without an account see nothing
- Built behind a provider interface so other DNS hosts can be added later

## Architecture

A Go engine with a local API, wrapped by a Swift app; the same engine binary is also the CLI.

| Layer | Location | Responsibility |
| --- | --- | --- |
| Engine | `engine/` (Go) | Builds queries, sends them over the chosen transport, returns structured results. No UI or storage code |
| Checks | `checks/` (Go) | Trace, propagation, DNSSEC, health, email and benchmark logic, each built from engine calls |
| External data | `external/` (Go) | RDAP/WHOIS, certificate transparency search, ASN lookup, the Globalping client and the provider interface with its Porkbun client |
| Store | `store/` (Go) | SQLite: resolver profiles, history, watch list, change log, benchmark runs, propagation runs |
| API | `api/` (Go) | JSON endpoints on `127.0.0.1`; streams partial results so slow resolvers do not block the page |
| UI | `static/index.html` | Embedded single page; calls the API only |
| CLI | `cmd/` (Go) | `dnsview example.com`, `dnsview compare`, `dnsview trace`, `dnsview bench` and the rest |
| Mac shell | `DNSView.app` (Swift) | Launches and stops the engine, hosts the UI in a window, runs the menu bar icon, sends notifications, reads the Keychain |

Rules that keep it maintainable:

- Every check returns the same result shape: findings with a severity, a plain-language explanation and the raw evidence
- All queries run in parallel with a per-query timeout and a global concurrency cap
- Data lives in `~/Library/Application Support/dnsview/`; deleting that folder resets the app
- Go third-party modules are limited to the DNS library, the QUIC library and the SQLite driver
- The shell holds no DNS logic, so the engine can be tested fully from a browser and terminal
- Quitting the app stops the engine process; nothing keeps running

## UI

An app window with one input bar and a tab per feature area, plus a menu bar icon for quick checks.

- Input bar: name or IP, record type picker, resolver set picker, Run
- Tabs: Overview, Compare, Trace, Propagation, DNSSEC, Health, Email, CDN & Hosting (the edge and CDN view), Performance, Subdomains, Registration, Provider, Bulk, Watch, History, This Mac, Settings. They are listed in a sidebar, grouped by purpose: Look up, Discover a domain, Troubleshoot, Change and cutover, Monitor and This Mac
- Overview runs the common lookups and a short health summary, with links into the detailed tabs
- Menu bar: a quick lookup field, the last few results, watch-list status and a button to open the window
- Every result row has a copy button and a "show raw" toggle
- Every finding explains itself in one plain sentence, with the technical evidence underneath
- Every finding in every check shows what it rests on in the same form, as a `sources` list in its evidence: each question asked, who it was put to (resolver or server, address and transport, or the outside service) and the answer that came back in full, including the record's name, TTL and type. Only the questions that finding was drawn from are listed, so it can be checked by asking again. The page shows the list as a table under the finding, the command line prints it, and the Markdown export includes it
- Dark and light themes following the OS
- Results export as Markdown, useful for pasting into a ticket or customer email

## Privacy and security

dnsview contacts only the servers a feature needs, and only when you run that feature.

- The engine binds to `127.0.0.1` only, never the LAN
- The API checks the `Host` and `Origin` headers and requires a per-launch token, so a web page or another local app cannot drive it
- No telemetry, no automatic update checks, no CDN assets; the UI works offline. The Mac app asks GitHub for the latest release only when the user chooses Check for Updates, and installs a download only if it is signed by the same Developer ID team as the running app and notarised by Apple
- A visible request log lists everything sent: time, destination, transport, question
- Names you look up go to the resolvers you chose; the UI says so next to the public-resolver set
- Five features call third parties and run on request only: regional propagation, network-owner lookup, certificate transparency search, RDAP/WHOIS and the provider view
- Two features connect to the website being looked at, over HTTP or HTTPS, and run on request only: the web check and the host comparison. The discovery report and the security check run the web check too unless its box is unticked. The body of a response is read in two places only, both in the security check: `/.well-known/security.txt`, a file published to be read by tools (at most 16 KB), and the home page (at most 512 KB), which is read only to find the links to its sign-in pages. Nothing else of the page is kept or shown. The web check may follow a redirect to a host that was not entered, up to 5 times; every host contacted is shown in the result and in the request log. The discovery report includes the web check only when its box is ticked; the box starts ticked in the page and is off on the command line. Overview and the other sections never connect to a website
- Provider API keys are stored in the Keychain and used read-only; dnsview never writes to a provider
- Bulk and benchmark runs are rate-limited
- Input is validated as a hostname or IP before any query is built
- Exports escape all record content, since TXT records can hold arbitrary text
- The app is signed and notarised, with the hardened runtime enabled on the shell and the engine

## Build phases

One build covering every feature, run as eight checkpoints so each is verified before the next begins.

1. **Core lookup.** Engine over UDP and TCP, CLI lookup, local API with token check, Lookup and Overview tabs, request log.
2. **Compare.** Resolver profiles, DNS over TLS, HTTPS and QUIC, comparison grid with difference highlighting, This Mac tab.
3. **Trace and propagation.** Delegation walk, per-nameserver comparison, parent versus child nameserver sets.
4. **Validation.** DNSSEC chain, zone health checks, email-record analysis, shared findings format.
5. **Edge, bulk and performance.** CNAME chain and network owner, EDNS Client Subnet testing, bulk runs, resolver benchmark, CSV and JSON export.
6. **Watch and history.** SQLite store, saved names, interval checks, change log, Markdown export.
7. **External data.** RDAP/WHOIS, certificate transparency subdomain discovery, read-only Porkbun provider view, regional propagation through Globalping with map and automatic re-checks.
8. **Mac shell.** SwiftUI window and menu bar icon, engine lifecycle, notifications, Keychain, signing and notarisation.

Checkpoints 1 to 7 are fully testable in a browser and terminal before any Swift is written, which keeps the Xcode and signing work to the end. A build this size is harder to verify in one pass, so the build prompt should stop for your review at each checkpoint.

## Acceptance checklist

The build is done when each of these passes on a clean Mac with no network tools installed.

- [ ] The app launches, shows the window and menu bar icon, and answers a lookup with no other software installed
- [ ] `dnsview example.com` prints the same answer in the terminal without the app running
- [ ] Lookup returns correct answers for each listed record type against a known zone
- [ ] Compare highlights a difference when one resolver is pointed at a filtering DNS server
- [ ] The same query succeeds over UDP, TCP, DNS over TLS, DNS over HTTPS and, against a resolver that offers it, DNS over QUIC
- [ ] Trace output matches `dig +trace` hop for hop on three test domains
- [ ] Propagation flags a zone whose nameservers disagree on SOA serial
- [ ] DNSSEC reports valid for a signed zone and names the failing link for a deliberately broken test zone
- [ ] Health flags a dangling CNAME and an apex CNAME on test records
- [ ] SPF analysis reports the correct lookup count for a record with nested includes
- [ ] The benchmark ranks resolvers with median and 95th percentile, and its uncached test cannot be answered from cache
- [ ] Subdomain discovery returns names for a test domain and sends nothing until clicked
- [ ] Registration data shows registrar and expiry over RDAP and falls back to WHOIS where RDAP is absent
- [ ] The provider view lists Porkbun zones, flags a deliberately mismatched record, and makes only read calls
- [ ] With no provider key set, the Provider tab is hidden and the key never appears in SQLite or logs
- [ ] A watched name that changes produces a change-log entry and a system notification
- [ ] A menu bar lookup works with the window closed, and quitting the app ends the engine process
- [ ] A request to the API without the token, or with a foreign `Origin`, is rejected
- [ ] With the network off, the UI loads and every query fails with a clear message rather than hanging
- [ ] The notarised app opens on a second Mac with no Gatekeeper warning
- [ ] A packet capture during idle shows no traffic from dnsview

* [ ] After a test record change, regional propagation shows old and new values by region on the map and table, re-checks automatically, and notifies when every vantage point returns the new value
* [ ] Regional propagation stays inside the Globalping rate limits and shows a clear message when the allowance is used up

## Decisions

Every decision is settled; nothing is left open before the build.

| Decision | Outcome |
| --- | --- |
| Stack | Go engine with a native Swift shell |
| Shell | App window plus menu bar icon |
| Build scope | Everything in one build, with eight review checkpoints |
| Watch list | Runs only while the app is open; no background agent |
| CLI | Full CLI, every feature area as a subcommand |
| Optional areas | Email records, Edge and CDN view, Bulk and This Mac all kept |
| Performance | Added; on-demand benchmark only, no continuous sampling |
| Default public resolvers | Google, Quad9, OpenDNS |
| History | Keep everything, with a clear-all button |
| Zone transfer check | Removed |
| Extras added | Subdomain discovery, Porkbun provider view, DNS over QUIC, WHOIS/RDAP |
| Distribution | Shared with colleagues; Developer ID signing and notarisation |
| Regional propagation | Added; Globalping probes plus public resolvers, automatic re-checks until done, world map and region table |

Confirmed on 4 December 2026:

- Apple Silicon only; no universal build
- Signing uses your own Apple Developer Program membership
- Targets the current macOS release only; newest APIs are used freely, with no backward-compatibility work
- Subdomain discovery uses the public crt.sh search service; a busy answer (HTTP 502, 503 or 504) is asked again, up to four requests a run
- The Porkbun view is strictly read-only and hidden for anyone without a key

## Interfaces

The contracts between the shell, the engine, the UI and the CLI are fixed here so each part can be built and tested alone.

Shell to engine:

- The shell starts the bundled engine with `dnsview serve` and sets `DNSVIEW_PORT` and `DNSVIEW_TOKEN` in its environment
- Provider and Globalping credentials are written to the engine's standard input as one JSON object at launch, then the pipe is closed
- The engine prints one line, `ready`, when it is listening; the shell waits for it before loading the UI
- The shell terminates the engine on quit, and the engine exits by itself if its parent process disappears

UI and menu bar to engine:

- Every request carries `Authorization: Bearer <token>`; the shell injects the token into the web view at load, and the menu bar code uses it directly
- `GET /api/health` returns version and uptime
- `POST /api/<feature>` starts a run for each feature: `lookup`, `compare`, `trace`, `propagation`, `dnssec`, `health`, `email`, `edge`, `bulk`, `bench`, `subdomains`, `registration`, `provider`, `cutover`, `snapshot`, `web`, `hosts`
- `GET /api/services` returns the built-in list of CDNs and hosting services, for the provider picker; it looks nothing up
- Long runs return a run ID at once and stream results from `GET /api/runs/<id>/events` as server-sent events
- `GET` and `POST` on `/api/profiles`, `/api/watch`, `/api/history` and `/api/settings` manage stored data
- `GET /api/system` returns the This Mac view; `GET /api/log` returns the request log

CLI:

- One subcommand per feature, named as the API paths above, plus `serve`
- The CLI runs the engine in-process and needs neither the app nor the server
- `--json` on every subcommand prints the same structure the API returns
- The app's menu offers "Install command-line tool", which links the bundled binary into `/usr/local/bin`

Result shape, shared by every check:

```
{
  "feature": "health",
  "target": "example.com",
  "started": "2026-12-04T03:00:00Z",
  "duration_ms": 412,
  "findings": [
    { "severity": "warn", "title": "...", "explanation": "...", "evidence": { } }
  ],
  "queries": [
    { "server": "9.9.9.9", "transport": "udp", "question": "example.com A",
      "rcode": "NOERROR", "rtt_ms": 18, "answers": [ ], "raw": "..." }
  ]
}
```

## Defaults and external services

Starting values, all editable in Settings, and every outside service the app may contact.

| Setting | Default |
| --- | --- |
| Query timeout and retries | 3 seconds, 1 retry |
| Concurrent queries | 50 |
| Watch interval | 15 minutes |
| Benchmark size | 30 names, 3 rounds, cached and uncached |
| Evidence under each finding | Closed until clicked; Settings can show it open |
| Regional propagation | 20 probes, re-check every 5 minutes, stop after 24 hours |
| History | Kept until cleared |

| Service | Used by | Contacted at |
| --- | --- | --- |
| Google Public DNS | Compare, propagation, benchmark | `8.8.8.8`, `8.8.4.4`, `dns.google` |
| Quad9 | Compare, propagation, benchmark | `9.9.9.9`, `149.112.112.112`, `dns.quad9.net` |
| OpenDNS | Compare, propagation, benchmark | `208.67.222.222`, `208.67.220.220`, `doh.opendns.com` |
| Globalping | Regional propagation | `api.globalping.io` |
| crt.sh | Subdomain discovery | `crt.sh` |
| IANA RDAP bootstrap and registry RDAP servers | Registration data | `data.iana.org`, then the registry it names |
| WHOIS servers | Registration data fallback | Port 43 at the registry's WHOIS host |
| Team Cymru IP-to-ASN | Network owner | DNS queries under `origin.asn.cymru.com` |
| Porkbun API | Provider view | `api.porkbun.com` |
| The website entered, and any it redirects to | Web check, Compare hosts, the report's website box | Port 443 or 80 of that host, or of the new host entered in Compare hosts |
| GitHub | Check for Updates, on request only | `api.github.com` for the latest release, then `github.com` for the download |

The build must confirm each address and API path against the service's current documentation before use. Not every public resolver offers DNS over QUIC, so that transport is tested against one that does.

## Project layout

One repository with the Go engine and the Swift app side by side.

```
dnsview/
  SPEC.md                  this document, exported
  Makefile                 build, test, app, sign targets
  engine/                  Go module
    cmd/dnsview/main.go    CLI entry point and `serve`
    engine/                query building and transports
    checks/                trace, propagation, DNSSEC, health, email, benchmark
    external/              RDAP/WHOIS, crt.sh, ASN, Globalping, provider interface, Porkbun client
    store/                 SQLite schema and queries
    api/                   local JSON API, token check, event streams
    static/index.html      embedded UI
    static/world.svg       embedded map for regional propagation
  app/                     Xcode project
    DNSView/App.swift            app entry, window and menu bar scenes
    DNSView/EngineProcess.swift  starts and stops the bundled engine
    DNSView/WebView.swift        WKWebView host for the UI
    DNSView/MenuBar.swift        quick lookup and watch status
    DNSView/Notifications.swift  change and propagation alerts
    DNSView/Keychain.swift       Porkbun and Globalping credentials
  scripts/
    sign-and-notarise.sh   Developer ID signing, notarytool, staple
```

## Build rules

These apply at every checkpoint.

- Latest stable Go, built for `darwin/arm64` only; Swift and SwiftUI targeting the current macOS release
- The shell generates the launch token and picks a free localhost port, then passes both to the engine as described in Interfaces
- The shell reads the Porkbun API key and secret and any Globalping token from the Keychain and hands them to the engine in memory at launch; they are never written to disk or logged
- Every check has Go unit tests that run against a local test DNS server, so the test suite passes offline
- No third-party dependency beyond the DNS library, the QUIC library and the SQLite driver without asking first
- Signing credentials come from a `notarytool` keychain profile on your Mac and never enter the repository
- Work stops at the end of each checkpoint with a report against the acceptance checklist, and continues only on approval

## Claude Code prompt

Export this document as `SPEC.md` into an empty folder, open Claude Code there and paste:

```
Read SPEC.md in full before doing anything.

Build dnsview exactly as specified. Work through the eight checkpoints
in the Build phases section in order. For each checkpoint:

1. Tell me your plan for the checkpoint and wait for my approval
   before writing or changing any code.
2. Implement only that checkpoint, following the Stack, Features,
   Architecture, Interfaces, Defaults and external services,
   Privacy and security, and Build rules sections.
3. Write and run the tests. Run the relevant items from the
   Acceptance checklist and show me the evidence for each.
4. Stop and report: what was built, which checklist items pass,
   anything that deviates from SPEC.md and why. Wait for approval
   before starting the next checkpoint.

Do not add features, dependencies or network calls that SPEC.md does
not list. If the spec is ambiguous or a listed library or service
does not support something, stop and ask rather than guessing.
Confirm current module paths, versions, service addresses and API
paths against live documentation before using them. Do not start the
Swift app until checkpoints 1 to 7 are approved.
```
