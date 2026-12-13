# dnsview

dnsview is a local macOS tool that answers three questions about any name on one screen: what DNS says, which servers say it, and why they differ.

It is a native Mac app with a window and a menu bar icon, and the same program is a full command-line tool.

## What it does

- Looks up every common record type and shows the full response
- Compares answers side by side across resolvers and a zone's own nameservers
- Traces delegation from the root, checks propagation and validates the DNSSEC chain
- Checks zone health, email records (SPF, DKIM, DMARC, MTA-STS, BIMI) and edge/CDN aliases
- Names the CDN or host behind a name, maps a whole domain's subdomains to their CDNs, and spots multi-CDN setups
- Lists the companies a domain relies on, from its DNS, mail and TXT records
- Builds a complete discovery report for a domain: a plain-language summary, what needs attention, the security tools that show from outside, and the technical evidence at the end; exportable as PDF, standalone HTML, Markdown or JSON
- Shows every protection of a domain that is visible from outside, in its own Security section: bot defence, web firewalls, human checks, encryption, browser and cookie settings, email filtering, forged-mail policy, signed DNS, sign-in provider and security contact. It never sends a test attack
- Checks whether a hostname is ready to move to a new CDN or host: TTL, alias rules, CAA and certificate challenge
- Takes a snapshot of a hostname's records before a change and shows exactly what differs afterwards
- Reads a website's response headers and certificate to confirm its CDN, spot a second layer or firewall, and check expiry
- Tests a new CDN or host against the current one before any DNS change, and watches a cutover across regions. The regional check shows how many probes answered and requires at least one regional reply and agreement among all usable answers to finish
- Benchmarks resolvers on request
- Shows registration data (RDAP, with WHOIS as fallback) and subdomains seen in certificate transparency logs
- Compares zones held at Porkbun against live answers, read-only
- Watches names and notifies you when an answer changes

## Install

dnsview needs macOS 27 or later on an Apple Silicon Mac.

1. Download `DNSView-<version>.dmg` from the [latest release](../../releases/latest).
2. Open it and drag DNSView to Applications.
3. Open DNSView. The app is signed and notarised, so macOS opens it without a warning.

To update later, choose **Check for Updates…** from the DNSView menu. The app downloads the new version from this repository's releases and installs it only if it is signed by the same developer and notarised by Apple.

To use it from Terminal as well, choose **Install Command-Line Tool…** from the DNSView menu, then run `dnsview --help`.

## Saved domains

Click **Save** beside **Run** to review the current hostname and any existing details. Click **Save** in the form to confirm, or **Cancel** to leave the list unchanged. You can also open **Saved domains → Add domain**. Assign one optional group, add comma-separated tags and keep notes. Star favourites to put them first. Search across names, groups, tags and notes, or filter by group and favourites.

Saving `dev.api.example.com.au` automatically saves `example.com.au` if needed. Open the root’s expandable list to see all saved subdomains together. Each keeps its own notes, group, tags and favourite. Existing bookmarks are grouped once on upgrade. **Use in Overview** fills in the name and waits for **Run**.

Removing a root keeps its subdomains as independent entries by default. Tick the option to remove them too. Both choices keep history and watches. Saving another subdomain creates the root again.

The CLI shares the app’s local list.

```sh
dnsview domains add example.com --group Work --tags web,prod --favourite
dnsview domains edit example.com --notes "Check after migration"
dnsview domains --json
dnsview domains remove example.com
```

Notes are plain text in the local database. Command-line arguments can also appear in shell history. Keep secrets out of notes.

## Domain dashboard

Open **Dashboard** and choose a saved domain. Six cards show DNS, email, certificate, registration, providers and recent changes. Each card shows the source and time of the latest relevant saved check or Discovery report section. **View evidence** opens the saved run. Expand a watch event to see the previous and new values.

**Recent** describes the age of the evidence. Check the finding for any problems. DNS, email, providers and changes become **Stale** after 24 hours. Certificate and registration results become stale after 7 days. **Incomplete** flags gaps in a saved check. **Missing** means there is no matching evidence.

Opening the dashboard uses local data only. To update a card, open its tool, review the options and press **Run**. Return to Dashboard to see the saved result.

## Infrastructure

Open **Infrastructure** from the sidebar or the selected domain’s Dashboard. The picker shows each saved root once. For example, select `example.com` to see connections for both `example.com` and `www.example.com`. Removing the root alone makes its remaining subdomains individually selectable. **Diagram** connects nameservers, mail servers, aliases and addresses. **Paths** groups the same connections by route. Both views open with **Show all** active. Search connected subdomains or select **Main domain** to narrow the view.

Select a connection to see its record type, source and time. **View evidence** reopens the saved run. Provider names are inferred from hostnames using local rules. A shared target appears once in the diagram. Loops and paths with missing evidence are marked.

**Combined evidence** starts with the latest Discovery report for the selected domain and includes checks made since then. Until you have a report, it starts with the latest saved check. For a root with saved subdomains, DNSView also includes the latest check for each saved name, even if it predates the report. Newer observations take precedence. Choose an individual run to see only its evidence.

Saved subdomains without a connection appear below the map. **Look up** immediately asks the resolver selected in **Single lookup** for A, AAAA, CNAME, MX and NS records for that name. DNSView saves the result in History and refreshes the map. Opening the map and changing views stay offline.

Diagram and Paths hide isolated names and failed lookups. Nameservers, mail servers and aliases remain visible when their IP address is unknown. The original results remain in History.

## Compare saved Discovery reports

In **Discovery report**, select **Compare** above the results. Choose a domain from History. The latest two reports are selected automatically. Change **Earlier** or **Later** to compare a different pair. This works offline and leaves the current report in place.

Expand a finding to see the earlier and later evidence side by side. **Added** shows new findings in previously checked sections. **Changed** includes provider and configuration changes even when severity stays the same. **Resolved** requires a warning or error followed by a successful result for the same check and subject. **Unverified** includes missing observations, failed or skipped checks and ambiguous matches. **Unchanged** starts collapsed.

Older reports may lack stable identifiers or coverage details. DNSView matches recognisable structured evidence where possible. For the most reliable comparison, use two new reports with the same options.

## Export a report

Choose **Export** above a completed check or Discovery comparison. Select **PDF** or **Standalone HTML**. Only **Summary** is selected initially. Add the sections you need, then choose **Save**. The report includes the check time, export time and available coverage information. Comparisons include both report times.

Select a detail section to enable **Include technical evidence**. Evidence appears at the end. In Discovery, **DNS answers** contains queries from across the whole run. Leave that section off when sharing only one area.

Both formats work offline. Names and addresses stay visible. Review the file before sharing, especially when including technical evidence. The existing Markdown, JSON and CSV downloads keep their original contents and controls.

## Privacy

DNSView stores history on this Mac. The app connects to its engine on a random loopback port with a per-launch API token. Opening saved results makes no external requests. There is no telemetry or remote UI content.

| When you run a check | Where requests go |
| --- | --- |
| Infrastructure → Look up | The resolver selected in Single lookup receives the selected subdomain and five DNS record queries. |
| DNS tools and watches | Selected or system resolvers and, where needed, authoritative nameservers. Watches repeat while the app is open. |
| Regional propagation | Globalping and three public resolvers receive the name and record type. Checks repeat until completion, cancellation or timeout. |
| Web check and Compare hosts | Web check contacts the site and follows up to five redirects, which can lead to other hosts. Compare hosts contacts both destinations directly without following redirects. |
| Discovery report and Security | Both run DNS checks. Optional website checks contact the site and redirects, read headers, certificates, `security.txt` and part of the home page, and request sign-in pages. Optional network identification uses Team Cymru. Discovery can also request subdomains and registration data. |
| Subdomains, registration and network owners | crt.sh receives the domain. Registration and expiry watches use IANA and registry services. Network lookups send address or network information through DNS to Team Cymru. |
| Provider records and updates | Provider records reads from Porkbun. **Check for Updates…** contacts GitHub only when requested. |

The optional checks in Discovery report and Security start **on in the app**. Untick any you want to skip before pressing Run. In the CLI, enable individual options or use `--all`. See the [service list](spec.md#defaults-and-external-services) for details.

The Request log shows recent engine activity, including DNS questions, destinations and web request paths. URLs can include query strings. Avoid entering private tokens in URLs. Review saved results before sharing exports. Porkbun credentials and the optional Globalping token stay in Keychain and are passed to the engine in memory.

## Build from source

You need Go 1.27 and Xcode 27.

```bash
make build      # the engine and CLI, at bin/dnsview
make test       # Go tests; they pass offline
make app        # build/DNSView.app, signed for this Mac only
make app-test   # Swift tests
make race-test  # Go race detector
make ui-test    # WebKit against local DNS and temporary history
```

[CI](.github/workflows/verify.yml) runs on pushes and pull requests. It downloads Go dependencies before running the offline suite. If the runner lacks macOS 27 and Xcode 27 on Apple Silicon, the summary records the skipped Swift suite. Before release, run `make app-test` and `make ui-test` on a compatible Mac and record any skipped tests separately. The live updater test requires an explicit disposable signed app copy and contacts GitHub. See [the test instructions](app/DNSViewTests/ShellTests.swift).

`make sign` produces the signed, notarised disk image. It needs your own Developer ID certificate and a `notarytool` keychain profile; see [scripts/sign-and-notarise.sh](scripts/sign-and-notarise.sh).

The engine is Go, in `engine/`. The Mac shell is Swift, in `app/`. [spec.md](spec.md) is the specification the project was built from. The [development roadmap](ROADMAP.md) tracks planned releases, task dependencies and acceptance criteria.

## Licence

dnsview is released under the [MIT licence](LICENSE). The licences of the libraries compiled into it are in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
