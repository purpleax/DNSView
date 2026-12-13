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
- Builds a complete discovery report for a domain: a plain-language summary, what needs attention, the security tools that show from outside, and the technical evidence at the end; exportable as Markdown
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

## Privacy

- The engine listens on `127.0.0.1` only, on a random port, and every request needs a token made fresh at each launch.
- There is no telemetry and nothing loaded from a CDN. The app never checks for updates by itself: it asks GitHub for the latest release only when you choose **Check for Updates…** from the DNSView menu.
- DNS queries go to the resolvers and nameservers you ask about. Five features contact other services, and only when you run them: regional propagation, network-owner lookup, subdomain discovery, registration data and the provider view. [spec.md](spec.md) lists every service and address under "Defaults and external services".
- Every query the app sends appears in its request log.
- Porkbun keys and the optional Globalping token are kept in the macOS Keychain and handed to the engine in memory. dnsview never writes to a provider.

## Build from source

You need Go 1.27 and Xcode 27.

```bash
make build      # the engine and CLI, at bin/dnsview
make test       # Go tests; they pass offline
make app        # build/DNSView.app, signed for this Mac only
make app-test   # Swift tests
```

`make sign` produces the signed, notarised disk image. It needs your own Developer ID certificate and a `notarytool` keychain profile; see [scripts/sign-and-notarise.sh](scripts/sign-and-notarise.sh).

The engine is Go, in `engine/`. The Mac shell is Swift, in `app/`. [spec.md](spec.md) is the specification the project was built from. The [development roadmap](ROADMAP.md) tracks planned releases, task dependencies and acceptance criteria.

## Licence

dnsview is released under the [MIT licence](LICENSE). The licences of the libraries compiled into it are in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
