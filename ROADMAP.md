# Roadmap

Ideas for future versions of dnsview. Nothing here is built yet, and nothing is promised or dated. The list was written on 5 December 2026 with a Fastly sales engineer in mind: someone finding out how a customer's sites are set up, or running a proof of concept that moves a hostname to Fastly.

The suggested order is the whole-estate CDN map first, then the cutover readiness check.

## Customer discovery (DNS only)

These use only the lookups dnsview already makes.

### Whole-estate CDN map

Run the subdomain search, then name the CDN or host for every hostname found, in one table. It shows at a glance which properties are on a competitor, which have no CDN in front of them and how big the estate is. It mostly combines two existing features: Subdomains, and the CDN naming in CDN & Hosting.

### Vendor footprint from DNS

Name the companies a domain depends on, from records it already publishes:

- the DNS provider, from the nameservers
- the email provider, from the MX records
- other services, from TXT verification records and SPF includes

### Multi-CDN and steering detection

Flag names whose answers alternate between CDNs, or that go through a traffic manager such as NS1, Cedexis or Route 53 weighted records. The client-subnet test in CDN & Hosting already collects the answers this needs.

### Discovery report

A one-page export for a domain, as Markdown or PDF: the CDN map, DNS provider, DNSSEC status and email posture, ready to put in account notes.

## Proof of concept and cutover (DNS only)

### Cutover readiness check

For a hostname about to move to Fastly, check:

- whether its TTL is low enough to cut over and roll back quickly
- whether it is an apex name, which cannot hold a CNAME, and whether its DNS provider offers ALIAS or ANAME records
- whether its CAA records would stop Fastly's certificate authorities issuing a certificate
- whether the `_acme-challenge` record for Fastly TLS exists and is correct

### Before and after snapshot

Save a hostname's answers before a change and show what differs afterwards. History keeps every run, but cannot yet compare two of them.

### Cutover watch

A preset in Propagation that expects "now points at Fastly", so the target value need not be typed.

## Needs HTTP or TLS connections

dnsview sends DNS questions today, plus requests to the few services [spec.md](spec.md) lists. The features below would connect to the customer's own web servers. That is a new kind of request, so each needs an addition to the spec and to its privacy section before it is built.

### Response-header fingerprint

Fetch a site once and read headers such as `Server`, `Via`, `X-Served-By` and `X-Cache`. This confirms the CDN and often reveals a WAF or a second CDN layer that DNS cannot show.

### Certificate details

The issuer, the expiry date and the names on the certificate a site actually serves.

### Fastly against the current host

Request the same URL through the current host and through a Fastly service, then compare the status, the headers and the time to first byte.
