# Roadmap

Ideas for future versions of dnsview. Nothing below is built yet, and nothing is promised or dated. The list was written on 5 December 2026 for anyone finding out how a domain's sites are set up, or moving a hostname from one CDN or host to another. No feature is tied to one provider: each works from the built-in list of CDNs and hosting services, or from a target the user enters.

The suggested next item is the cutover readiness check.

Built since this list was written: all four customer discovery items. The whole-estate CDN map is in Subdomains & CDN map, the vendor footprint is in Vendors, multi-CDN and steering detection is in CDN & Hosting, and the discovery report is its own section. The report exports as Markdown; a PDF export is not built.

## Proof of concept and cutover (DNS only)

### Cutover readiness check

For a hostname about to move to a new CDN or host, which the user picks from the built-in list or gives as a target hostname, check:

- whether its TTL is low enough to cut over and roll back quickly
- whether it is an apex name, which cannot hold a CNAME, and whether its DNS provider offers ALIAS or ANAME records
- whether its CAA records would stop the certificate authorities the new provider uses from issuing a certificate, for the providers whose authorities dnsview knows; otherwise the CAA records are shown with the authorities they allow
- whether an `_acme-challenge` record exists and where it points, since most providers ask for one to issue a certificate before the cutover

### Before and after snapshot

Save a hostname's answers before a change and show what differs afterwards. History keeps every run, but cannot yet compare two of them.

### Cutover watch

A preset in Propagation that expects "now points at the new provider" and not one exact value. The user picks any CDN or hosting service from the built-in list, or enters a target hostname or address range, and each vantage point is marked as moved once its answer leads there.

## Needs HTTP or TLS connections

dnsview sends DNS questions today, plus requests to the few services [spec.md](spec.md) lists. The features below would connect to the customer's own web servers. That is a new kind of request, so each needs an addition to the spec and to its privacy section before it is built.

### Response-header fingerprint

Fetch a site once and read headers such as `Server`, `Via`, `X-Served-By` and `X-Cache`. This confirms the CDN and often reveals a WAF or a second CDN layer that DNS cannot show.

### Certificate details

The issuer, the expiry date and the names on the certificate a site actually serves.

### New host against the current host

Request the same URL through the current host and through the new one, whichever provider it is, by connecting to an address or hostname the user enters while sending the site's own name. Then compare the status, the headers and the time to first byte. This shows whether the new setup answers correctly before any DNS record is changed.
