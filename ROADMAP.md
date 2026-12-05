# Roadmap

Ideas for future versions of dnsview. Nothing is promised or dated.

Everything on the list written on 5 December 2026 has been built. No feature is tied to one provider: each works from the built-in list of CDNs and hosting services, or from a target the user enters.

| Item | Where it is |
| --- | --- |
| Whole-estate CDN map | Subdomains & CDN map |
| Vendor footprint | Vendors |
| Multi-CDN and steering detection | CDN & Hosting |
| Discovery report, as a complete check in plain words | Discovery report |
| Security: every protection that shows from outside | Security |
| Cutover readiness check | Cutover readiness |
| Before and after snapshot | Before and after |
| Cutover watch | Propagation, in the row "Cutover watch: now points at" |
| Response-header fingerprint | Web check |
| Certificate details | Web check |
| New host against the current host | Compare hosts |

## Not built

- A PDF export of the discovery report. It exports as Markdown and JSON.
- The plain-first layout for the other sections. Every finding has plain wording, but only the discovery report leads with it.
- Comparing the content of a page between two hosts. Compare hosts reads the status, headers and certificate, not the body.
- Re-checking the built-in lists from time to time. They were checked against the providers' documentation on 5 and 6 December 2026 and corrected. Entries a provider does not document publicly (many domain-verification records, and some response headers) could not be confirmed that way and are unchanged.
- Security products that only show in a page's content, such as a script tag for a consent or fraud tool. dnsview reads response headers, not page bodies.
