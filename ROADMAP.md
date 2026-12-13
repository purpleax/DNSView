# DNSView development roadmap

Baseline **v1.7.1** · 13 December 2026 · Proposed release order, with no fixed dates.

**Next implementation task — DV-104.** DV-101 through DV-103 are implemented locally and awaiting merge.

| Milestone | User outcome | Release check |
| --- | --- | --- |
| [v1.8](#v18-reliability-and-usability) | Know when a result is incomplete | Failed observations cannot produce an all-clear in snapshots or regional propagation. |
| [v1.9](#v19-domain-intelligence) | Understand a domain from one screen | Open a saved domain, inspect evidence, compare reports and export the result offline. |
| [v2.0](#v20-monitoring-and-change-management) | Track and verify changes | Rehearse a migration with local fixtures, including an incomplete rollout and recovery. |
| [v2.1](#v21-advanced-diagnostics) | Explain conflicting answers and validate proposed changes | Reproduce a split-DNS case and verify the explanation in the app and CLI. |

## How to work through the plan

1. Pick the first unchecked item whose listed dependencies are complete. Use the stable DV ID in the issue or pull request. Items without dependencies can proceed independently.
2. Add an owner and work link beside the item when work starts. Record any blocker there. Keep the checkbox open until the acceptance criteria pass and the change is merged.
3. Include test evidence, update affected help and documentation, then tick the item. Keep its ID if it moves between milestones.
4. Before tagging a release, run the release check above and the [verification checklist](#verification-checklist). Move deferred work explicitly so it stays visible.

Keep the [product scope](spec.md#goal-and-scope) intact. The app stays local-first, provider access stays read-only, and scheduled checks run only while DNSView is open. Opening saved data must not trigger network requests.

## v1.8 Reliability and usability

### First fixes

- [ ] **DV-101 — Distinguish missing snapshot data from unchanged records.** In [snapshot.go](engine/checks/snapshot.go), compare only record types successfully read in both snapshots. Reject wholly unreadable baselines and exclude them from the comparison picker. Preserve valid empty answers.
  - **Implemented locally, pending merge** — [Engine](engine/checks/snapshot_test.go), [disjoint reads](engine/checks/snapshot_internal_test.go), [history and picker](engine/api/saved_test.go) and [CLI](engine/cmd/dnsview/external_test.go) regression tests passed on 13 December 2026.
  - **Regression cases** — All nine types unreadable or no overlap between reads yields “Unable to compare”. Partial overlap names omitted types and reports observed differences. Two complete, identical reads still succeed, including genuinely empty ones.
  - **Verify** — Cover the comparison in [snapshot_test.go](engine/checks/snapshot_test.go) and confirm the headline, saved result and CLI agree.
- [ ] **DV-102 — Separate regional coverage from answer agreement.** In [regional.go](engine/checks/regional.go), count usable regional probe replies separately from public resolvers. Show answered, requested, matching and failed counts. Require at least one usable regional reply before declaring regional completion.
  - **Implemented locally, pending merge** — [Probe coverage](engine/checks/external_test.go), [job recovery](engine/api/external_test.go), [CLI](engine/cmd/dnsview/external_test.go) and [notification](app/DNSViewTests/ShellTests.swift) tests passed on 13 December 2026.
  - **Regression cases** — Three matching public resolvers and six failed probes must keep the job incomplete and suppress the completion notification. Test zero replies, mixed old and new answers, partial coverage with agreement, and full agreement.
  - **Verify** — Cover the [regional fixtures](engine/checks/external_test.go), [job status](engine/api/external.go) and [notification policy](app/DNSView/Notifications.swift). Never describe unobserved regions as confirmed.

### Reliability and maintenance

- [ ] **DV-103 — Handle notification failures.** Acknowledge successful submissions individually, retry transient failures without duplicate banners and preserve the existing policy for disabled notifications. Test a batch with one failure and a successful retry.
  - **Implemented locally, pending merge** — [Submission and retry tests](app/DNSViewTests/ShellTests.swift), [pending change pagination](engine/api/saved_test.go) and [regional acknowledgement checks](engine/api/external_test.go) passed on 13 December 2026.
- [ ] **DV-104 — Find older snapshots.** Filter by exact normalised hostname before applying the history limit. Add paging and distinguish loading failures from an empty list. Find a baseline with over 100 newer snapshots for other hosts.
- [ ] **DV-105 — Give findings stable identifiers.** Add machine-readable codes and coverage where relevant, starting with snapshots and propagation. Old saved results still open. Tests verify that changing display text leaves the codes unchanged.
- [ ] **DV-106 — Split the embedded interface into modules.** Extract shared styles, API calls and rendering from [index.html](engine/static/index.html), then migrate one feature at a time. Keep assets bundled and add UI smoke tests for navigation, running a check, opening history and exporting a result.
- [ ] **DV-107 — Simplify navigation and explanations.** Depends on DV-106. Group tools by task, retain the hostname when switching tools and lead with plain language across finding views. Verify that technical answers and evidence remain accessible.
- [ ] **DV-108 — Automate verification.** Run Go vet, offline tests and race checks in CI. Run Swift and UI checks on a compatible Mac or document the manual checks when a runner is unavailable. Show skipped checks separately from passes.
- [ ] **DV-109 — Align privacy documentation with actual requests.** Reconcile README, specification and in-app disclosures for direct website requests, optional report checks and third-party services. Verify enabled and disabled paths against the request log.

## v1.9 Domain intelligence

- [ ] **DV-201 — Save domains and favourites.** Store normalised names, tags, groups and notes locally. Verify deduplication, persistence after restart and removal without deleting history.
- [ ] **DV-202 — Build a domain dashboard.** Depends on DV-201 and DV-105. Show DNS, email, certificate, registration, providers and recent changes from saved results. Label stale, missing and incomplete data. Open the underlying evidence and refresh only on request.
- [ ] **DV-203 — Visualise infrastructure dependencies.** Display nameservers, aliases, addresses and mail routes from existing evidence. Distinguish observed relationships from inferred providers. Handle loops, incomplete paths and shared targets.
- [ ] **DV-204 — Compare saved discovery reports.** Depends on DV-105. Identify added, resolved and changed findings by stable code and subject. A skipped or failed check must never count as a resolution. Explain limitations for older reports.
- [ ] **DV-205 — Export PDF and standalone HTML reports.** Include timestamps, selected sections, coverage and optional evidence. Support redaction of internal names and addresses. Verify offline rendering, long records, escaped text and existing Markdown and JSON exports.

## v2.0 Monitoring and change management

- [ ] **DV-301 — Monitor a domain portfolio.** Depends on DV-201 and DV-202. Group watched domains by project, show last successful check and current issues, and support pause and resume. Closing the app stops checks.
- [ ] **DV-302 — Add conditional alerts and recovery.** Depends on DV-103. Support certificate and registration expiry thresholds, expected record values and consecutive failures. Send one alert per incident and one recovery. Test suppression during maintenance windows.
- [ ] **DV-303 — Build a change timeline.** Depends on DV-204. Combine saved comparisons and watch events by hostname. Show observation times, gaps and annotations. Open the evidence behind each event.
- [ ] **DV-304 — Name and pin baselines.** Depends on DV-101 and DV-104. Compare any two saved snapshots for the same hostname offline. Protect pinned baselines from routine retention and explain the impact of explicit deletion.
- [ ] **DV-305 — Configure cutover completion.** Depends on DV-102. Allow minimum response coverage, required regions and consecutive matching rounds. Show which conditions remain unmet and test interrupted streaks.
- [ ] **DV-306 — Guide a DNS migration.** Depends on DV-304 and DV-305. Save the baseline and intended destination, run readiness and host comparisons, record the user's external change, monitor propagation and verify the final records. Resume after restart and export a report with previous values for rollback reference. Never change provider records.

## v2.1 Advanced diagnostics

- [ ] **DV-401 — Compare network environments.** Save resolver configuration and answers on demand. Compare two captures, including VPN rules, interface selection, IPv4 and IPv6. Allow users to remove sensitive network details from exports.
- [ ] **DV-402 — Explain conflicting DNS answers.** Depends on DV-401 and DV-105. Use local rules to distinguish likely split DNS, caching and authoritative disagreement. Show supporting and conflicting evidence in the app and CLI. Return an inconclusive result when evidence is insufficient.
- [ ] **DV-403 — Validate proposed records offline.** Accept pasted records, BIND zone files and CSV. Flag invalid syntax, CNAME conflicts, inconsistent TTLs and mail policy issues with line references. Verify that validation sends no requests.
- [ ] **DV-404 — Support CLI automation.** Depends on DV-105. Document stable JSON fields, severity thresholds and exit codes for success, findings, incomplete checks and execution errors. Test these contracts with local fixtures.
- [ ] **DV-405 — Extend read-only provider comparisons.** Select the next provider based on user demand. Reuse the zone comparison workflow, keep credentials in Keychain and test pagination, rate limits and missing permissions with fixtures.

## Verification checklist

Use this checklist in each release record.

- [ ] Run `make test` and `make build`. Run `cd engine && go test -race ./...` for concurrency changes.
- [ ] Run `make app-test` on a compatible Mac. Record skipped tests and their prerequisites.
- [ ] Exercise the milestone's release check and affected app and CLI workflows. Include success, missing data and failure cases.
- [ ] Open saved data from the previous version. Verify database migrations, exports and network activity where applicable.
- [ ] Update [README](README.md), [specification](spec.md), in-app help and release notes for changed behaviour.

## Backlog without a target release

- **Host comparison** — Offer opt-in page content comparison with bounded reads and clear privacy disclosures.
- **Provider catalogue** — Periodically recheck built-in mappings against provider documentation and mark unconfirmed entries.
- **Page-based product identification** — Evaluate whether additional page analysis is justified within the existing privacy model. The current security check already reads limited content for specific purposes.
- **Engineering** — Centralise feature registration and measure duplicate requests in composite checks before introducing request-scoped reuse. Preserve independent benchmark and propagation measurements.
- **Data management** — Add configurable retention, storage usage, backup, restore and configuration import and export.
- **Usability** — Explore a command palette, recent domains, menu bar favourites, copyable CLI equivalents and side-by-side results.
- **Email** — Visualise SPF evaluation and explain DMARC policy outcomes.

## Delivered through v1.7.1

The original 5 December 2026 roadmap is complete. PDF export and plain-language layouts from the subsequent backlog are tracked in DV-205 and DV-107.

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
