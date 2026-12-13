// renderSummary is the Overview's health summary: one line per check, with
// the finding that matters most and a link to the check's own tab.
// The cards at the top of Overview: one headline answer for each area,
// with a way into the full section. Cards that would contact a third
// party wait for their Check button.
const SUMMARY_CARDS = [
  { tab: "edge", label: "Hosting", open: "CDN & Hosting" },
  { tab: "email", label: "Email", open: "Email" },
  { tab: "health", label: "DNS provider", open: "Health" },
  { tab: "dnssec", label: "Security", open: "DNSSEC" },
  { tab: "registration", label: "Registration", open: "Registration", ask: "Asks the domain's registry, a third party." },
  { tab: "subdomains", label: "Subdomains", open: "Subdomains", ask: "Asks crt.sh, a third party." },
];
function runCard(tab, extra) {
  const name = state.overview && state.overview.target;
  if (!name || state.running) return;
  setRunning(true);
  // Subdomains are searched under the registered domain, which the email
  // check has already worked out, so www.example.com searches example.com.
  const ev = state.email && state.email.findings && state.email.findings[0] && state.email.findings[0].evidence;
  const domain = (ev && ev.registered_domain) || name;
  const body = { edge: { name, owner: false, subnets: [] }, registration: { name }, subdomains: { name: domain } }[tab];
  runCheck(tab, { ...body, ...extra }).finally(() => setRunning(false));
}
// tally says in words how many findings there are of each kind.
function tally(fs) {
  const n = k => fs.filter(f => f.severity === k).length, parts = [];
  const add = (k, one, many) => { if (n(k)) parts.push(n(k) + " " + (n(k) === 1 ? one : many)); };
  add("error", "problem", "problems"); add("warn", "warning", "warnings"); add("ok", "check passed", "checks passed"); add("info", "note", "notes");
  return parts.join(", ");
}
// headline turns one finished check into the few words its card shows:
// [large text, smaller text, extra button or null, colour class].
function headline(tab, res) {
  const fs = res.findings, worst = [...fs].sort((a, b) => SEV[a.severity] - SEV[b.severity])[0];
  const cls = SEV_CLS[worst.severity];
  if (tab === "edge") {
    const who = fs.find(f => f.evidence && "identified" in f.evidence);
    if (!who) return [worst.title, worst.plain || worst.explanation, null, cls];
    if (who.evidence.identified) return [who.evidence.service, who.plain || who.title, null, "ok"];
    const more = who.evidence.owner_lookup ? null
      : h("button", { class: "mini", type: "button", onclick: () => runCard("edge", { owner: true }) }, "Check network owner");
    return ["Not identified", who.evidence.owner_lookup ? (who.plain || who.explanation) : "Its aliases do not name a CDN or host. The network-owner check sends each address to Team Cymru, a third party.", more, ""];
  }
  if (tab === "health") {
    const ns = fs.find(f => f.evidence && f.evidence.dns_providers);
    if (!ns) return [worst.title, worst.plain || worst.explanation, null, cls];
    const names = ns.evidence.dns_providers;
    const big = !names.length ? "Not recognised" : names.join(" and ") + (ns.evidence.dns_unrecognised ? " and others" : "");
    return [big, (ns.plain || ns.title) + " Health check: " + tally(fs) + ".", null, ""];
  }
  if (tab === "dnssec") {
    const t = fs[0].title;
    const big = /is signed and validates/.test(t) ? "Signed and valid" : /is not signed/.test(t) ? "Not signed" : /validation fails/.test(t) ? "Broken" : SEV_LABEL[worst.severity];
    const lead = SEV[worst.severity] < SEV.info ? worst : fs[0];
    return [big, lead.plain || lead.title, null, big === "Signed and valid" ? "ok" : cls === "ok" ? "" : cls];
  }
  if (tab === "email") {
    const bad = fs.filter(f => f.severity === "error").length, warn = fs.filter(f => f.severity === "warn").length;
    const big = bad ? (bad === 1 ? "1 problem" : bad + " problems") : warn ? (warn === 1 ? "1 warning" : warn + " warnings") : "No problems found";
    const of = fs[0].evidence && fs[0].evidence.checked ? "For " + fs[0].evidence.checked + ": " : "";
    return [big, of + (bad || warn ? (worst.plain || worst.title) : tally(fs) + "."), null, bad ? "bad" : warn ? "warn" : "ok"];
  }
  return [fs[0].title, fs[0].plain || tally(fs) + ".", null, cls === "ok" ? "" : cls];
}
function renderSummary() {
  const grid = h("div", { class: "sumcards" });
  for (const c of SUMMARY_CARDS) {
    const st = state.summary[c.tab], res = state[c.tab];
    const card = h("div", { class: "sumcard" }, h("p", { class: "lab" }, c.label));
    if (!st && c.ask) {
      card.append(h("p", { class: "sub" }, c.ask), h("button", { class: "mini", type: "button", onclick: () => runCard(c.tab) }, "Check"));
    } else if (!st || st.pending) {
      card.append(h("p", { class: "sub" }, "Checking…"));
    } else if (st.error || !res || !res.findings || !res.findings.length) {
      card.append(h("p", { class: "big small" }, "Could not check"), h("p", { class: "sub" }, st.error || "The check gave no result."));
    } else {
      const [big, sub, more, cls] = headline(c.tab, res);
      card.append(h("p", { class: "big " + cls + (big.length > 28 ? " small" : "") }, big), h("p", { class: "sub" }, sub));
      if (more) card.append(more);
      card.append(h("button", { class: "link go", type: "button", onclick: () => switchTab(c.tab) }, "Open " + c.open + " →"));
    }
    grid.append(card);
  }
  return h("div", {}, grid,
    h("p", { class: "hint" }, "Each card is the headline from its own section; open the section for the detail. Registration and Subdomains contact another service, so they wait for you to press Check."),
    h("h2", {}, "Records"));
}
