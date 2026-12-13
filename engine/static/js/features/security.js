// securityCard is the list of security rows: what each kind of protection
// is, in plain words, and the products or state seen.
const SECURITY_SETTINGS = ["browser", "certificates", "forgery", "dnssec", "encryption", "cookies", "contact"];
// Rows whose findings are addresses, shown as plain tags.
const SECURITY_PLACES = ["loginpages"];
function securityCard(list, link) {
  const TAG = { found: "ok", partial: "warn", none: "idle", unknown: "idle" };
  const WORD = { partial: "Partial", none: "None visible", unknown: "Not checked" };
  return h("div", { class: "rcard" }, list.map(f => {
    const row = f.evidence.security;
    const named = row.state === "found" && !SECURITY_SETTINGS.includes(row.key) && (row.products || []).length;
    const tags = named ? row.products.map(p => h("span", { class: "pill " + (SECURITY_PLACES.includes(row.key) ? "idle" : "ok") }, p))
      : [h("span", { class: "pill " + (TAG[row.state] || "idle") }, row.state === "found" ? "In place" : WORD[row.state] || row.state)];
    return h("div", { class: "rline" }, h("span", { class: "sdot " + (SEV_DOT[f.severity] || "idle") }),
      h("div", { class: "rtext" }, h("b", {}, row.label), h("div", { class: "note0" }, f.plain || f.title)), h("span", { class: "rtags" }, tags), link(f));
  }));
}

function renderSecurity() {
  const root = $("security");
  root.replaceChildren();
  const parts = state.securityParts;
  const tick = (key, text) => {
    const box = h("input", { type: "checkbox", onchange: () => { parts[key] = box.checked; } });
    box.checked = parts[key];
    return h("div", { class: "formrow tight" }, h("label", {}, box, text));
  };
  const choices = h("details", { class: "set reportparts" }, h("summary", {}, "Choose whether to contact websites and Team Cymru"),
    tick("web", WEBSITE_DISCLOSURE),
    tick("owner", "The networks its hosts are in. This uses DNS to send address information to Team Cymru."),
    h("p", { class: "hint" }, "Both boxes are ticked to begin with. Untick one to leave that part out and send nothing there."));
  choices.open = !Object.values(parts).every(Boolean);
  root.append(choices);
  const res = state.security;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a domain, such as example.com, and press Run to see every protection that shows from outside."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  const GROUPS = [["Products protecting the website", ["bots", "loginpages", "botscripts", "captcha", "firewall", "shield"]], ["How the website is set up", ["encryption", "browser", "cookies", "reporting", "contact"]],
    ["Email", ["mail", "forgery"]], ["The domain", ["dnssec", "certificates", "signin", "other"]]];
  // Rows are numbered in the order they are shown.
  const rank = f => { const i = GROUPS.flatMap(g => g[1]).indexOf(f.evidence.security.key); return i < 0 ? 99 : i; };
  const rows = res.findings.filter(f => f.evidence && f.evidence.security).sort((x, y) => rank(x) - rank(y));
  const head = res.findings.find(f => !(f.evidence && f.evidence.security));
  const boxes = new Map();
  const link = f => h("button", { class: "link evlink", type: "button", onclick: () => {
    const d = boxes.get(f);
    if (d) { d.open = true; d.scrollIntoView({ behavior: "smooth", block: "center" }); }
  } }, "Evidence " + (rows.indexOf(f) + 1));
  if (head) {
    const products = (head.evidence && head.evidence.products) || [];
    const count = st => rows.filter(f => f.evidence.security.state === st).length;
    root.append(h("div", { class: "rcard" }, h("div", { class: "rbig" }, head.title), findingText(head),
      products.length ? h("p", { class: "tally" }, products.map(p => h("span", { class: "pill ok" }, p))) : null,
      h("p", { class: "tally" }, h("span", { class: "pill ok" }, count("found") + " in place"),
        count("partial") ? h("span", { class: "pill warn" }, count("partial") + " partial") : null,
        h("span", { class: "pill idle" }, (count("none") + count("unknown")) + " not visible"))));
  }
  const placed = new Set();
  for (const [title, keys] of GROUPS) {
    const list = rows.filter(f => keys.includes(f.evidence.security.key));
    list.forEach(f => placed.add(f));
    if (list.length) root.append(h("h2", {}, title), securityCard(list, link));
  }
  const rest = rows.filter(f => !placed.has(f));
  if (rest.length) root.append(h("h2", {}, "Other"), securityCard(rest, link));
  root.append(h("p", { class: "note0" }, "Only what shows from outside is listed. A product that leaves no trace on an ordinary visit or in the domain's records may still be in use. dnsview never sends a test attack to find one."));

  root.append(h("h2", {}, "Evidence"));
  root.append(h("p", { class: "note" }, "Every statement above in technical terms, with each question asked, who answered and the answer in full."));
  const card = h("div", { class: "rcard revi" });
  rows.forEach((f, i) => {
    const inner = h("div", {});
    renderFindings([f], inner, ["security", "hops"]);
    const d = h("details", {}, h("summary", {}, h("span", { class: "sdot " + (SEV_DOT[f.severity] || "idle") }), (i + 1) + " · " + f.title), inner);
    boxes.set(f, d);
    card.append(d);
  });
  root.append(card);
  const sent = thirdParty(res);
  if (sent) root.append(sent);
  if (res.queries.length) root.append(allQueries(res));
}
