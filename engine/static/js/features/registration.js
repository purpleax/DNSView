async function watchExpiry(domain, btn) {
  btn.disabled = true;
  try {
    const v = await watchAct({ action: "add", name: domain, type: "EXPIRY" });
    if (v.added) await watchAct({ action: "check", id: v.added });
    render();
  } catch (e) {
    showBanner(e.message);
    btn.disabled = false;
  }
}

function renderRegistration() {
  const root = $("registration");
  root.replaceChildren();
  const res = state.registration;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a domain and press Run to see its registrar, expiry date and the nameservers the registry holds."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  const main = res.findings.find(f => f.evidence && f.evidence.registration);
  if (main) {
    const reg = main.evidence.registration, days = main.evidence.days_left;
    const row = (k, ...v) => h("tr", {}, h("th", { scope: "row" }, k), h("td", { class: "data" }, v));
    const list = a => (a || []).length ? a.map(x => h("span", { class: "rec" }, x)) : "–";
    const watched = state.watch && state.watch.entries.some(e => e.type === "EXPIRY" && e.name === reg.domain);
    const tbody = h("tbody", {},
      row("Domain", reg.domain),
      row("Registrar", reg.registrar || "Not given", reg.registrar_id ? h("span", { class: "rec note0" }, "IANA ID " + reg.registrar_id) : null),
      row("Registered", fmtDay(reg.created)),
      row("Expires", fmtDay(reg.expires), reg.expires ? h("span", { class: "rec note0" }, days < 0 ? "Expired" : days + (days === 1 ? " day left" : " days left")) : null),
      row("Last changed", fmtDay(reg.updated)),
      row("Status codes", list(reg.status)),
      row("Registry nameservers", list(reg.nameservers)),
      row("DNSSEC at the registry", reg.signed == null ? "Not stated" : reg.signed ? "Signed (DS records held)" : "Not signed"),
      row("Source", (reg.source === "rdap" ? "RDAP" : "WHOIS") + " at " + reg.server));
    root.append(h("div", { class: "query" }, h("table", { class: "kv" }, tbody)));
    if (main.evidence.can_watch_expiry) {
      const btn = h("button", { class: "secondary", type: "button", disabled: watched, onclick: () => watchExpiry(reg.domain, btn) }, watched ? "Expiry is on the watch list" : "Watch expiry");
      root.append(h("div", { class: "buttons" }, btn, h("p", { class: "note" }, "A watched expiry date is read from the registry once a day while dnsview is open.")));
    }
  }
  renderFindings(res.findings, root, ["registration", "raw", "requests"]);
  const src = res.findings.find(f => f.evidence && f.evidence.raw);
  if (src) root.append(h("details", { class: "all" }, h("summary", {}, "Raw answer from " + src.evidence.server), h("pre", { class: "rawtext" }, src.evidence.raw)));
  const sent = thirdParty(res);
  if (sent) root.append(sent);
  if (res.queries.length) root.append(allQueries(res));
}
