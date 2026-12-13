const SUB_STATE = { "resolves": ["ok", "Resolves"], "no-address": ["idle", "No address"], "gone": ["idle", "No longer exists"], "dangling": ["warn", "Dangling alias"], "failed": ["bad", "Check failed"], "skipped": ["idle", "Not looked up"] };

function renderSubdomains() {
  const root = $("subdomains");
  root.replaceChildren();
  const box = h("input", { type: "checkbox", onchange: () => { state.subOwner = box.checked; } });
  box.checked = state.subOwner;
  root.append(h("div", { class: "set" }, h("div", { class: "formrow tight" }, h("label", {}, box,
    "Also place each name by the network its address is in. This names the host when the aliases do not, and sends one address from each network to Team Cymru, a third party. Untick to send nothing there."))));
  const res = state.subdomains;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a domain, such as example.com, and press Run to list its subdomains and see which CDN or host each one is on."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  const rows = ((res.findings[0] || {}).evidence || {}).rows || [];
  // The CDN map: one bar for the whole estate, and a key that filters the table.
  const map = res.findings.find(f => f.evidence && f.evidence.estate);
  const KINDS = { cdn: "CDN", platform: "Website platform", cloud: "Cloud hosting" };
  if (map) {
    const ev = map.evidence, groups = ev.estate.map((g, i) => ({ ...g, cls: "s" + Math.min(i, 5) }));
    if (ev.unidentified) groups.push({ service: "", names: ev.unidentified, cls: "s6" });
    const bar = h("div", { class: "bar estate", role: "img", "aria-label": map.title });
    const key = h("div", { class: "estatekey" });
    const pick = name => { state.subFilter = state.subFilter === name ? "" : name; renderSubdomains(); };
    for (const g of groups) {
      const id = g.service || "?";
      const part = h("span", { class: g.cls, title: (g.service || "Not recognised") + ": " + g.names });
      part.style.width = (100 * g.names / ev.live) + "%";
      bar.append(part);
      key.append(h("button", { type: "button", class: "chip" + (state.subFilter === id ? " on" : ""), "aria-pressed": String(state.subFilter === id), onclick: () => pick(id) },
        h("span", { class: "dot " + g.cls }), h("b", {}, g.service || "Not recognised"), " " + g.names,
        g.kind ? h("span", { class: "kind" }, KINDS[g.kind] || "") : null));
    }
    root.append(h("div", { class: "hero" }, h("div", { class: "big" }, h("span", { class: "what" },
        "Where the " + (ev.live === 1 ? "live name" : ev.live + " live names") + " of " + res.target + " are hosted")),
      findingText(map), sourcesBox(ev.sources || []), bar, key, h("p", { class: "hint" }, "Press a name in the key to show only its rows.")));
  }
  renderFindings(res.findings.filter(f => f !== map), root, ["rows", "requests"]);
  if (rows.length) {
    const shown = rows.filter(r => !state.subFilter || (r.state === "resolves" && (r.service || "?") === state.subFilter));
    const tbody = h("tbody", {});
    for (const r of shown) {
      const st = SUB_STATE[r.state] || ["idle", r.state];
      const host = r.service ? [h("b", {}, r.service), h("span", { class: "rec note0" }, (KINDS[r.kind] || "") + ", by its " + r.by)]
        : r.network ? h("span", { class: "rec note0" }, r.network) : "–";
      tbody.append(h("tr", { class: r.state === "dangling" ? "differs" : r.state === "failed" ? "failed" : "" },
        h("td", {}, r.name), h("td", { class: "plain" }, h("span", { class: "pill " + st[0] }, st[1])),
        h("td", { class: "plain" }, host),
        h("td", { class: "data" }, r.error ? r.error : null,
          (r.alias || []).length ? h("span", { class: "rec note0" }, "alias of " + r.alias.join(" → ")) : null,
          (r.addresses || []).map(a => h("span", { class: "rec" }, a)),
          !r.error && !(r.alias || []).length && !(r.addresses || []).length ? "–" : null),
        h("td", { class: "plain nowrap" }, r.certs), h("td", { class: "plain nowrap" }, fmtDay(r.last_expiry))));
    }
    if (state.subFilter) root.append(h("p", { class: "note" }, "Showing " + shown.length + " of " + rows.length + " names: " + (state.subFilter === "?" ? "not recognised" : "on " + state.subFilter) + ". ",
      h("button", { class: "link", type: "button", onclick: () => { state.subFilter = ""; renderSubdomains(); } }, "Show all")));
    root.append(tableBox(["Name", "Now", "Hosted by", "Points to", "Certificates", "Latest certificate ends"], tbody));
  }
  const sent = thirdParty(res);
  if (sent) root.append(sent);
  if (res.queries.length) root.append(allQueries(res));
}
