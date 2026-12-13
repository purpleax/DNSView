function mostCommon(values) {
  const count = {};
  let best;
  for (const v of values) { count[v] = (count[v] || 0) + 1; if (best === undefined || count[v] > count[best]) best = v; }
  return best;
}

function renderPropagation() {
  const root = $("propagation");
  root.replaceChildren();
  renderRegional(root);
  root.append(h("h2", {}, "At the source: the zone's own nameservers"));
  renderNameservers(root);
}

function renderNameservers(root) {
  const res = state.propagation;
  if (!res) {
    root.append(h("p", { class: "note" }, "Press Run to ask every nameserver of the zone directly and compare their answers and serial numbers."));
    return;
  }
  if (res.feature && !res.pending) root.append(reportExportButton(() => checkDocument(res)));
  root.append(summaryLine(res));
  if (res.pending) return;
  const over = (res.findings.find(f => f.evidence && f.evidence.servers) || {}).evidence;
  renderFindings(res.findings, root, ["servers"]);
  if (over) {
    const ok = over.servers.filter(r => r.status === "ok");
    const serial = mostCommon(ok.map(r => r.serial)), answer = mostCommon(ok.map(r => r.answer));
    const tbody = h("tbody", {});
    for (const r of over.servers) {
      const listed = r.in_parent && r.in_child ? "Parent and zone" : r.in_parent ? "Parent only" : r.in_child ? "Zone only" : "–";
      const bad = r.status !== "ok";
      const differs = !bad && (r.serial !== serial || r.answer !== answer);
      tbody.append(h("tr", { class: bad ? "failed" : differs ? "differs" : "" },
        h("td", { class: "plain" }, r.nameserver), h("td", {}, r.server || "–"),
        h("td", { class: "plain" }, listed),
        h("td", {}, bad ? h("span", { class: "pill bad" }, "No answer") : h("span", { class: "rec" + (r.serial !== serial ? " diff" : "") }, r.serial)),
        h("td", { class: "nowrap" }, bad ? "–" : r.rtt_ms + " ms"),
        h("td", { class: "data" }, bad ? r.why : h("span", { class: "rec" + (r.answer !== answer ? " diff" : "") }, r.answer))));
    }
    root.append(h("h2", {}, "Each nameserver of " + over.zone),
      tableBox(["Nameserver", "Server", "Listed by", "SOA serial", "Time", "Answer for " + over.question], tbody));
    if (over.parent_ns) {
      const list = (title, mine, other) => h("div", { class: "card" }, h("h3", {}, title),
        mine.length ? h("ul", {}, mine.map(n => h("li", { class: other.includes(n) ? "" : "only" }, n + (other.includes(n) ? "" : "  (only here)")))) : h("p", { class: "none" }, "None found"));
      root.append(h("h2", {}, "Nameserver lists"), h("div", { class: "cols" },
        list("The parent zone lists", over.parent_ns, over.child_ns), list("The zone itself lists", over.child_ns, over.parent_ns)));
    }
  }
  root.append(allQueries(res));
  if (res.feature) root.append(exportButtons(res));
}
