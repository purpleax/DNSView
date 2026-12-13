function renderEdge() {
  const root = $("edge");
  root.replaceChildren();
  const box = h("input", { type: "checkbox", onchange: () => { state.edgeOwner = box.checked; } });
  box.checked = state.edgeOwner;
  const subnets = h("input", { type: "text", placeholder: "Client subnets, such as 203.0.113.0/24, 198.51.100.0/24", "aria-label": "Client subnets", spellcheck: "false",
    oninput: () => { state.edgeSubnets = subnets.value; },
    onkeydown: e => { if (e.key === "Enter") { e.preventDefault(); run(); } } });
  subnets.value = state.edgeSubnets;
  root.append(h("div", { class: "set" },
    h("div", { class: "formrow tight" }, h("label", {}, box, "Look up each address's reverse name and network owner. This names the CDN or host when the aliases do not, and sends each address to Team Cymru, a third party. Untick to send nothing there.")),
    h("div", { class: "formrow tight" }, h("label", {}, "Client subnets"), subnets),
    h("p", { class: "hint" }, "To see how the answer changes by region, enter networks in different places, separated by commas. Each is sent to the name's own nameservers as the network the question comes from. Leave empty to skip.")));
  const res = state.edge;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a name above, such as www.example.com, and press Run to see where it is hosted."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  // The finding that names the CDN or host is shown large, above the rest.
  const who = res.findings.find(f => f.evidence && "identified" in f.evidence);
  if (who) {
    const ev = who.evidence;
    const kinds = { cdn: "CDN", platform: "Website platform", cloud: "Cloud hosting" };
    if (ev.identified) {
      const lead = who.title.slice(0, who.title.lastIndexOf(ev.service)).trim();
      root.append(h("div", { class: "hero ok" }, h("p", { class: "label" }, lead),
        h("div", { class: "big" }, h("span", { class: "pct" }, ev.service), h("span", { class: "pill ok" }, kinds[ev.kind] || "Hosting")),
        findingText(who), sourcesBox(ev.sources || [])));
    } else {
      root.append(h("div", { class: "hero" }, h("div", { class: "big" }, h("span", { class: "what" }, who.title)), findingText(who), sourcesBox(ev.sources || [])));
    }
  }
  renderFindings(res.findings.filter(f => f !== who), root);

  const chain = (res.findings.find(f => f.evidence && f.evidence.chain) || {}).evidence;
  const owned = (res.findings.find(f => f.evidence && f.evidence.owners) || {}).evidence;
  if (chain && (chain.chain.length || chain.addresses.length)) {
    const tbody = h("tbody", {});
    for (const s of chain.chain) tbody.append(h("tr", {}, h("td", {}, s.name), h("td", {}, "CNAME"), h("td", { class: "data" }, s.target), h("td", {}, "")));
    for (const a of chain.addresses) tbody.append(h("tr", {}, h("td", {}, chain.final_name), h("td", {}, a.family === "IPv6" ? "AAAA" : "A"), h("td", { class: "data" }, a.address), h("td", {}, a.ttl + "s")));
    root.append(h("h2", {}, "From the name to its addresses"), tableBox(["Name", "Record", "Points at", "TTL"], tbody));
  }
  if (owned) {
    const tbody = h("tbody", {});
    for (const a of owned.addresses) {
      tbody.append(h("tr", { class: a.problem ? "failed" : "" }, h("td", {}, a.address), h("td", {}, a.reverse || "–"), h("td", {}, a.network || "–"),
        h("td", { class: "data" }, a.problem || a.owner), h("td", {}, a.problem ? "–" : a.country + " (" + a.registry + ")")));
    }
    root.append(h("h2", {}, "Who runs each address"), tableBox(["Address", "Reverse name", "Network", "Owner", "Registered in"], tbody));
  }
  const ecs = (res.findings.find(f => f.evidence && f.evidence.subnets) || {}).evidence;
  if (ecs) {
    const first = ecs.subnets[0];
    const key = r => r.chain.map(c => c.target).join(">") + "=" + r.answers.join(",");
    const tbody = h("tbody", {});
    for (const r of ecs.subnets) {
      const said = !r.subnet ? "–" : r.scope < 0 ? "Ignored the subnet" : r.scope === 0 ? "Same for every network" : "Answer is for a /" + r.scope;
      const differs = r.subnet && !r.problem && !first.problem && key(r) !== key(first);
      tbody.append(h("tr", { class: r.problem ? "failed" : differs ? "differs" : "" },
        h("td", {}, r.subnet || "None sent"),
        h("td", { class: "data" }, r.problem ? r.problem : r.answers.map(a => h("span", { class: "rec" }, a))),
        h("td", {}, r.chain.length ? r.chain[r.chain.length - 1].target : "–"),
        h("td", {}, r.server || "–"), h("td", { class: "plain" }, said)));
    }
    root.append(h("h2", {}, "Answers by client subnet"),
      h("p", { class: "note" }, "Rows that differ from the answer with no subnet are highlighted."),
      tableBox(["Client subnet", "Answer", "Through alias", "Nameserver asked", "Server said"], tbody));
  }
  root.append(allQueries(res));
}
