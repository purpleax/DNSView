async function renderSystem(name) {
  const root = $("system");
  if (!state.system || name !== undefined) {
    try {
      state.system = await apiJSON("/api/system" + (name ? "?name=" + encodeURIComponent(name) : ""));
      state.system.checked = new Date().toISOString();
      showBanner("");
    } catch (e) {
      showBanner(e.message);
      return;
    }
  }
  const info = state.system;
  root.replaceChildren(reportExportButton(() => ({
    title: "System DNS", target: info.match?.name || "This Mac", dates: ["Checked " + exportTime(info.checked)],
    summary: [info.match?.explanation || info.resolvers.length + " resolvers configured."], coverage: [],
    sections: new Map([["Resolvers", { findings: info.resolvers.map(r => ({
      severity: "info", title: r.domain || r.interface || "Default resolver",
      plain: r.nameservers.join(", ") || "No nameservers", evidence: r
    })) }]])
  })));
  if (info.match) root.append(h("div", { class: "finding info" }, h("h4", {}, "Which resolver " + info.match.name + " would use"), h("p", {}, info.match.explanation)));
  else root.append(h("p", { class: "note" }, "Enter a name above and press Run to see which of these resolvers it would use, including VPN and tailnet rules."));

  root.append(h("h2", {}, "Resolvers"));
  const tbody = h("tbody", {});
  for (const r of info.resolvers) {
    const used = r.scoped ? "Traffic bound to " + (r.interface || "its interface") : r.domain ? "Names under " + r.domain : "Everything else (default)";
    const notes = [];
    if ((r.options || "").includes("mdns")) notes.push("Multicast DNS (Bonjour)");
    if (!r.reachable) notes.push("Not reachable");
    if (r.port) notes.push("Port " + r.port);
    const mine = info.match && info.match.resolver && info.match.resolver.number === r.number && !r.scoped;
    tbody.append(h("tr", { class: mine ? "differs" : "" },
      h("td", { class: "plain" }, used, mine ? h("span", { class: "pill ok" }, "Used for this name") : null),
      h("td", {}, r.nameservers.join(", ") || "–"), h("td", {}, r.interface || "–"),
      h("td", {}, r.search_domains.join(", ") || "–"), h("td", { class: "plain" }, notes.join("; "))));
  }
  root.append(h("div", { class: "query" }, h("table", {}, h("thead", {}, h("tr", {},
    ["Used for", "Nameservers", "Interface", "Search domains", "Notes"].map(t => h("th", {}, t)))), tbody)));
  if (!info.resolvers.length) root.append(h("p", { class: "empty" }, "This Mac reports no resolvers; it may be offline."));

  root.append(h("h2", {}, "Clear the DNS cache"));
  root.append(h("p", { class: "note" }, "dnsview does not run this for you, because it needs an administrator password. Copy it into Terminal."));
  const copy = h("button", { class: "mini", type: "button", onclick: () => copyText(info.flush_command, copy) }, "Copy");
  root.append(h("div", { class: "cmd" }, h("span", {}, info.flush_command), copy));
}
