function renderVendors() {
  const root = $("vendors");
  root.replaceChildren();
  const res = state.vendors;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a domain, such as example.com, and press Run to see the companies its records point to."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  const head = res.findings[0], ev = (head && head.evidence) || {};
  if (ev.vendors) {
    const ROLES = [["dns", "Runs its DNS"], ["mail", "Receives its mail"], ["sender", "May send mail in its name"], ["verified", "Ownership proved to"]];
    const tbody = h("tbody", {});
    for (const [role, label] of ROLES) {
      const got = ev.vendors.filter(v => v.role === role);
      tbody.append(h("tr", {}, h("th", {}, label), h("td", { class: "plain" },
        got.length ? got.map(v => h("span", { class: "pill idle vendor", title: (v.records || []).join("\n") }, v.service)) : h("span", { class: "none" }, "None recognised"))));
    }
    root.append(h("div", { class: "hero" }, h("div", { class: "big" }, h("span", { class: "what" }, head.title)),
      h("table", { class: "kv vendors" }, tbody), h("p", {}, "The question asked and the record each company was recognised from are shown in full under each finding below.")));
  }
  renderFindings(res.findings, root, ["vendors"]);
  if (res.queries.length) root.append(allQueries(res));
}
