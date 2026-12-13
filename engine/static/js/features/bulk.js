function renderBulk() {
  const root = $("bulk");
  root.replaceChildren();
  const names = h("textarea", { placeholder: "One name or IP address to a line", "aria-label": "Names", spellcheck: "false", oninput: () => { state.bulkNames = names.value; } });
  names.value = state.bulkNames;
  const types = h("input", { type: "text", "aria-label": "Record types", spellcheck: "false", oninput: () => { state.bulkTypes = types.value; } });
  types.value = state.bulkTypes;
  root.append(h("div", { class: "set" }, names,
    h("div", { class: "formrow tight" }, h("label", {}, "Record types"), types),
    h("p", { class: "hint" }, "Up to 500 names and 8 record types, separated by commas, such as A, AAAA, MX. Lines starting with # are skipped. An IP address is looked up in reverse.")));
  const res = state.bulk;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Paste a list of names, choose the record types and press Run."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  renderFindings(res.findings, root, "rows");
  const rows = ((res.findings[0] || {}).evidence || {}).rows || [];
  if (!rows.length) return;
  root.append(exportButtons(res));
  const tbody = h("tbody", {});
  for (const r of rows) {
    const cls = r.status === "NOERROR" ? "ok" : r.status === "FAILED" ? "bad" : r.status === "NODATA" || r.status === "NXDOMAIN" ? "idle" : "warn";
    tbody.append(h("tr", { class: r.status === "FAILED" ? "failed" : "" },
      h("td", {}, r.name), h("td", {}, r.type), h("td", {}, h("span", { class: "pill " + cls }, r.status === "NODATA" ? "No records" : r.status === "FAILED" ? "Failed" : r.status)),
      h("td", {}, r.answers.length ? r.ttl + "s" : "–"),
      h("td", { class: "data" }, r.error ? r.error : r.answers.length ? r.answers.map(a => h("span", { class: "rec" }, a)) : "–",
        (r.alias || []).length ? h("span", { class: "rec note0" }, "through " + r.alias.join(", ")) : null)));
  }
  root.append(tableBox(["Name", "Type", "Status", "TTL", "Answer"], tbody));
}
