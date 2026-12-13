function renderDNSSEC() {
  const root = $("dnssec");
  root.replaceChildren();
  const res = state.dnssec;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a name and press Run to check its DNSSEC signatures link by link, from the root's keys down to the answer."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  renderFindings(res.findings, root);
  const chain = (res.findings[0] && res.findings[0].evidence && res.findings[0].evidence.chain) || [];
  if (chain.length) {
    const pill = { secure: ["ok", "Valid"], unsigned: ["idle", "Unsigned"], broken: ["bad", "Broken"] };
    const tbody = h("tbody", {});
    for (const l of chain) {
      const p = pill[l.status] || ["idle", l.status];
      const ds = (l.ds || []).map(d => h("span", { class: "rec" + (d.matches_key ? "" : " note0") }, "key " + d.key_tag + ", " + d.algorithm + ", " + d.digest + (d.matches_key ? "" : " (no matching key)")));
      const keys = (l.keys || []).map(k => h("span", { class: "rec" }, k.key_tag + " " + (k.role ? k.role.replace(/^.*\((.*)\)$/, "$1") : "") + ", " + k.algorithm + (k.matches_ds ? " (matches DS)" : "")));
      const sigs = (l.signatures || []).map(g => h("span", { class: "rec" + (g.valid ? "" : " diff") }, g.covers + " by key " + g.key_tag + (g.valid ? ", expires " + g.expires : ": " + g.problem)));
      const notes = [l.no_ds_proof ? h("span", { class: "rec note0" }, "No DS record: " + l.no_ds_proof) : null, l.problem ? h("span", { class: "rec diff" }, l.problem) : null];
      tbody.append(h("tr", { class: l.status === "broken" ? "failed" : "" },
        h("td", { class: "zonecol" }, l.answer ? "Answer: " + l.answer : l.zone, l.vouched_for_by ? h("span", { class: "rec note0" }, "vouched for by " + l.vouched_for_by) : null),
        h("td", {}, h("span", { class: "pill " + p[0] }, p[1])),
        h("td", {}, ds.length ? ds : "–"), h("td", {}, keys.length ? keys : "–"), h("td", { class: "data" }, sigs, notes)));
    }
    root.append(h("h2", {}, "Chain of trust"), tableBox(["Zone", "Status", "DS record in the parent", "Keys in the zone", "Signatures"], tbody));
  }
  root.append(allQueries(res));
}
