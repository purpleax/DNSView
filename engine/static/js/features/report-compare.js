// The controls belong to this render. Ignore late replies after changing
// either selection, closing Compare or opening another report.
function reportComparison() {
  const panel = h("div", { id: "reportComparison", hidden: true });
  let request = 0;
  const toggle = h("button", { class: "secondary", "aria-controls": panel.id, "aria-expanded": "false",
    onclick: async () => {
      const id = ++request;
      panel.hidden = !panel.hidden;
      toggle.textContent = panel.hidden ? "Compare" : "Close comparison";
      toggle.setAttribute("aria-expanded", String(!panel.hidden));
      panel.replaceChildren();
      if (panel.hidden) return;
      panel.append(h("p", {}, "Loading saved reports…"));
      try {
        const { runs } = await apiJSON("/api/reports");
        if (id !== request || !panel.isConnected) return;
        if (!runs.length) {
          panel.replaceChildren(h("p", {}, "No saved Discovery reports. Save two reports for the same domain to compare them."));
          return;
        }
        const names = [...new Set(runs.map(r => r.target))];
        const picker = (id, onchange) => h("select", { id, onchange });
        const domain = picker("compareDomain", chooseDomain);
        const before = picker("compareBefore", compare);
        const after = picker("compareAfter", compare);
        const result = h("div", { "aria-live": "polite" });
        const current = state.report?.target?.toLowerCase().replace(/\.$/, "");
        for (const name of names) domain.append(h("option", { selected: name === current }, name));
        panel.replaceChildren(h("h3", {}, "Compare saved Discovery reports"),
          h("p", { class: "hint" }, "Uses local history only. A warning or error is resolved only when the same check later passes."),
          h("div", { class: "comparePickers" }, h("label", {}, "Domain", domain),
            h("label", {}, "Earlier", before), h("label", {}, "Later", after)), result);
        chooseDomain();

        function chooseDomain() {
          const list = runs.filter(r => r.target === domain.value);
          for (const select of [before, after]) {
            select.replaceChildren(...list.map(r => h("option", { value: r.id }, fmtTime(r.started) + " · #" + r.id)));
            select.disabled = list.length < 2;
          }
          before.selectedIndex = list.length > 1 ? 1 : -1;
          compare();
        }

        async function compare() {
          const seq = ++request;
          if (before.disabled) {
            result.replaceChildren(h("p", {}, "Only one saved report for this domain. A second report is needed to compare."));
            return;
          }
          if (before.selectedIndex <= after.selectedIndex) {
            result.replaceChildren(h("p", { class: "note" }, "Choose an earlier report that precedes the later one."));
            return;
          }
          result.replaceChildren(h("p", {}, "Comparing saved evidence…"));
          try {
            const data = await apiJSON("/api/reports?before=" + before.value + "&after=" + after.value);
            if (seq === request && panel.isConnected) {
              showReportChanges(result, data);
              const earlier = runs.find(r => String(r.id) === before.value);
              const later = runs.find(r => String(r.id) === after.value);
              result.prepend(reportExportButton(() => comparisonDocument(data, earlier, later)));
            }
          } catch (e) {
            if (seq === request) result.replaceChildren(h("p", { class: "note" }, e.message));
          }
        }
      } catch (e) {
        if (id === request) panel.replaceChildren(h("p", { class: "note" }, e.message));
      }
    }
  }, "Compare");
  return h("div", { class: "reportCompare" }, toggle, panel);
}

function showReportChanges(root, { entries, legacy }) {
  const counts = h("div", { class: "formrow tight compareCounts" });
  root.replaceChildren(counts);
  if (legacy) root.append(h("p", { class: "note" },
    "Older reports lack some identifiers or coverage details. Only recognisable evidence can be matched. Ambiguous findings appear under Unverified."));
  if (!entries.length) root.append(h("p", {}, "No comparable findings in these reports."));
  for (const label of ["Added", "Changed", "Resolved", "Unverified", "Unchanged"]) {
    const status = label.toLowerCase();
    const items = entries.filter(e => e.status === status);
    const title = label + " (" + items.length + ")";
    counts.append(h("span", { class: "pill " + (status === "resolved" ? "ok" : status === "unverified" ? "warn" : "idle") }, title));
    if (!items.length) continue;
    const group = h("details", { class: "compareGroup", "data-status": status, open: status !== "unchanged" }, h("summary", {}, title));
    for (const entry of items) {
      const { before, after, section, subject, reason, fields } = entry;
      const row = h("details", { class: "compareRow" }, h("summary", {},
        h("span", { class: "hint" }, section, " · ", subject, " — "), (after || before).title,
        reason || fields ? h("div", { class: "hint" }, reason || "Changed fields — " + fields.join(", ").replaceAll("_", " ")) : null));
      row.addEventListener("toggle", () => {
        if (!row.open || row.children.length > 1) return;
        const sides = h("div", { class: "compareSides" });
        for (const [when, finding] of [["Earlier", before], ["Later", after]]) {
          const side = h("div", {}, h("strong", {}, when));
          if (finding) renderFindings([finding], side, ["section", "about"]);
          else side.append(h("p", {}, "No matching finding."));
          sides.append(side);
        }
        row.append(sides);
      });
      group.append(row);
    }
    root.append(group);
  }
}
