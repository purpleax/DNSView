function renderLookup() {
  const root = $("lookup");
  root.replaceChildren();
  const res = state.lookup;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a name or IP address, choose a record type and press Run."));
    return;
  }
  const seg = h("div", { class: "seg", role: "group", "aria-label": "Result format" },
    ["table", "raw"].map(v => h("button", { type: "button", "aria-pressed": String(state.view === v), onclick: () => { state.view = v; render(); } }, v === "table" ? "Table" : "Raw text")));
  root.append(h("div", { class: "tools" }, summaryLine(res), seg));
  for (const q of res.queries) root.append(renderQuery(q));
}
