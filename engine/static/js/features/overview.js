function renderOverview() {
  const root = $("overview");
  root.replaceChildren();
  const res = state.overview;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a name and press Run to look up all the common record types at once."));
    return;
  }
  root.append(summaryLine(res));
  if (state.summary) root.append(renderSummary());
  const grid = h("div", { class: "grid" });
  for (const q of res.queries) {
    const st = status(q);
    const card = h("div", { class: "card" },
      h("h3", {}, qtype(q), h("span", { class: "pill " + st.cls }, st.text), h("span", { class: "grow" }),
        h("button", { class: "link", type: "button", onclick: () => { state.lookup = { ...res, queries: [q], pending: false }; switchTab("lookup"); } }, "Details")));
    if (q.error) card.append(h("p", { class: "none" }, q.error));
    else if (!q.answers.length) card.append(h("p", { class: "none" }, emptyReason(q)));
    else {
      // Long sets are cut short here; Details shows them all.
      const shown = q.answers.slice(0, 6);
      card.append(h("ul", {}, shown.map(r => h("li", {}, h("span", { class: "ttl" }, r.ttl + "s"), h("span", {}, (r.type !== qtype(q) ? r.type + " " : "") + r.data)))));
      if (q.answers.length > shown.length) card.append(h("p", { class: "none" }, "and " + (q.answers.length - shown.length) + " more in Details"));
    }
    grid.append(card);
  }
  root.append(grid);
}
