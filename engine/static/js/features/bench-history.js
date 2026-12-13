async function loadBenchRuns() {
  try {
    state.benchRuns = (await apiJSON("/api/history?feature=bench&limit=20")).items;
  } catch (e) {
    state.benchRuns = [];
  }
  if (state.tab === "bench" && !(state.bench && state.bench.pending)) render();
}

// benchHistory lists earlier benchmarks so runs can be compared over time.
function benchHistory() {
  const runs = state.benchRuns || [];
  if (!runs.length) return null;
  const tbody = h("tbody", {});
  for (const it of runs) {
    const current = state.bench && state.bench.history_id === it.id;
    tbody.append(h("tr", { class: current ? "differs" : "" },
      h("td", { class: "plain nowrap" }, fmtTime(it.started)),
      h("td", { class: "plain" }, it.target),
      h("td", { class: "plain data" }, it.summary),
      h("td", { class: "act" }, current ? h("span", { class: "note0" }, "Showing") : h("button", { class: "mini", type: "button", onclick: () => openHistory(it.id) }, "Open"))));
  }
  return [h("h2", {}, "Previous runs"), tableBox(["When", "Resolvers", "Result", ""], tbody)];
}
