const FEATURE_NAMES = { lookup: "Single lookup", compare: "Compare servers", trace: "Trace", propagation: "Propagation", dnssec: "DNSSEC", health: "Health", email: "Email", edge: "CDN & Hosting", bulk: "Bulk", bench: "Performance", subdomains: "Subdomains", vendors: "Vendors", report: "Discovery report", security: "Security", cutover: "Cutover readiness", snapshot: "Snapshot", web: "Web check", hosts: "Compare hosts", registration: "Registration", provider: "Provider", regional: "Regional propagation" };

async function loadHistory(append) {
  const hist = state.hist;
  const params = new URLSearchParams({ limit: "100" });
  if (hist.q.trim()) params.set("q", hist.q.trim());
  if (hist.feature) params.set("feature", hist.feature);
  if (append && hist.items.length) params.set("before", hist.items[hist.items.length - 1].id);
  try {
    const res = await apiJSON("/api/history?" + params);
    hist.items = append ? hist.items.concat(res.items) : res.items;
    hist.total = res.total;
    hist.more = res.items.length === 100;
    hist.loaded = true;
    showBanner("");
  } catch (e) {
    showBanner(e.message);
  }
  if (state.tab === "history") renderHistoryList();
}

// openHistory shows a saved run in its own tab, exactly as it was.
async function openHistory(id) {
  try {
    const { result } = await apiJSON("/api/history?id=" + encodeURIComponent(id));
    result.history_id = id;
    result.opened = true;
    if (!(result.feature in FEATURE_NAMES)) throw new Error("This run was saved by a feature this version of dnsview does not have.");
    showBanner("");
    if (result.feature === "regional") {
      $("name").value = result.target;
      state.regionalOpened = result;
      return switchTab("propagation");
    }
    // Restore the context of an explicitly opened run. Ordinary tab changes
    // leave the shared input untouched.
    if (!["bulk", "bench", "provider"].includes(result.feature)) $("name").value = result.target;
    state[result.feature] = result;
    switchTab(result.feature);
  } catch (e) {
    showBanner(e.message);
  }
}

async function clearHistory() {
  try {
    await apiJSON("/api/history", { method: "POST", body: JSON.stringify({ action: "clear" }) });
    state.hist.confirm = false;
    state.snaps = null;
    state.benchRuns = null;
    await loadHistory();
  } catch (e) {
    showBanner(e.message);
  }
}

// clearControl is the clear-all button. It asks once more before removing
// anything, in the page rather than a dialog.
function clearControl(redraw) {
  const hist = state.hist;
  if (!hist.confirm) {
    return h("button", { class: "secondary", type: "button", disabled: hist.total ? null : "", onclick: () => { hist.confirm = true; redraw(); } }, "Clear history…");
  }
  return h("span", { class: "buttons" },
    h("span", { class: "note" }, "Remove all " + hist.total + (hist.total === 1 ? " saved run" : " saved runs") + "? This cannot be undone."),
    h("button", { class: "secondary danger", type: "button", onclick: async () => { await clearHistory(); redraw(); } }, "Remove all"),
    h("button", { class: "secondary", type: "button", onclick: () => { hist.confirm = false; redraw(); } }, "Cancel"));
}

function renderHistory() {
  const root = $("history");
  root.replaceChildren();
  const hist = state.hist;
  let timer;
  const search = h("input", { type: "text", placeholder: "Search names, answers and findings", "aria-label": "Search history", spellcheck: "false", autocapitalize: "off",
    oninput: () => { hist.q = search.value; clearTimeout(timer); timer = setTimeout(() => loadHistory(), 250); } });
  search.value = hist.q;
  const feature = h("select", { "aria-label": "Feature", onchange: () => { hist.feature = feature.value; loadHistory(); } },
    h("option", { value: "" }, "All features"), Object.entries(FEATURE_NAMES).map(([v, t]) => h("option", { value: v }, t)));
  feature.value = hist.feature;
  root.append(h("div", { class: "tools searchrow" }, search, feature), h("div", { id: "histlist" }));
  renderHistoryList();
}

// renderHistoryList redraws the results under the search box, leaving the
// box itself alone so typing is not interrupted.
function renderHistoryList() {
  const box = $("histlist");
  if (!box) return;
  box.replaceChildren();
  const hist = state.hist;
  if (!hist.loaded) {
    box.append(h("p", { class: "empty" }, "Loading history…"));
    return;
  }
  if (!hist.items.length) {
    box.append(h("p", { class: "empty" }, hist.q.trim() || hist.feature ? "No saved runs match." : "Nothing has been run yet. Every run is saved here, on this Mac only."));
  } else {
    const tbody = h("tbody", {});
    for (const it of hist.items) {
      const row = h("tr", {},
        h("td", { class: "plain nowrap" }, fmtTime(it.started)),
        h("td", { class: "plain" }, FEATURE_NAMES[it.feature] || it.feature),
        h("td", {}, it.target),
        h("td", { class: "plain data" }, it.severity ? h("span", { class: "pill " + (SEV_CLS[it.severity] || "idle") }, SEV_LABEL[it.severity] || it.severity) : null, " ", it.summary),
        h("td", { class: "act" },
          h("button", { class: "mini", type: "button", onclick: () => openHistory(it.id) }, "Open"),
          h("button", { class: "mini", type: "button", "aria-label": "Remove this run from history", onclick: async () => {
            try {
              await apiJSON("/api/history", { method: "POST", body: JSON.stringify({ action: "delete", id: it.id }) });
              if (it.feature === "snapshot") state.snaps = null;
              hist.items = hist.items.filter(x => x !== it);
              hist.total--;
              state.benchRuns = null;
              renderHistoryList();
            } catch (e) { showBanner(e.message); }
          } }, "Remove")));
      tbody.append(row);
    }
    box.append(tableBox(["When", "Feature", "Name", "Result", ""], tbody));
    if (hist.more) box.append(h("div", { class: "buttons" }, h("button", { class: "secondary", type: "button", onclick: () => loadHistory(true) }, "Show older runs")));
  }
  box.append(h("div", { class: "tools" },
    h("p", { class: "note" }, "Showing " + hist.items.length + " of " + hist.total + (hist.total === 1 ? " saved run." : " saved runs.") + " History is kept until you clear it."),
    clearControl(renderHistoryList)));
}
