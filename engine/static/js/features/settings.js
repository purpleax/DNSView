async function loadSettings() {
  state.settings = await apiJSON("/api/settings");
  if (!state.hist.loaded) {
    try { state.hist.total = (await apiJSON("/api/history?limit=1")).total; } catch (e) { /* shown when History opens */ }
  }
}

const SETTING_ROWS = [
  ["timeout_ms", "Query timeout", "milliseconds", "How long one question waits for an answer."],
  ["retries", "Retries", "", "Extra attempts after a question gets no answer."],
  ["concurrency", "Concurrent queries", "", "The most questions in flight at once."],
  ["watch_interval_min", "Watch interval", "minutes", "How often each watched name is re-checked."],
  ["bench_names", "Benchmark names", "", "How many names a benchmark measures."],
  ["bench_rounds", "Benchmark rounds", "", "How many times each name is asked in each test."],
];

function renderLimits(root) {
  const view = state.settings;
  if (!view) return;
  if (!state.setDraft) {
    state.setDraft = Object.fromEntries(Object.entries(view.settings).map(([k, v]) => [k, String(v)]));
    state.setDirty = false;
  }
  const draft = state.setDraft;
  root.append(h("h2", {}, "Limits"));
  const tbody = h("tbody", {});
  for (const [key, label, unit, help] of SETTING_ROWS) {
    const lim = view.limits[key];
    const input = h("input", { type: "text", class: "numfield", inputmode: "numeric", "aria-label": label, oninput: () => { draft[key] = input.value; state.setDirty = true; } });
    input.value = draft[key];
    tbody.append(h("tr", {},
      h("td", { class: "plain" }, label),
      h("td", { class: "plain" }, input, unit ? " " + unit : ""),
      h("td", { class: "plain" }, help + " From " + lim.min + " to " + lim.max + "; the default is " + view.defaults[key] + ".")));
  }
  const save = async () => {
    const out = { ...view.settings };
    for (const [key, label] of SETTING_ROWS) {
      if (!/^\d+$/.test(draft[key].trim())) return showBanner(label + " must be a whole number.");
      out[key] = Number(draft[key].trim());
    }
    try {
      state.settings = await apiJSON("/api/settings", { method: "POST", body: JSON.stringify({ settings: out }) });
      state.setDraft = null;
      state.setSaved = true;
      showBanner("");
      renderSettings();
      setTimeout(() => { state.setSaved = false; if (state.tab === "settings") renderSettings(); }, 2500);
    } catch (e) {
      showBanner(e.message);
    }
  };
  root.append(h("div", { class: "query" },
    h("table", {}, h("thead", {}, h("tr", {}, ["Setting", "Value", ""].map(t => h("th", {}, t)))), tbody),
    h("div", { class: "formrow" },
      h("button", { class: "secondary", type: "button", onclick: () => { state.setDraft = Object.fromEntries(Object.entries(view.defaults).map(([k, v]) => [k, String(v)])); state.setDirty = true; renderSettings(); } }, "Restore defaults"),
      h("span", { class: "spacer" }),
      state.setSaved ? h("span", { class: "saved", role: "status" }, "Saved") : null,
      h("button", { class: "primary", type: "button", onclick: save }, "Save limits"))));
  root.append(h("p", { class: "note" }, "Bulk runs send at most 20 questions a second for up to 500 names, and a benchmark asks each resolver one question at a time. Those two limits are fixed."));

  root.append(h("h2", {}, "Saved data"));
  root.append(h("div", { class: "set" },
    h("p", { class: "note" }, "Resolvers, settings, history, the watch list and its change log are kept in one file on this Mac. Passwords and API keys are never stored in it."),
    h("p", { class: "path" }, view.database),
    h("div", { class: "tools" },
      h("p", { class: "note" }, state.hist.total + (state.hist.total === 1 ? " saved run in history." : " saved runs in history.")),
      clearControl(renderSettings))));
}

async function saveProfiles() {
  const list = state.draft.map(p => (!p.builtin && !p.name.trim() && p.addresses.length) ? { ...p, name: p.addresses[0] } : p);
  try {
    const res = await apiJSON("/api/profiles", { method: "POST", body: JSON.stringify({ profiles: list }) });
    state.profiles = res.profiles;
    state.draft = null;
    state.saved = true;
    for (const id of [...state.compareSet]) if (!state.profiles.some(p => p.id === id)) state.compareSet.delete(id);
    fillResolverPicker();
    showBanner("");
    renderSettings();
    setTimeout(() => { state.saved = false; if (state.tab === "settings") renderSettings(); }, 2500);
  } catch (e) {
    showBanner(e.message);
  }
}
