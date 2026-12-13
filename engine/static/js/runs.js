// runFeature posts a request, follows its event stream and keeps the tab's
// result up to date as answers arrive.
async function runFeature(tab, path, req, label) {
  showBanner("");
  state.running = true;
  $("run").disabled = true;
  $("run").textContent = "Running…";
  const live = { target: req.name || label, queries: [], findings: [], pending: true };
  state[tab] = live;
  switchTab(tab);
  let drawn = 0;
  try {
    const { run_id } = await apiJSON(path, { method: "POST", body: JSON.stringify(req) });
    await streamRun(run_id, (name, data) => {
      if (name === "query") {
        live.queries.push(data);
        // A benchmark or bulk run answers thousands of times; redraw a few times a second.
        if (label && Date.now() - drawn < 250) return;
        drawn = Date.now();
        render();
      }
      else if (name === "result") { data.run_id = run_id; state[tab] = data; render(); }
      else if (name === "saved") { noteSaved(state[tab], data); render(); }
      else if (name === "error") { throw new Error(data.error); }
    });
    if (state[tab] === live) throw new Error("The run ended without a result.");
  } catch (e) {
    state[tab] = null;
    showBanner(e.message);
    render();
  } finally {
    setRunning(false);
  }
}

// noteSaved records where a finished run was saved, which is what the
// Markdown export reads from.
function noteSaved(res, data) {
  if (!res || res.pending) return;
  if (data.history_id) res.history_id = data.history_id;
  else if (data.error) res.save_error = data.error;
  state.hist.loaded = false;
  if (res.feature === "snapshot" && data.history_id) state.snaps = null;
  state.benchRuns = null;
}

function benchQuestions() {
  const set = state.settings ? state.settings.settings : { bench_names: 30, bench_rounds: 3 };
  return set.bench_names * (2 * set.bench_rounds + 1);
}

function minutes(n) { return n === 1 ? "minute" : n + " minutes"; }

async function run() {
  if (state.running) return;
  const name = $("name").value.trim();
  if (state.tab === "system") { state.system = null; return renderSystem(name); }
  if (state.tab === "compare") {
    const pick = selectedTypes();
    return runFeature("compare", "/api/compare", {
      name, type: pick.all ? "A" : pick.types[0],
      profiles: state.profiles.filter(p => state.compareSet.has(p.id) && usable(p)).map(p => p.id),
    });
  }
  if (state.tab === "trace" || state.tab === "propagation") {
    const pick = selectedTypes();
    // On Propagation, Run asks the nameservers and starts the check around the world.
    if (state.tab === "propagation") startRegional();
    return runFeature(state.tab, "/api/" + state.tab, { name, type: pick.all ? "A" : pick.types[0] });
  }
  if (state.tab === "dnssec") {
    const pick = selectedTypes();
    return runFeature("dnssec", "/api/dnssec", { name, type: pick.all ? "A" : pick.types[0] });
  }
  if (state.tab === "health") return runFeature("health", "/api/health", { name });
  if (state.tab === "registration") return runFeature("registration", "/api/registration", { name });
  if (state.tab === "vendors") return runFeature("vendors", "/api/vendors", { name });
  if (state.tab === "web") return runFeature("web", "/api/web", { name });
  if (state.tab === "hosts") return runFeature("hosts", "/api/hosts", { name, "new": state.hostsNew.trim() });
  if (state.tab === "snapshot") return runFeature("snapshot", "/api/snapshot", { name });
  if (state.tab === "cutover") return runFeature("cutover", "/api/cutover", { name, provider: state.cutoverTo, target: state.cutoverTarget.trim() });
  if (state.tab === "report") return runFeature("report", "/api/report", { name, ...state.reportParts });
  if (state.tab === "security") return runFeature("security", "/api/security", { name, ...state.securityParts });
  if (state.tab === "subdomains") { state.subFilter = ""; return runFeature("subdomains", "/api/subdomains", { name, owner: state.subOwner }); }
  if (state.tab === "provider") return runFeature("provider", "/api/provider", { zone: "" }, "your domains");
  if (state.tab === "edge") return runFeature("edge", "/api/edge", { name, owner: state.edgeOwner, subnets: state.edgeSubnets.split(/[\s,]+/).filter(Boolean) });
  if (state.tab === "bulk") {
    const names = state.bulkNames.split("\n").map(x => x.trim()).filter(x => x && !x.startsWith("#"));
    return runFeature("bulk", "/api/bulk", { names: [state.bulkNames], types: state.bulkTypes.split(/[\s,]+/).filter(Boolean), ...resolverChoice() },
      names.length + (names.length === 1 ? " name" : " names"));
  }
  if (state.tab === "bench") {
    const ids = state.profiles.filter(p => state.benchSet.has(p.id) && usable(p)).map(p => p.id);
    // Resolvers typed in for this run, beside the ones ticked.
    const custom = state.benchCustom.split(/[\s,]+/).filter(Boolean);
    const count = ids.length + custom.length;
    state.benchTotal = count * benchQuestions();
    return runFeature("bench", "/api/bench", { profiles: ids, custom, names: [state.benchNames] }, count + (count === 1 ? " resolver" : " resolvers"));
  }
  if (state.tab === "email") return runFeature("email", "/api/email", { name, selectors: selectorList(), exact: state.emailExact });
  if (state.tab === "lookup") {
    const pick = selectedTypes();
    return runFeature("lookup", "/api/lookup", { name, types: pick.types, all: pick.all, ...resolverChoice() });
  }
  // Overview: the common lookups first, then the four checks side by side.
  state.summary = null;
  await runFeature("overview", "/api/lookup", { name, types: [], all: true, ...resolverChoice() });
  if (!state.overview) return;
  setRunning(true);
  state.summary = {};
  try {
    await Promise.all([
      runCheck("dnssec", { name, type: "A" }),
      runCheck("health", { name }),
      runCheck("email", { name, selectors: [] }),
      runCheck("edge", { name, owner: false, subnets: [] }),
    ]);
  } finally {
    setRunning(false);
  }
}

function selectorList() { return state.selector.split(/[\s,]+/).filter(Boolean); }

function setRunning(on) {
  state.running = on;
  $("run").disabled = on || NO_RUN.includes(state.tab);
  $("run").textContent = on ? "Running…" : "Run";
  if (state.tab === "domains") renderDomainRows();
  if (state.tab === "dashboard") renderDashboard();
  if (state.tab === "infrastructure") renderInfrastructure();
}

// runCheck runs one check for the Overview summary. Its result also fills
// that check's own tab, so the summary's link opens the full report.
async function runCheck(tab, req) {
  const live = { target: req.name, queries: [], findings: [], pending: true };
  state[tab] = live;
  state.summary[tab] = { pending: true };
  render();
  try {
    const { run_id } = await apiJSON("/api/" + tab, { method: "POST", body: JSON.stringify(req) });
    await streamRun(run_id, (name, data) => {
      if (name === "query") live.queries.push(data);
      else if (name === "result") state[tab] = data;
      else if (name === "saved") noteSaved(state[tab], data);
      else if (name === "error") throw new Error(data.error);
    });
    if (state[tab] === live) throw new Error("The run ended without a result.");
    state.summary[tab] = { done: true, result: state[tab] };
  } catch (e) {
    state[tab] = null;
    state.summary[tab] = { error: e.message };
  }
  render();
}
