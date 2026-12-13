// loadWorld fetches the embedded map outline from the engine once. It is a
// file inside the app; nothing is fetched from the network.
async function loadWorld() {
  if (state.world) return;
  state.world = { pending: true };
  try {
    const res = await fetch("/world.svg");
    if (!res.ok) throw new Error("no map");
    const doc = new DOMParser().parseFromString(await res.text(), "image/svg+xml");
    const el = doc.documentElement, land = doc.getElementById("land");
    state.world = { viewBox: el.getAttribute("viewBox"), top: Number(el.getAttribute("data-top")), scale: Number(el.getAttribute("data-scale")), d: land.getAttribute("d") };
  } catch (e) {
    state.world = { failed: true };
  }
  if (state.tab === "propagation") render();
}

const POINT_WORD = { "new": "new value", old: "older answer", error: "error or no answer" };

// placeName turns a probe's city and country code into "Sydney, Australia".
const COUNTRY = (() => { try { return new Intl.DisplayNames(undefined, { type: "region" }); } catch (e) { return null; } })();
function placeName(p) {
  let country = p.country || "";
  try { if (COUNTRY && /^[A-Z]{2}$/.test(country)) country = COUNTRY.of(country) || country; } catch (e) {}
  // A city state is named once: "Singapore", not "Singapore, Singapore".
  return [p.city, country].filter((v, i, all) => v && all.indexOf(v) === i).join(", ") || p.label || "Probe";
}

// tipLines is what the map shows for one probe: where it is, whose network
// and resolver it used, and what it got.
function tipLines(p) {
  const lines = [h("b", {}, placeName(p))];
  if (p.network) lines.push(h("span", {}, "Network: " + p.network));
  if (p.resolver) lines.push(h("span", { class: "muted" }, p.resolver === "private" ? "Asked the resolver of its own network" : "Asked the resolver " + p.resolver));
  const word = POINT_WORD[p.state] || "";
  lines.push(h("span", {}, word.charAt(0).toUpperCase() + word.slice(1) + (p.error ? ": " + p.error : (p.answer || []).length ? ": " + p.answer.join(", ") : "")));
  if (p.has_ttl && p.state !== "error") lines.push(h("span", { class: "muted" }, "Cached for another " + p.ttl + " s"));
  return lines;
}

function regionalMap(points) {
  const w = state.world;
  if (!w) { loadWorld(); return null; }
  if (!w.d) return null;
  const el = svg("svg", { class: "map", viewBox: w.viewBox, role: "group", "aria-label": "World map with a marker for each probe. Point at a marker to see where it is. The table below has the same results." });
  el.append(svg("path", { class: "land", d: w.d }));
  const wrap = h("div", { class: "mapwrap" }, el);
  const tip = h("div", { class: "maptip hidden", role: "status" });
  wrap.append(tip);
  // The label sits beside the pointer, or beside the marker for the keyboard, and stays inside the map.
  const show = (p, at) => {
    tip.replaceChildren(...tipLines(p));
    tip.classList.remove("hidden");
    const box = wrap.getBoundingClientRect();
    let left = at.x - box.left + 14, top = at.y - box.top + 14;
    if (left + tip.offsetWidth > box.width - 4) left = at.x - box.left - tip.offsetWidth - 14;
    if (top + tip.offsetHeight > box.height - 4) top = at.y - box.top - tip.offsetHeight - 14;
    tip.style.left = Math.max(4, left) + "px";
    tip.style.top = Math.max(4, top) + "px";
  };
  const hide = () => tip.classList.add("hidden");
  const taken = {};
  // Errors first and new values last, so where markers overlap the ones still waiting stay visible under none.
  const order = { error: 0, "new": 1, old: 2 };
  for (const p of points.filter(p => p.has_pos).sort((a, b) => order[a.state] - order[b.state])) {
    let x = (p.lon + 180) * w.scale, y = (w.top - p.lat) * w.scale;
    const key = Math.round(x / 8) + "," + Math.round(y / 8);
    const n = taken[key] = (taken[key] || 0) + 1;
    x += (n - 1) * 10;
    const f = v => Math.round(v * 10) / 10;
    let m;
    if (p.state === "new") m = svg("circle", { cx: f(x), cy: f(y), r: 5.5 });
    else if (p.state === "old") m = svg("rect", { x: f(x - 4.5), y: f(y - 4.5), width: 9, height: 9, transform: "rotate(45 " + f(x) + " " + f(y) + ")" });
    else m = svg("path", { d: "M" + f(x - 6) + " " + f(y + 5) + "L" + f(x + 6) + " " + f(y + 5) + "L" + f(x) + " " + f(y - 6) + "Z" });
    m.setAttribute("class", "pt " + p.state);
    // A wider invisible target, so a small marker is easy to point at.
    const hit = svg("circle", { class: "hit", cx: f(x), cy: f(y), r: 11, tabindex: "0", role: "img",
      "aria-label": placeName(p) + (p.network ? ", " + p.network : "") + ": " + POINT_WORD[p.state] + ((p.answer || []).length ? " (" + p.answer.join(", ") + ")" : "") });
    hit.addEventListener("mouseenter", e => show(p, { x: e.clientX, y: e.clientY }));
    hit.addEventListener("mousemove", e => show(p, { x: e.clientX, y: e.clientY }));
    hit.addEventListener("mouseleave", hide);
    hit.addEventListener("focus", () => { const r = hit.getBoundingClientRect(); show(p, { x: r.right - 8, y: r.bottom - 8 }); });
    hit.addEventListener("blur", hide);
    el.append(svg("g", {}, m, hit));
  }
  return wrap;
}

const CHART_REGIONS = ["Oceania", "Asia", "Europe", "North America", "South America", "Africa", "Public resolvers"];

// progressChart draws the share of vantage points returning the new value
// at each round: one heavy line overall and a thin one for each region.
function progressChart(progress, intervalS) {
  if (!progress || !progress.length) return null;
  const W = 900, H = 250, L = 46, R = 18, T = 12, B = 30;
  const t0 = Date.parse(progress[0].at);
  const t1 = Math.max(Date.parse(progress[progress.length - 1].at), t0 + Math.max(60, intervalS || 300) * 1000);
  const x = t => L + (W - L - R) * (Date.parse(t) - t0) / (t1 - t0);
  const y = v => T + (H - T - B) * (100 - v) / 100;
  const f = v => Math.round(v * 10) / 10;
  const el = svg("svg", { class: "chart", viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Percentage of vantage points returning the new value at each round, overall and by region" });
  for (const v of [0, 25, 50, 75, 100]) {
    el.append(svg("line", { x1: L, y1: y(v), x2: W - R, y2: y(v), class: v === 0 ? "axis" : "gridline" }), svg("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end", class: "dim" }, v + "%"));
  }
  el.append(svg("text", { x: L, y: H - 8, class: "dim" }, fmtClock(progress[0].at)), svg("text", { x: W - R, y: H - 8, "text-anchor": "end", class: "dim" }, fmtClock(new Date(t1).toISOString())));
  const line = (pts, cls) => {
    if (!pts.length) return;
    if (pts.length > 1) el.append(svg("polyline", { points: pts.map(p => f(p[0]) + "," + f(p[1])).join(" "), class: "ln " + cls }));
    for (const p of pts) el.append(svg("circle", { cx: f(p[0]), cy: f(p[1]), r: cls === "all" ? 3.5 : 2.5, class: "dot " + cls }));
  };
  CHART_REGIONS.forEach((region, i) => line(progress.filter(r => r.regions && region in r.regions).map(r => [x(r.at), y(r.regions[region])]), "s" + i));
  line(progress.filter(r => r["new"] + r.old > 0).map(r => [x(r.at), y(r.overall)]), "all");
  return el;
}

async function loadRegional() { state.regional = await apiJSON("/api/propagation"); }

// refreshRegional re-reads the regional run from the engine and redraws,
// unless that would rebuild a field someone is typing in.
async function refreshRegional(quiet) {
  if (state.regionalLive) return;
  try {
    await loadRegional();
  } catch (e) {
    if (!quiet) showBanner(e.message);
    return;
  }
  if (state.tab !== "propagation") return;
  const active = document.activeElement;
  if (active && $("propagation").contains(active) && active.tagName === "INPUT") return;
  render();
}

async function startRegional() {
  if (state.regionalLive) return;
  const pick = selectedTypes();
  const name = $("name").value.trim();
  showBanner("");
  state.regionalOpened = null;
  const live = { target: name, queries: [], pending: true };
  state.regionalLive = live;
  render();
  try {
    // One run goes at a time: pressing Run again replaces the one still going.
    if (state.regional && state.regional.job && state.regional.job.active) await apiJSON("/api/propagation", { method: "POST", body: JSON.stringify({ action: "stop" }) });
    const { run_id } = await apiJSON("/api/propagation", { method: "POST", body: JSON.stringify({ name, type: pick.all ? "A" : pick.types[0], expected: state.regionalForm.expected, moved_to: state.regionalForm.movedTo.trim() || state.regionalForm.movedProvider, regional: true }) });
    await streamRun(run_id, (ev, data) => {
      if (ev === "query") live.queries.push(data);
      else if (ev === "error") throw new Error(data.error);
    });
  } catch (e) {
    showBanner(e.message);
  }
  state.regionalLive = null;
  state.hist.loaded = false;
  await loadRegional().catch(() => {});
  render();
}

async function regionalAct(action) {
  try {
    state.regional = await apiJSON("/api/propagation", { method: "POST", body: JSON.stringify({ action }) });
  } catch (e) {
    showBanner(e.message);
  }
  render();
}

const JOB_STATE = { running: ["idle", "Checking now"], waiting: ["idle", "Waiting for the next check"], paused: ["warn", "Paused"], done: ["ok", "Responding locations agree"], stopped: ["idle", "Stopped"], expired: ["warn", "Stopped after 24 hours"] };

function renderRegional(root) {
  const view = state.regional, job = view && view.job, form = state.regionalForm;
  const exp = h("input", { type: "text", placeholder: "Optional: the new value you expect, such as 203.0.113.10", "aria-label": "Expected new value (optional)", spellcheck: "false", autocapitalize: "off",
    oninput: () => { form.expected = exp.value; }, onkeydown: e => { if (e.key === "Enter") { e.preventDefault(); run(); } } });
  exp.value = form.expected;
  // Cutover watch: where the name should lead, in place of one exact value.
  loadServices();
  const prov = h("select", { "aria-label": "Provider the name is moving to", onchange: () => { form.movedProvider = prov.value; } }, h("option", { value: "" }, "Not chosen"));
  for (const [kind, label] of [["cdn", "CDNs"], ["platform", "Website and app platforms"], ["cloud", "Cloud hosting"]]) {
    const got = (state.services || []).filter(v => v.kind === kind);
    if (got.length) prov.append(h("optgroup", { label }, got.map(v => h("option", { value: v.name }, v.name))));
  }
  prov.value = form.movedProvider;
  const moved = h("input", { type: "text", placeholder: "or a hostname or network, such as shop.map.fastly.net or 203.0.113.0/24", "aria-label": "Hostname or network the name is moving to", spellcheck: "false", autocapitalize: "off",
    oninput: () => { form.movedTo = moved.value; }, onkeydown: e => { if (e.key === "Enter") { e.preventDefault(); run(); } } });
  moved.value = form.movedTo;
  const perRound = view ? view.probes.reduce((n, p) => n + p.limit, 0) : 20;
  const every = view ? Math.max(1, Math.round(view.interval_s / 60)) : 5;
  root.append(h("div", { class: "set" },
    h("div", { class: "formrow tight" }, exp),
    h("div", { class: "formrow tight" }, h("label", {}, "Cutover watch: now points at"), prov, moved),
    h("p", { class: "hint" }, "For a move to a new CDN or host, use the cutover watch and leave the box above empty: a place counts as moved once its answer leads to that provider, hostname or network, whatever the exact addresses are."),
    h("p", { class: "hint" }, "Enter a name above, choose one record type and press Run to see how far a change has spread. Leave this box empty to look for what the zone's own nameservers return now, or enter a value to look for that. " +
      "A round asks " + perRound + " Globalping probes around the world, each using the resolver of its own network, and Google, Quad9 and OpenDNS. It is repeated every " + minutes(every) + " until at least one regional probe answers and all usable replies show the new value, for at most 24 hours, and only while dnsview is open. " +
      (view && view.token ? "A Globalping token is set, which raises its hourly limit." : "Without a token Globalping allows 250 probe tests an hour, which this pace stays inside; one run goes at a time."))));
  if (state.regionalLive) {
    root.append(h("div", { class: "hero" }, h("div", { class: "big" }, h("span", { class: "what" }, "Checking around the world…")),
      h("p", { class: "note0" }, "Running the first round for ", h("b", {}, state.regionalLive.target), ": waiting for Globalping's probes to report.")));
    return;
  }
  const opened = state.regionalOpened;
  const res = opened || (job && job.latest);
  if (!res && job) {
    // A run that ended before its first round finished: say why.
    const st = JOB_STATE[job.status] || ["idle", job.status];
    root.append(h("div", { class: "hero bad" }, h("div", { class: "big" }, h("span", { class: "what" }, "The check around the world did not finish")),
      h("div", { class: "formrow tight" }, h("span", { class: "pill " + st[0] }, st[1]), h("span", { class: "note0" }, job.message || ""), h("span", { class: "spacer" }),
        h("button", { class: "secondary", type: "button", onclick: () => regionalAct("stop") }, "Clear"))));
  }
  if (!res) return;
  if (res.feature && !res.pending) root.append(reportExportButton(() => checkDocument(res)));
  if (opened) root.append(h("div", { class: "buttons" },
    h("button", { class: "secondary", type: "button", onclick: () => { state.regionalOpened = null; render(); } }, "Close saved round"),
    h("p", { class: "note" }, "This is a saved round for " + res.target + " from " + fmtTime(res.started) + ", opened from History.")));
  if (!opened && job.rounds.length) res.history_id = job.rounds[job.rounds.length - 1].history_id || undefined;
  const head = res.findings[0] || {};
  const ev = head.evidence || {};
  const points = ev.points || [], reference = ev.reference || [];

  // The answer first: how far the new value has spread.
  const round = ev.round || {};
  const fresh = round["new"] || 0, old = round.old || 0, errors = round.errors || 0, answered = fresh + old, total = answered + errors;
  // Older saved rounds have individual results but no requested counts.
  const probes = round.probe_answered ?? points.filter(p => p.kind === "probe" && (p.state === "new" || p.state === "old")).length;
  const requested = round.requested ?? total;
  const missing = Math.max(0, requested - total);
  const coverage = round.requested == null
    ? answered + " usable replies, including " + probes + " regional. Requested count unavailable."
    : answered + " of " + requested + " requested answered · Regional probes " + probes + "/" + round.probe_requested +
      " · Public resolvers " + (answered - probes) + "/" + (requested - round.probe_requested);
  const seg = (name, n) => { const el = h("span", { class: name }); el.style.width = (n * 100 / requested) + "%"; return el; };
  let cls = "warn", pct = (round.overall || 0) + "%", what = "of usable replies match";
  if (!answered) { cls = "bad"; pct = "–"; what = "No usable replies"; }
  else if (!probes) { what += " · No regional replies"; }
  else if (round.done) { cls = "ok"; }
  const hero = h("div", { class: "hero " + cls },
    h("div", { class: "big" }, h("span", { class: "pct" }, pct), h("span", { class: "what" }, what)),
    requested ? h("div", { class: "bar", role: "img", "aria-label": fresh + " matched, " + old + " older, " + errors + " failed, " + missing + " unreported" },
      seg("new", fresh), seg("old", old), seg("err", errors + missing)) : null,
    h("p", {}, h("b", {}, ev.name + " " + ev.type), " · looking for ", h("b", {}, ev.expected || "the value entered"),
      ev.from_nameservers ? ", which is what the zone's own nameservers return now." : ev.moved_to ? ", where you said the name is moving." : ", the value you entered."),
    h("p", { class: "note0" }, coverage),
    h("p", { class: "note0" }, fresh + " matched · " + old + " older · " + errors + " failed" +
      (missing ? " · " + missing + " did not report" : "") + (!probes ? ". Regional propagation is unconfirmed." : "")));
  if (job && !opened) {
    const st = JOB_STATE[job.status] || ["idle", job.status];
    hero.append(h("div", { class: "formrow tight" },
      h("span", { class: "pill " + st[0] }, st[1]),
      h("span", { class: "note0" }, "Started " + fmtTime(job.started) + ", " + job.rounds.length + (job.rounds.length === 1 ? " round" : " rounds") + " so far." +
        (job.next_at ? " Next check at " + fmtClock(job.next_at) + "." : "") + (job.completed_at ? " Finished " + fmtTime(job.completed_at) + "." : "") + (job.message ? " " + job.message : "")),
      h("span", { class: "spacer" }),
      h("button", { class: "secondary", type: "button", onclick: () => regionalAct("stop") }, job.active ? "Stop" : "Clear")));
  }
  if (head.plain && (round.probe_answered != null || probes > 0)) hero.append(findingText(head));
  root.append(hero);
  renderFindings(res.findings.slice(1), root, ["points", "reference", "regions", "progress", "requests", "round"]);

  const map = regionalMap(points);
  if (map) {
    root.append(h("h2", {}, "Map"), map, h("p", { class: "legend" },
      h("span", { class: "key new" }, "● New value"), h("span", { class: "key old" }, "◆ Older answer"), h("span", { class: "key error" }, "▲ Error or no answer"),
      h("span", {}, "One marker for each probe, placed at the probe's city. Point at a marker to see where it is and what it returned. The public resolvers answer from many places at once, so they are in the table only.")));
  }
  if ((ev.regions || []).length) {
    const tbody = h("tbody", {});
    for (const r of ev.regions) {
      tbody.append(h("tr", {}, h("td", { class: "plain" }, r.region),
        h("td", { class: "plain" }, r.pct < 0 ? "–" : h("span", { class: "pill " + (r.pct === 100 ? "ok" : r.pct === 0 ? "warn" : "idle") }, r.pct + "%")),
        h("td", {}, r["new"]), h("td", {}, r.old), h("td", {}, r.errors)));
    }
    root.append(h("h2", {}, "By region"), tableBox(["Region", "Agreement", "New value", "Older answer", "Error or no answer"], tbody));
  }
  if (points.length || reference.length) {
    const tbody = h("tbody", {});
    for (const p of [...points, ...reference]) {
      const cls = p.state === "new" ? "ok" : p.state === "old" ? "warn" : "bad";
      tbody.append(h("tr", { class: p.state === "error" ? "failed" : "" },
        h("td", { class: "plain" }, p.kind === "authoritative" ? "Authoritative (reference)" : p.region), h("td", { class: "plain" }, p.label),
        h("td", { class: "plain" }, h("span", { class: "pill " + cls }, p.state === "new" ? "New" : p.state === "old" ? "Old" : "Error")),
        h("td", { class: "data" }, p.error ? p.error : (p.answer || []).length ? p.answer.map(a => h("span", { class: "rec" }, a)) : h("span", { class: "note0" }, p.status === "NXDOMAIN" ? "The name does not exist" : "No records of this type")),
        h("td", { class: "nowrap" }, p.has_ttl ? p.ttl + "s" : "–")));
    }
    root.append(h("h2", {}, "Each vantage point"), tableBox(["Region", "Vantage point", "Result", "Answer seen", "TTL left"], tbody));
  }
  const chart = progressChart(ev.progress, view ? view.interval_s : 300);
  if (chart) {
    root.append(h("h2", {}, "Agreement among usable replies"),
      h("p", { class: "legend" }, h("span", { class: "key all" }, "━ All vantage points"), CHART_REGIONS.map((r, i) => h("span", { class: "key s" + i }, "─ " + r))),
      chart);
  }
  root.append(h("h2", {}, "Export this round"), exportButtons(res));
  const sent = thirdParty(res);
  if (sent) root.append(sent);
  if (res.queries.length) root.append(allQueries(res));
}
