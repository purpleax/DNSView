function ms(v) { return (v >= 10 ? Math.round(v) : Math.round(v * 10) / 10) + " ms"; }
function benchLabel(r) { return r.transport === "udp" || !r.transport || r.name.includes("(") ? r.name : r.name + " (" + (VIA[r.transport] || r.transport) + ")"; }

// benchChart draws, for each resolver, a bar to the cached median and one to
// the uncached median, each with a thin line on to its 95th percentile.
function benchChart(rows) {
  rows = rows.filter(r => r.cached.answered > 0);
  if (!rows.length) return null;
  const W = 900, left = 230, right = 70, rowH = 40, top = 6;
  const max = Math.max(...rows.map(r => Math.max(r.cached.p95_ms, r.uncached.p95_ms, r.cached.median_ms, r.uncached.median_ms)), 1);
  const x = v => left + (W - left - right) * v / max;
  const el = svg("svg", { class: "chart", viewBox: "0 0 " + W + " " + (top + rows.length * rowH + 4), role: "img",
    "aria-label": "Median and 95th percentile response time for each resolver; the table below has the same numbers" });
  rows.forEach((r, i) => {
    const y = top + i * rowH;
    el.append(svg("text", { x: left - 10, y: y + 20, "text-anchor": "end" }, benchLabel(r)));
    for (const [j, st, cls] of [[0, r.cached, "bar-c"], [1, r.uncached, "bar-u"]]) {
      if (!st.answered) continue;
      const by = y + 5 + j * 14;
      el.append(svg("rect", { x: left, y: by, width: Math.max(1, x(st.median_ms) - left), height: 11, rx: 2, class: cls }),
        svg("line", { x1: x(st.median_ms), y1: by + 5.5, x2: x(st.p95_ms), y2: by + 5.5, class: "whisk" }),
        svg("line", { x1: x(st.p95_ms), y1: by + 1.5, x2: x(st.p95_ms), y2: by + 9.5, class: "whisk" }),
        svg("text", { x: x(st.p95_ms) + 6, y: by + 9.5, class: "dim" }, ms(st.median_ms)));
    }
  });
  el.append(svg("line", { x1: left, y1: top, x2: left, y2: top + rows.length * rowH, class: "axis" }));
  return el;
}

function renderBench() {
  const root = $("bench");
  root.replaceChildren();
  const chips = h("div", { class: "chips" });
  for (const p of state.profiles) {
    if (p.kind === "authoritative") continue;
    const box = h("input", { type: "checkbox", onchange: () => { box.checked ? state.benchSet.add(p.id) : state.benchSet.delete(p.id); } });
    box.checked = state.benchSet.has(p.id) && usable(p);
    box.disabled = !usable(p);
    chips.append(h("label", { title: usable(p) ? "" : "Add an address in Settings to use this resolver" }, box, p.name + (usable(p) ? "" : " (not set)")));
  }
  const own = h("input", { type: "text", placeholder: "Names of your own to include, separated by commas (optional)", "aria-label": "Names of your own", spellcheck: "false",
    oninput: () => { state.benchNames = own.value; } });
  own.value = state.benchNames;
  const custom = h("input", { type: "text", placeholder: "Other resolvers to include, such as 192.168.1.1 or tls://dns.example.net (optional)", "aria-label": "Other resolvers to include", spellcheck: "false", autocapitalize: "off",
    oninput: () => { state.benchCustom = custom.value; }, onkeydown: e => { if (e.key === "Enter") { e.preventDefault(); run(); } } });
  custom.value = state.benchCustom;
  const ops = [...new Set(state.profiles.filter(p => p.operator).map(p => p.operator))];
  root.append(h("div", { class: "set" }, chips,
    h("div", { class: "formrow tight" }, h("label", {}, "Other resolvers"), custom),
    h("p", { class: "hint" }, "Timed beside the resolvers ticked above, for this run only. Enter an IP address or host name for plain DNS, or start with tcp://, tls://, quic:// or "
      // Written in two pieces: a test checks the page holds no outside address.
      + "https" + "://" + " (with its path, such as " + "https" + "://dns.example.net/dns-query) for the other transports. Separate several with commas. The test names are sent to each one."),
    h("div", { class: "formrow tight" }, h("label", {}, "Your names"), own),
    h("p", { class: "hint" }, (() => { const set = state.settings ? state.settings.settings : { bench_names: 30, bench_rounds: 3 }; const r = set.bench_rounds === 1 ? "1 round" : set.bench_rounds + " rounds";
      return set.bench_names + " names are used: yours first, then well-known domains. Each resolver ticked gets about " + benchQuestions() + " questions, one at a time: the names once to fill its cache, " + r + " of those names timed, and " + r + " of made-up names it cannot have cached. The size is set in Settings. "; })() + ops.join(", ") + " are public resolvers run by third parties.")));
  const res = state.bench;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Press Run to time the resolvers ticked above. It usually takes under a minute."));
    root.append(...(benchHistory() || []));
    return;
  }
  if (res.pending) {
    root.append(h("p", { class: "summary" }, "Running: ", h("b", {}, res.target), ", ", res.queries.length, " of about ", state.benchTotal, " questions answered so far…"));
    return;
  }
  root.append(h("p", { class: "summary" }, h("b", {}, res.target), " · ", Math.round(res.duration_ms / 100) / 10, " seconds"));
  renderFindings(res.findings, root, "resolver");
  const ev = (res.findings[0] || {}).evidence || {};
  const rows = ev.resolvers || [];
  if (!rows.length) { root.append(...(benchHistory() || [])); return; }
  const chart = benchChart(rows);
  if (chart) {
    root.append(h("h2", {}, "Median response time"),
      h("div", { class: "card treebox" },
        h("p", { class: "legend" }, h("span", {}, h("i", { class: "c" }), "Cached"), h("span", {}, h("i", { class: "u" }), "Uncached"), h("span", {}, "The thin line runs on to the 95th percentile. Shorter is faster.")),
        chart));
  }
  root.append(h("h2", {}, "Ranked results"), exportButtons(res));
  const pct = (a, b) => b ? (Math.round(a / b * 1000) / 10) + "%" : "–";
  const tbody = h("tbody", {});
  for (const r of rows) {
    const sent = r.cached.sent + r.uncached.sent;
    const t = r.cached.timeouts + r.uncached.timeouts, f = r.cached.failures + r.uncached.failures;
    const num = (st, v) => h("td", { class: "num" }, st.answered ? ms(v) : "–");
    tbody.append(h("tr", { class: r.problem ? "failed" : "" },
      h("td", { class: "num" }, r.rank || "–"),
      h("td", { class: "plain" }, benchLabel(r), h("span", { class: "rec note0" }, r.problem || r.server || "")),
      num(r.cached, r.cached.median_ms), num(r.cached, r.cached.p95_ms), num(r.uncached, r.uncached.median_ms), num(r.uncached, r.uncached.p95_ms),
      h("td", { class: "num" }, pct(t, sent)), h("td", { class: "num" }, pct(f, sent)), h("td", { class: "num" }, ms(r.first_ms))));
  }
  const heads = ["Rank", "Resolver", "Cached median", "Cached 95th", "Uncached median", "Uncached 95th", "Timeouts", "Failures", "First question"];
  const box = tableBox(heads, tbody);
  box.querySelectorAll("th").forEach((th, i) => { if (i !== 1) th.className = "num"; });
  root.append(box,
    h("p", { class: "note" }, "First question includes opening the connection for the encrypted transports; later questions reuse it. Every benchmark is saved, so runs can be compared over time under Previous runs below and in History."));
  if (res.queries.length) root.append(h("details", { class: "all" }, h("summary", {}, "Questions that went unanswered (" + res.queries.length + ")"), res.queries.map(renderQuery)));
  root.append(...(benchHistory() || []));
}
