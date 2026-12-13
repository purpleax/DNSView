// loadServices fetches the built-in list of CDNs and hosting services once,
// for the provider picker.
async function loadServices() {
  if (state.services) return;
  state.services = [];
  try { state.services = (await apiJSON("/api/services")).services || []; } catch (e) { state.services = null; return; }
  if (state.tab === "cutover" || state.tab === "propagation") render();
}

function renderCutover() {
  const root = $("cutover");
  root.replaceChildren();
  loadServices();
  const pick = h("select", { onchange: () => { state.cutoverTo = pick.value; } }, h("option", { value: "" }, "Not chosen"));
  const KINDS = [["cdn", "CDNs"], ["platform", "Website and app platforms"], ["cloud", "Cloud hosting"]];
  for (const [kind, label] of KINDS) {
    const got = (state.services || []).filter(v => v.kind === kind);
    if (got.length) pick.append(h("optgroup", { label }, got.map(v => h("option", { value: v.name }, v.name))));
  }
  pick.value = state.cutoverTo;
  const target = h("input", { type: "text", placeholder: "such as example.map.fastly.net or example.com.cdn.cloudflare.net", spellcheck: "false", autocapitalize: "off",
    oninput: () => { state.cutoverTarget = target.value; }, onkeydown: e => { if (e.key === "Enter") run(); } });
  target.value = state.cutoverTarget;
  root.append(h("div", { class: "set" },
    h("div", { class: "formrow tight" }, h("label", {}, "Moving to"), pick),
    h("div", { class: "formrow tight" }, h("label", {}, "New target"), target),
    h("p", { class: "hint" }, "Both are optional. The target is the hostname the new provider tells you to point the name at; dnsview checks that it answers and works out the provider from it.")));
  const res = state.cutover;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter the hostname that is moving, such as www.example.com, and press Run."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  const head = res.findings[0], ev = (head && head.evidence) || {};
  if (ev.checklist) {
    const tbody = h("tbody", {}, ev.checklist.map(c => h("tr", {},
      h("th", {}, c.label), h("td", { class: "plain" }, h("span", { class: "pill " + (SEV_CLS[c.state] || "idle") }, SEV_LABEL[c.state] || c.state)), h("td", { class: "plain" }, c.detail))));
    root.append(h("div", { class: "hero " + ({ ok: "ok", warn: "warn", error: "bad" }[head.severity] || "") },
      h("div", { class: "big" }, h("span", { class: "what" }, head.title)), findingText(head),
      h("table", { class: "kv vendors checklist" }, tbody), sourcesBox(ev.sources || [])));
    renderFindings(res.findings.slice(1), root);
  } else {
    renderFindings(res.findings, root);
  }
  if (res.queries.length) root.append(allQueries(res));
}
