// Legacy results can lack plain wording. Keep their full explanation visible.
function findingText(f) {
  if (!f.plain) return h("p", {}, f.explanation);
  const detail = f.explanation && f.explanation !== f.plain;
  return [h("p", { class: "meaning" }, f.plain),
    detail ? h("details", { class: "technical" }, h("summary", {}, "Technical explanation"), h("p", {}, f.explanation)) : null];
}

// renderFindings is the one renderer every check's findings go through:
// a count by severity, then each finding with its evidence underneath.
function renderFindings(findings, root, skip) {
  const drop = skip ? [].concat(skip) : [];
  findings = (findings || []).map(f => {
    if (!f.evidence || !drop.some(k => k in f.evidence)) return f;
    return { ...f, evidence: Object.fromEntries(Object.entries(f.evidence).filter(([k]) => !drop.includes(k))) };
  });
  if (findings.length > 1) root.append(h("p", { class: "tally" }, counts(findings)));
  for (const f0 of findings) {
    const sources = f0.evidence && Array.isArray(f0.evidence.sources) ? f0.evidence.sources : [];
    const f = sources.length ? { ...f0, evidence: Object.fromEntries(Object.entries(f0.evidence).filter(([k]) => k !== "sources")) } : f0;
    root.append(h("div", { class: "finding " + f.severity },
      h("h4", {}, h("span", { class: "pill " + (SEV_CLS[f.severity] || "idle") }, SEV_LABEL[f.severity] || f.severity), f.title),
      findingText(f),
      sourcesBox(sources),
      f.evidence && Object.keys(f.evidence).length ? h("details", {}, h("summary", {}, "Other details"), h("pre", {}, JSON.stringify(f.evidence, null, 2))) : null));
  }
}

// evidenceOpen is the Settings choice: whether the evidence under a finding
// starts open.
function evidenceOpen() {
  return !!state.settings && state.settings.settings.expand_evidence === 1;
}

// sourcesBox shows what a finding rests on, the same way in every section:
// each question, who it was put to and the answer in full. Sources with the
// same question and answer share a row, so a record that shows several
// things is printed once.
function sourcesBox(sources) {
  if (!sources.length) return null;
  const rows = [];
  for (const s of sources) {
    const key = JSON.stringify([s.asked, s.of, s.answer]);
    let row = rows.find(r => r.key === key);
    if (!row) rows.push(row = { key, s, shows: [] });
    if (s.for && !row.shows.includes(s.for)) row.shows.push(s.for);
  }
  const labelled = rows.some(r => r.shows.length);
  const tbody = h("tbody", {}, rows.map(r => h("tr", {},
    labelled ? h("td", { class: "plain" }, r.shows.map(t => h("span", { class: "rec" }, t))) : null,
    h("td", {}, r.s.asked), h("td", { class: "plain" }, r.s.of),
    h("td", {}, (r.s.answer || []).map(a => h("span", { class: "rec" }, a))))));
  const box = h("details", { class: "proof" }, h("summary", {}, "What this is based on (" + rows.length + (rows.length === 1 ? " answer)" : " answers)")),
    tableBox([...(labelled ? ["Shows"] : []), "Question asked", "Asked of", "Answer, in full"], tbody));
  box.open = evidenceOpen() && rows.length <= 30;
  return box;
}

// rawToggle returns a "Show raw" button and the hidden row it opens.
function rawToggle(q, cols) {
  const raw = h("tr", { class: "rawrow hidden" }, h("td", { colspan: cols }, q.raw || q.error));
  const toggle = h("button", { class: "mini", type: "button", "aria-expanded": "false", onclick: () => {
    const open = raw.classList.toggle("hidden") === false;
    toggle.textContent = open ? "Hide raw" : "Show raw";
    toggle.setAttribute("aria-expanded", String(open));
  } }, "Show raw");
  return { raw, toggle };
}

function tableBox(heads, tbody) {
  return h("div", { class: "query" }, h("table", {}, h("thead", {}, h("tr", {}, heads.map(t => h("th", {}, t)))), tbody));
}

function allQueries(res) {
  return h("details", { class: "all" }, h("summary", {}, "Every query sent (" + res.queries.length + ")"), res.queries.map(renderQuery));
}

function serialOf(q) {
  const soa = q.answers.find(r => r.type === "SOA");
  return soa ? soa.data.split(/\s+/)[2] || "–" : "–";
}
