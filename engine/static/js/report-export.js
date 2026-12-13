// An export is built from the completed result in memory. Both renderers
// receive the same plain text blocks. Only materialise selected evidence.
function checkDocument(res, overview) {
  const queries = res.queries || [], findings = res.findings || [];
  const title = overview ? "Overview" : FEATURE_NAMES[res.feature] || res.feature;
  const sections = new Map();
  function section(name) {
    if (!sections.has(name)) sections.set(name, { findings: [], queries: [] });
    return sections.get(name);
  }
  const head = findings.find(f => f.evidence?.overview);
  for (const f of findings) {
    if (f !== head) section(f.evidence?.section || "Findings").findings.push(f);
  }
  if (overview) {
    for (const [key, check] of Object.entries(overview)) {
      const part = section(FEATURE_NAMES[key]);
      part.findings = check.result?.findings || [];
      part.queries = check.result?.queries || [];
      part.note = check.error || (check.pending ? "Check still running." : "");
    }
  }
  // Discovery pools all DNS questions. Keep them separate from individual
  // findings so an export of one area never appends another area's queries.
  if (queries.length) section("DNS answers").queries = queries;
  const usable = queries.filter(q => !q.error && ["NOERROR", "NXDOMAIN"].includes(q.rcode) &&
    !(q.truncated && q.transport === "udp")).length;
  const coverage = [];
  if (queries.length && res.feature !== "bench") coverage.push(usable + " of " + queries.length + " recorded DNS queries returned usable responses.");
  if (head?.evidence.overview.complete === false) coverage.push("Discovery was incomplete.");
  const limits = new Set();
  for (const f of findings) {
    if (f.coverage) limits.add((f.evidence?.section || title) + " · " + f.coverage.answered + " of " +
      f.coverage.requested + " " + f.coverage.unit.replaceAll("_", " ") + " answered.");
    if (f.evidence?.section === "About this report") limits.add(f.title);
  }
  const bench = findings[0]?.evidence?.resolvers;
  if (res.feature === "bench" && bench) {
    const stats = bench.flatMap(r => [r.cached, r.uncached]);
    coverage.push(stats.reduce((n, s) => n + s.answered, 0) + " of " + stats.reduce((n, s) => n + s.sent, 0) + " benchmark queries answered.");
  }
  const problems = findings.filter(f => f !== head && ["error", "warn"].includes(f.severity));
  const lead = head || problems[0] || findings[0];
  const summary = [lead?.plain || lead?.explanation || lead?.title];
  if (!lead && queries.length > 1) {
    const records = queries.reduce((n, q) => n + (q.answers || []).length, 0);
    summary.push(records + (records === 1 ? " answer record was returned." : " answer records were returned."));
  }
  if (!lead && queries.length === 1) {
    const q = queries[0];
    summary.push(q.error || (!q.answers?.length ? emptyReason(q) : q.question + " returned " + q.answers.length + (q.answers.length === 1 ? " answer." : " answers.")));
  }
  if (!lead && !queries.length) summary.push("No findings or DNS responses were recorded.");
  if (problems.length && !head) summary.push(problems.length === 1 ? "One finding needs attention." : problems.length + " findings need attention.");
  if (overview) {
    for (const [key, check] of Object.entries(overview)) {
      const rows = check.result?.findings || [];
      const worst = rows.find(f => f.severity === "error") || rows.find(f => f.severity === "warn") || rows[0];
      summary.push(FEATURE_NAMES[key] + " — " + (check.error || worst?.plain || worst?.title || "No completed result."));
    }
  }
  return { title, feature: res.feature, target: res.target, dates: ["Checked " + exportTime(res.started)],
    coverage: [...coverage, ...limits], summary, sections };
}

function exportTime(value) {
  return value ? new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long" }) : "time unavailable";
}

function comparisonDocument(data, earlier, later) {
  const sections = new Map(), summary = [];
  for (const label of ["Added", "Changed", "Resolved", "Unverified", "Unchanged"]) {
    const entries = data.entries.filter(e => e.status === label.toLowerCase());
    summary.push(entries.length + " " + label.toLowerCase());
    if (entries.length) sections.set(label, { entries });
  }
  const coverage = ["Only matching checks with a later pass can confirm recovery. Missing or incomplete observations remain unverified."];
  if (data.legacy) coverage.push("Older reports lack some identifiers or coverage details. Ambiguous findings cannot be matched.");
  return { title: "Discovery comparison", target: later.target,
    dates: ["Earlier · " + exportTime(earlier.started) + " · #" + earlier.id, "Later · " + exportTime(later.started) + " · #" + later.id],
    summary: [summary.join(" · ")], coverage, sections };
}

function exportBlocks(doc, selected, evidence) {
  const blocks = [], appendix = [];
  function add(kind, text) { if (text) blocks.push({ kind, text: String(text) }); }
  function proof(title, value) {
    if (!evidence || !value || !Object.keys(value).length) return;
    appendix.push({ kind: "heading", text: title }, { kind: "evidence", text: JSON.stringify(value, null, 2) });
  }
  function finding(f, prefix = "") {
    if (!f) { add("body", prefix + "No matching finding."); return; }
    const title = prefix + (SEV_LABEL[f.severity] || "Finding") + " · " + f.title;
    add("heading", title);
    add("body", f.plain || f.explanation);
    if (f.coverage) add("meta", f.coverage.answered + " of " + f.coverage.requested + " " + f.coverage.unit.replaceAll("_", " ") + " answered.");
    if (evidence && f.plain && f.explanation !== f.plain && f.explanation) appendix.push({ kind: "body", text: title + " — " + f.explanation });
    proof(title, f.evidence);
  }
  add("title", doc.title);
  add("heading", doc.target);
  for (const date of doc.dates) add("meta", date);
  add("meta", "Exported " + exportTime(Date.now()));
  if (selected.has("Summary")) {
    add("section", "Summary");
    for (const text of doc.summary) add("body", text);
  }
  add("meta", "Included · " + [...selected].join(" · "));
  for (const note of doc.coverage) add("meta", note);
  for (const [name, part] of doc.sections) {
    if (!selected.has(name)) continue;
    add("section", name);
    add("body", part.note);
    for (const f of part.findings || []) {
      finding(f);
      const ev = f.evidence || {};
      if (doc.feature === "subdomains" || ev.section === "Subdomains") for (const r of ev.rows || []) {
        add("body", [r.name, SUB_STATE[r.state]?.[1] || r.state, r.service, r.addresses?.join(", ")].filter(Boolean).join(" · "));
      }
      if (doc.feature === "provider") {
        for (const z of ev.zones || []) add("body", [z.name, z.status, z.expires].filter(Boolean).join(" · "));
        for (const r of ev.rows || []) {
          add("heading", r.name + " " + r.type + " · " + (DRIFT_STATE[r.state]?.[1] || r.state));
          add("body", "Provider · " + (r.provider || []).join(", ") + "\nLive · " + ((r.live || []).join(", ") || r.note || "No answer"));
        }
      }
      if (doc.feature === "snapshot") {
        for (const r of ev.diff || ev.records || []) {
          const ttl = r.state === "ttl" ? r.ttl_before + " → " + r.ttl_after : r.state === "removed" ? r.ttl_before : r.ttl_after ?? r.ttl;
          add("body", [DIFF_PILL[r.state]?.[1], r.type, r.data, "TTL " + ttl + "s"].filter(Boolean).join(" · "));
        }
      }
      if (doc.feature === "regional") for (const point of ev.points || []) {
        add("body", [point.label, point.state, point.error || point.answer?.join(", ")].filter(Boolean).join(" · "));
      }
      if (doc.feature === "bulk") for (const r of ev.rows || []) {
        add("body", r.name + " " + r.type + " · " + r.status + " · " + (r.error || (r.answers || []).join(", ")));
      }
      if (doc.feature === "bench") for (const r of ev.resolvers || []) {
        const median = s => s.answered ? s.median_ms + " ms" : "no reply";
        add("body", r.name + " · Cached " + median(r.cached) + " · Uncached " + median(r.uncached));
      }
    }
    for (const q of part.queries || []) {
      add("heading", q.question + " · " + (q.server || "System resolver"));
      add("body", q.error || (q.answers || []).map(r => r.name + " " + r.type + " " + r.data).join("\n") || emptyReason(q));
      proof(q.question, q);
    }
    for (const e of part.entries || []) {
      add("heading", e.section + " · " + e.subject);
      add("body", e.reason || (e.fields?.length ? "Changed fields — " + e.fields.join(", ").replaceAll("_", " ") : ""));
      finding(e.before, "Earlier · ");
      finding(e.after, "Later · ");
    }
  }
  if (appendix.length) add("section", "Technical evidence");
  return blocks.concat(appendix);
}

// Serialise a fresh document, never the app DOM or the original run.
function standaloneReport(blocks) {
  const tags = { title: "h1", meta: "p", section: "h2", heading: "h3", body: "p", evidence: "pre" };
  const body = h("main", {}, h("strong", {}, "DNSView"),
    blocks.map(b => h(tags[b.kind], { class: b.kind }, b.text)));
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>DNSView report</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;color:#172b42;margin:0}
main{max-width:52rem;padding:4%;margin:auto;overflow-wrap:anywhere}
strong{display:block;border-bottom:2px solid;padding-bottom:.7rem}
strong,h2{color:#005f61}h2{margin-top:1.6em}h1,h2,h3{line-height:1.25;break-after:avoid}
p,pre,h3{white-space:pre-wrap;margin:.6rem 0}h3{font-size:1.05rem;margin-top:1.2rem}
.meta,pre{font-size:.875rem;color:#495c70}pre{background:#f2f6f8;padding:1rem}
</style></head><body>` + body.outerHTML + "</body></html>";
}

function reportExportButton(build) {
  return h("button", { class: "secondary", type: "button", onclick: () => exportSheet(build()) }, "Export");
}

function exportSheet(doc) {
  const dialog = h("dialog", { id: "exportSheet", "aria-labelledby": "exportTitle" });
  const format = h("select", { id: "exportFormat" }, h("option", { value: "pdf" }, "PDF"), h("option", { value: "html" }, "Standalone HTML"));
  const choices = ["Summary", ...doc.sections.keys()].map(name =>
    h("input", { type: "checkbox", value: name, checked: name === "Summary", onchange: update }));
  const proof = h("input", { id: "exportEvidence", type: "checkbox" });
  const error = h("p", { role: "alert" });
  const save = h("button", { class: "primary", type: "button", onclick: submit }, "Save");
  const cancel = h("button", { class: "secondary", type: "button", onclick: () => dialog.close() }, "Cancel");
  function update() {
    save.disabled = !choices.some(c => c.checked);
    proof.disabled = !choices.slice(1).some(c => c.checked);
    if (proof.disabled) proof.checked = false;
  }
  async function submit() {
    error.textContent = "";
    save.disabled = true;
    try {
      const selected = new Set(choices.filter(c => c.checked).map(c => c.value));
      const blocks = exportBlocks(doc, selected, proof.checked);
      if (format.value === "html") {
        download("DNSView.html", "text/html;charset=utf-8", standaloneReport(blocks));
      } else {
        const pdf = window.webkit?.messageHandlers?.reportPDF;
        if (!pdf) throw new Error("Open DNSView on your Mac to save a PDF.");
        if (!await pdf.postMessage(JSON.stringify(blocks))) return;
      }
      dialog.close();
    } catch (e) {
      error.textContent = e.message || String(e);
    } finally { update(); }
  }
  dialog.onclose = () => dialog.remove();
  dialog.append(h("h2", { id: "exportTitle" }, "Export " + doc.title), h("p", { class: "hint" }, doc.target),
    h("label", {}, "Format ", format),
    h("fieldset", {}, h("legend", {}, "Sections"), choices.map(c => h("label", {}, c, " ", c.value))),
    h("label", {}, proof, " Include technical evidence for selected details"),
    h("p", { class: "hint" }, "Names and addresses are included. Review the file before sharing."),
    error, h("div", { class: "formrow tight" }, cancel, save));
  update();
  document.body.append(dialog);
  dialog.showModal();
}
