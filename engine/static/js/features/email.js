// spfTree draws SPF terms as a nested list, with what each one costs.
function spfTree(nodes) {
  return h("ul", { class: "tree" }, nodes.map(n => h("li", { class: n.problem ? "bad" : n.ignored ? "off" : "" },
    h("code", {}, n.term),
    n.total > 0 ? h("span", { class: "pill idle" }, n.total > n.lookups ? n.total + " lookups in all" : n.lookups === 1 ? "1 lookup" : n.lookups + " lookups") : null,
    h("span", { class: "note0" }, n.meaning),
    n.problem ? h("span", { class: "why" }, n.problem) : null,
    n.children ? spfTree(n.children) : null)));
}

function renderEmail() {
  const root = $("email");
  root.replaceChildren();
  const input = h("input", { type: "text", placeholder: "DKIM selector, such as google or selector1", "aria-label": "DKIM selector", spellcheck: "false",
    oninput: () => { state.selector = input.value; },
    onkeydown: e => { if (e.key === "Enter") { e.preventDefault(); run(); } } });
  input.value = state.selector;
  const exact = h("input", { type: "checkbox", onchange: () => { state.emailExact = exact.checked; } });
  exact.checked = !!state.emailExact;
  root.append(h("div", { class: "set" }, h("div", { class: "formrow tight" }, h("label", {}, "DKIM selector"), input),
    h("p", { class: "hint" }, "DKIM keys can only be fetched by selector name. Leave this empty to try the common ones; separate several with commas."),
    h("div", { class: "formrow tight" }, h("label", {}, exact, " Check the name exactly as entered")),
    h("p", { class: "hint" }, "Without this, a name such as www.example.com is checked at example.com, its registered domain, because that is where mail is set up.")));
  const res = state.email;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a domain and press Run to read its SPF, DKIM, DMARC, MTA-STS and BIMI records."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  // Say first which domain the records belong to, when it is not the name entered.
  const which = res.findings.find(f => f.evidence && f.evidence.checked);
  if (which) {
    const ev = which.evidence, own = ev.own_records || [];
    const tick = () => { state.emailExact = ev.checked === ev.entered ? false : true; run(); };
    root.append(h("div", { class: "hero" }, h("div", { class: "big" }, h("span", { class: "what" }, "Email records of ", ev.checked)),
      h("p", {}, ev.checked !== ev.entered
        ? "You entered " + ev.entered + ". Mail is set up at the registered domain, " + ev.checked + ", so that is what is shown." + (own.length ? " " + ev.entered + " also has its own " + own.join(" and ") + "." : "")
        : "You asked for " + ev.entered + " exactly as entered. Its registered domain is " + ev.registered_domain + "." + (own.length ? "" : " " + ev.entered + " has no MX or SPF record of its own.")),
      h("div", { class: "formrow tight" }, h("button", { class: "secondary", type: "button", onclick: tick },
        ev.checked !== ev.entered ? "Check " + ev.entered + " instead" : "Check " + ev.registered_domain + " instead"))));
  }
  renderFindings(res.findings.filter(f => f !== which), root);
  const spf = (res.findings.find(f => f.evidence && f.evidence.tree) || {}).evidence;
  if (spf) {
    const over = spf.lookups > spf.limit;
    const copy = h("button", { class: "mini", type: "button", onclick: () => copyText(spf.record, copy) }, "Copy record");
    root.append(h("h2", {}, "SPF record, term by term"),
      h("div", { class: "card treebox" },
        h("p", { class: "note" }, h("span", { class: "pill " + (over ? "bad" : "ok") }, spf.lookups + " of " + spf.limit + " DNS lookups"), " ", copy),
        h("pre", { class: "raw flat" }, spf.record), spfTree(spf.tree)));
  }
  const dkim = (res.findings.find(f => f.evidence && f.evidence.selectors) || {}).evidence;
  if (dkim) {
    const tbody = h("tbody", {});
    for (const r of dkim.selectors) {
      const { raw, toggle } = rawToggle({ raw: r.record || "No record at " + r.name }, 5);
      tbody.append(h("tr", {}, h("td", {}, r.selector), h("td", {}, r.name),
        h("td", {}, h("span", { class: "pill " + (r.status === "found" ? "ok" : r.status === "failed" ? "bad" : "idle") }, r.status === "found" ? "Found" : r.status === "failed" ? "Failed" : "No record")),
        h("td", { class: "data" }, r.key || r.why || "–"), h("td", { class: "act" }, r.record ? toggle : null)), raw);
    }
    root.append(h("h2", {}, "DKIM selectors tried"), tableBox(["Selector", "Name looked up", "Result", "Key", ""], tbody));
  }
  root.append(allQueries(res));
}
