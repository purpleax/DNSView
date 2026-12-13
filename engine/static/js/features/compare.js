function recKey(r) { return r.type + " " + r.data.toLowerCase(); }

function renderCompare() {
  const root = $("compare");
  root.replaceChildren();
  const chips = h("div", { class: "chips" });
  for (const p of state.profiles) {
    const box = h("input", { type: "checkbox", onchange: () => { box.checked ? state.compareSet.add(p.id) : state.compareSet.delete(p.id); } });
    box.checked = state.compareSet.has(p.id) && usable(p);
    box.disabled = !usable(p);
    chips.append(h("label", { title: usable(p) ? "" : "Add an address in Settings to use this resolver" }, box, p.name + (usable(p) ? "" : " (not set)")));
  }
  const ops = [...new Set(state.profiles.filter(p => p.operator).map(p => p.operator))];
  root.append(h("div", { class: "set" }, chips,
    h("p", { class: "hint" }, "The name is sent to every resolver ticked. " + ops.join(", ") + " are public resolvers run by third parties.")));

  const res = state.compare;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a name, choose one record type and press Run to ask every ticked resolver at once."));
    return;
  }
  root.append(summaryLine(res));
  renderFindings(res.findings, root);
  if (!res.queries.length) return;

  // Records that no untagged answer has are marked in rows that differ.
  const ref = new Set(res.queries.filter(q => !q.error && !(q.tags || []).length).flatMap(q => q.answers.map(recKey)));
  const tbody = h("tbody", {});
  for (const q of res.queries) {
    const tags = q.tags || [];
    const st = status(q);
    const pills = [];
    if (tags.includes("filtered")) pills.push(h("span", { class: "pill warn" }, "Looks filtered"));
    else if (tags.includes("differs")) pills.push(h("span", { class: "pill warn" }, "Differs"));
    else if (tags.includes("other-addresses")) pills.push(h("span", { class: "pill idle", title: "Returns the same alias as the others, and follows it to different addresses. Normal for a CDN." }, "Same alias, other addresses"));
    const raw = h("tr", { class: "rawrow hidden" }, h("td", { colspan: 7 }, q.raw || q.error));
    const toggle = h("button", { class: "mini", type: "button", "aria-expanded": "false", onclick: () => {
      const open = raw.classList.toggle("hidden") === false;
      toggle.textContent = open ? "Hide raw" : "Show raw";
      toggle.setAttribute("aria-expanded", String(open));
    } }, "Show raw");
    const text = q.error || q.answers.map(r => r.data).join("\n");
    const copy = h("button", { class: "mini", type: "button", onclick: () => copyText(text, copy) }, "Copy");
    let answer;
    if (q.error) answer = q.error;
    else if (!q.answers.length) answer = emptyReason(q);
    else answer = q.answers.map(r => h("span", { class: "rec" + (tags.includes("differs") && !ref.has(recKey(r)) ? " diff" : "") }, r.type + " " + r.data));
    tbody.append(h("tr", { class: q.error ? "failed" : tags.includes("differs") || tags.includes("filtered") ? "differs" : "" },
      h("td", { class: "plain" }, q.resolver, pills),
      h("td", {}, q.server || "–"), h("td", { class: "plain" }, VIA[q.transport] || "–"),
      h("td", {}, h("span", { class: "pill " + st.cls }, st.text)),
      h("td", { class: "nowrap" }, q.error ? "–" : q.rtt_ms + " ms"), h("td", { class: "data" }, answer),
      h("td", { class: "act" }, copy, toggle)), raw);
  }
  root.append(h("div", { class: "query" }, h("table", {}, h("thead", {}, h("tr", {},
    ["Resolver", "Server", "Via", "Status", "Time", "Answer", ""].map(t => h("th", {}, t)))), tbody)));
}
