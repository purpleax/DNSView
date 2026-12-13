function renderTrace() {
  const root = $("trace");
  root.replaceChildren();
  const res = state.trace;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a name and press Run to follow the delegations from the root servers down to the zone that holds it."));
    return;
  }
  root.append(summaryLine(res));
  renderFindings(res.findings, root);
  if (!res.queries.length) return;

  const zones = {};
  for (const f of res.findings || []) for (const st of (f.evidence && f.evidence.path) || []) if (st.query !== undefined) zones[st.query] = st.zone;
  const steps = h("tbody", {}), checks = h("tbody", {});
  let n = 0;
  res.queries.forEach((q, i) => {
    const tags = q.tags || [];
    const { raw, toggle } = rawToggle(q, tags.includes("check") ? 6 : 8);
    if (tags.includes("check")) {
      const lame = tags.includes("lame");
      checks.append(h("tr", { class: lame ? "failed" : "" },
        h("td", { class: "plain" }, q.resolver), h("td", {}, q.server || "–"),
        h("td", {}, h("span", { class: "pill " + (lame ? "bad" : "ok") }, lame ? "Lame" : "Authoritative")),
        h("td", { class: "nowrap" }, q.error ? "–" : q.rtt_ms + " ms"),
        h("td", { class: "data" }, lame ? (q.error || q.rcode + ", flags: " + (q.flags.join(" ") || "none")) : "serial " + serialOf(q)),
        h("td", { class: "act" }, toggle)), raw);
      return;
    }
    n++;
    const ns = q.authority.filter(r => r.type === "NS");
    let result, st = status(q);
    if (q.error) result = q.error;
    else if (tags.includes("roots")) {
      const roots = q.answers.filter(r => r.type === "NS");
      st = { cls: roots.length ? "ok" : "warn", text: roots.length ? "Root servers" : "No root servers" };
      result = roots.length ? roots.map(r => r.data.replace(/\.$/, "")).sort().join(", ") : "The answer listed no root servers, so the built-in list is used.";
    } else if (tags.includes("lame")) {
      st = { cls: "bad", text: "Lame" };
      result = ns.length ? "Pointed to " + ns[0].name + " instead of answering" : "Answered " + q.rcode;
    } else if (q.answers.length) {
      st = { cls: "ok", text: "Answer" };
      result = q.answers.map(r => h("span", { class: "rec" }, r.type + " " + r.data));
    } else if (ns.length && q.rcode === "NOERROR") {
      st = { cls: "idle", text: "Referral" };
      result = [h("span", { class: "rec" }, "to " + ns[0].name + " (" + ns.length + (ns.length === 1 ? " nameserver)" : " nameservers)")),
        h("span", { class: "rec note0" }, ns.map(r => r.data.replace(/\.$/, "")).join(", "))];
    } else result = emptyReason(q);
    steps.append(h("tr", { class: q.error || tags.includes("lame") ? "failed" : "" },
      h("td", {}, n), h("td", {}, zones[i] !== undefined ? zones[i] : "–"),
      h("td", { class: "plain" }, q.resolver), h("td", {}, q.server || "–"),
      h("td", {}, h("span", { class: "pill " + st.cls }, st.text)),
      h("td", { class: "nowrap" }, q.error ? "–" : q.rtt_ms + " ms"), h("td", { class: "data" }, result),
      h("td", { class: "act" }, toggle)), raw);
  });
  root.append(h("h2", {}, "Path from the root"), tableBox(["Step", "Zone", "Asked", "Server", "Result", "Time", "Response", ""], steps));
  if (checks.children.length) {
    root.append(h("h2", {}, "Nameservers at the last delegation"),
      h("p", { class: "note" }, "Each was asked for the zone's SOA record with recursion off. One that does not answer authoritatively is lame."),
      tableBox(["Nameserver", "Server", "Status", "Time", "Detail", ""], checks));
  }
  if (!res.pending) root.append(allQueries(res));
}
