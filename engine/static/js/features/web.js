function ms0(v) { return v ? Math.round(v) + " ms" : "–"; }

function renderWeb() {
  const root = $("web");
  root.replaceChildren();
  const res = state.web;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a hostname or a web address, such as www.example.com, and press Run. dnsview will connect to that site."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  const head = res.findings[0], ev = (head && head.evidence) || {};
  const hero = h("div", { class: "hero " + ({ ok: "ok", warn: "warn", error: "bad" }[head.severity] || "") },
    h("div", { class: "big" }, h("span", { class: "what" }, head.title)), findingText(head));
  root.append(hero);
  if (ev.hops && ev.hops.length) {
    const tbody = h("tbody", {}, ev.hops.map((hop, i) => h("tr", { class: hop.error ? "failed" : "" },
      h("td", { class: "plain" }, String(i + 1)), h("td", {}, hop.url),
      h("td", { class: "plain" }, hop.error ? "No response: " + hop.error : hop.status_text + (hop.location ? " → " + hop.location : "")),
      h("td", {}, hop.addr || "–"), h("td", { class: "plain" }, hop.proto || "–"), h("td", { class: "plain" }, ms0(hop.first_byte_ms)))));
    root.append(h("h2", {}, ev.hops.length === 1 ? "The request" : "The requests"), tableBox(["", "Address", "Answer", "Connected to", "Protocol", "First byte"], tbody));
  }
  renderFindings(res.findings.slice(1), root, ["cert", "seen", "hops", "requests"]);
  const based = sourcesBox(ev.sources || []);
  if (based) { based.open = false; based.querySelector("summary").textContent = "Every header received (" + (ev.hops || []).length + ((ev.hops || []).length === 1 ? " response)" : " responses)"); root.append(based); }
}

function renderHosts() {
  const root = $("hosts");
  root.replaceChildren();
  const input = h("input", { type: "text", placeholder: "such as 203.0.113.10 or example.map.fastly.net", spellcheck: "false", autocapitalize: "off",
    oninput: () => { state.hostsNew = input.value; }, onkeydown: e => { if (e.key === "Enter") run(); } });
  input.value = state.hostsNew;
  root.append(h("div", { class: "set" }, h("div", { class: "formrow tight" }, h("label", {}, "New host"), input),
    h("p", { class: "hint" }, "The address or hostname of the new CDN or host. dnsview connects to it directly and asks for the site by name, as a visitor's browser will after the cutover.")));
  const res = state.hosts;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter the site's hostname or address above, the new host here, and press Run. dnsview will connect to both."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  const head = res.findings[0], ev = (head && head.evidence) || {};
  root.append(h("div", { class: "hero " + ({ ok: "ok", warn: "warn", error: "bad" }[head.severity] || "") },
    h("div", { class: "big" }, h("span", { class: "what" }, head.title)), findingText(head), sourcesBox(ev.sources || [])));
  const a = ev.current_side, b = ev.new_side;
  if (a && b) {
    const through = s => { const v = (s.seen || []).filter(x => x.kind === "cdn" || x.kind === "platform").map(x => x.name); return v.length ? v.join(", ") : "Not recognised"; };
    const cert = s => s.hop.cert ? "Until " + fmtDay(s.hop.cert.not_after) + (s.hop.cert_problem ? " · browsers would refuse it" : "") : "–";
    const row = (label, f) => h("tr", { class: f(a) === f(b) || label === "First byte (middle of 3)" || label === "Connected to" ? "" : "differs" }, h("th", {}, label), h("td", { class: "plain" }, f(a)), h("td", { class: "plain" }, f(b)));
    const tbody = h("tbody", {},
      row("Answer", s => s.hop.error ? "No response" : s.hop.status_text),
      row("Connected to", s => s.hop.addr || "–"),
      row("Answers through", through),
      row("Certificate", cert),
      row("Protocol", s => s.hop.proto || "–"),
      row("First byte (middle of 3)", s => ms0(s.median_ms)));
    root.append(tableBox(["", "Current host", "New host: " + ev["new"]], tbody));
  }
  renderFindings(res.findings.slice(1), root, ["cert", "header_diffs", "current_ms", "new_ms"]);
}
