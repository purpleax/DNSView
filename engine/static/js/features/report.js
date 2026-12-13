function renderReport() {
  const root = $("report");
  root.replaceChildren();
  const parts = state.reportParts;
  const tick = (key, text) => {
    const box = h("input", { type: "checkbox", onchange: () => { parts[key] = box.checked; } });
    box.checked = parts[key];
    return h("div", { class: "formrow tight" }, h("label", {}, box, text));
  };
  const choices = h("details", { class: "set reportparts" }, h("summary", {}, "Choose which outside services to contact"),
    tick("subdomains", "Its subdomains. This sends the domain to crt.sh, a third party."),
    tick("registration", "Its registrar and expiry date. This contacts IANA and registry services."),
    tick("owner", "The networks its hosts are in. This uses DNS to send address information to Team Cymru."),
    tick("web", WEBSITE_DISCLOSURE),
    h("p", { class: "hint" }, "Every box is ticked to begin with. Untick one to leave that part out and send nothing there. A complete report can take a minute."));
  choices.open = !Object.values(parts).every(Boolean);
  root.append(choices, reportComparison());
  const res = state.report;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a domain, such as example.com, and press Run for a complete report on it."));
    return;
  }
  if (res.pending) { root.append(summaryLine(res)); return; }
  const head = res.findings.find(f => f.evidence && f.evidence.overview);
  if (!head) {
    // A report saved by an older version: show it as a plain list.
    root.append(summaryLine(res));
    renderFindings(res.findings, root, ["rows", "requests", "samples", "vendors"]);
    return;
  }
  const o = head.evidence.overview;
  const body = res.findings.filter(f => f !== head);
  const sec = f => (f.evidence && f.evidence.section) || "Other";
  const plain = f => f.plain || f.title;
  // A tile has room for one sentence of each finding.
  const brief = f => { const t = plain(f), end = t.search(/[.:] /); return end > 0 ? t.slice(0, end) + "." : t; };
  // Evidence is numbered in the order it is listed at the end.
  const order = [], groups = [];
  for (const name of ["Security", ...REPORT_AREAS.flatMap(a => a.sections), "About this report", "Other"]) {
    const list = body.filter(f => sec(f) === name || (name === "Other" && !order.includes(f)));
    if (list.length) { groups.push({ name, list }); order.push(...list); }
  }
  const num = f => order.indexOf(f) + 1;
  const boxes = new Map();
  const link = f => h("button", { class: "link evlink", type: "button", onclick: () => {
    const d = boxes.get(f);
    if (d) { d.open = true; d.scrollIntoView({ behavior: "smooth", block: "center" }); }
  } }, "Evidence " + num(f));
  const dot = f => h("span", { class: "sdot " + (SEV_DOT[f.severity] || "idle") });
  const line = f => h("div", { class: "rline" }, dot(f), h("div", { class: "rtext" }, plain(f)), link(f));

  // In short.
  root.append(h("div", { class: "rcard rsum" }, reportRing(o), h("div", {},
    h("div", { class: "rtitle" }, o.urgent ? "Needs attention now" : o.look ? "Mostly healthy" : "Healthy"),
    findingText(head),
    h("p", { class: "tally" },
      o.urgent ? h("span", { class: "pill bad" }, o.urgent + " urgent") : null,
      o.look ? h("span", { class: "pill warn" }, o.look + " to look at") : null,
      h("span", { class: "pill ok" }, o.fine + " fine"),
      o.noted ? h("span", { class: "pill idle" }, o.noted + " noted") : null,
      o.complete ? null : h("span", { class: "pill idle" }, "Not a complete check")),
    h("p", { class: "note0" }, fmtTime(res.started) + " · " + res.queries.length + " questions asked · " + (res.duration_ms / 1000).toFixed(0) + " seconds"))));
  const fact = (label, value, cls, extra) => h("div", { class: "rfact" }, h("div", { class: "note0" }, label), h("div", { class: "rbig " + (cls || "") }, value || "Not identified"), extra || null);
  // Every other CDN and host seen, at the domain itself or on its subdomains.
  const others = kind => (o.also || []).filter(g => (g.kind === "cdn") === (kind === "cdn")).map(g => g.service + (g.names ? " (" + g.names + ")" : ""));
  const alsoNote = [others("cdn").length ? h("div", { class: "note0 ralso" }, "Other CDNs in use: " + others("cdn").join(", ")) : null,
    others("host").length ? h("div", { class: "note0 ralso" }, "Also hosted at: " + others("host").join(", ")) : null].filter(Boolean);
  root.append(h("div", { class: "rgrid rfacts" },
    fact(o.website && o.website_kind !== "cdn" ? "Website hosted at" : "Website delivered by", o.website, "", alsoNote.length ? h("div", {}, alsoNote) : null),
    fact("Email handled by", (o.email || []).join(", ")),
    fact("DNS run by", (o.dns || []).join(", ")),
    fact("Registered until", o.expires || (parts.registration ? "Not given" : "Not checked"), o.days_left >= 0 && o.days_left <= 30 ? "bad" : "")));

  // Every vendor found, by what it does, with none left out.
  if ((o.vendors || []).length) {
    root.append(h("h2", {}, "Every vendor found"));
    root.append(h("div", { class: "rcard" }, o.vendors.map(g => h("div", { class: "rline" },
      h("div", { class: "rrole" }, g.role), h("div", { class: "rtext" }, g.names.map(nm => h("span", { class: "pill idle vendor" }, nm)))))));
  }

  // What needs attention.
  const problems = body.filter(f => f.severity === "error" || f.severity === "warn").sort((x, y) => SEV_RANK[x.severity] - SEV_RANK[y.severity]);
  root.append(h("h2", {}, "Needs attention"));
  root.append(problems.length ? h("div", { class: "rcard" }, problems.map(line)) : h("p", { class: "note" }, "Nothing found needs attention."));

  // Security.
  const security = body.filter(f => f.evidence && f.evidence.security);
  if (security.length) {
    root.append(h("h2", {}, "Security"));
    root.append(securityCard(security, link));
    root.append(h("p", { class: "note0" }, "Only tools that show themselves from outside are listed. A tool not shown here may still be in use."));
  }

  // The whole picture: one tile per area, then everything checked.
  const live = (body.map(f => f.evidence && f.evidence.rows).find(Boolean) || []).filter(r => r.state === "resolves");
  const vendors = body.map(f => f.evidence && f.evidence.vendors).find(Boolean) || [];
  const headline = {
    "Website": o.website || "Not identified", "Email": (o.email || []).join(", ") || "Not identified", "DNS": (o.dns || []).join(", ") || "Not identified",
    "Subdomains": live.length + " live", "Services in use": new Set((o.vendors || []).flatMap(g => g.names)).size + " vendors", "Registration": o.registrar || "Registrar not given",
  };
  const areas = REPORT_AREAS.map(a => ({ ...a, list: body.filter(f => a.sections.includes(sec(f))).sort((x, y) => SEV_RANK[x.severity] - SEV_RANK[y.severity]) })).filter(a => a.list.length);
  root.append(h("h2", {}, "The whole picture"));
  root.append(h("div", { class: "rgrid" }, areas.map(a => {
    const worst = a.list[0].severity, bad = a.list.filter(f => f.severity === "error" || f.severity === "warn").length;
    return h("div", { class: "rcard rtile" },
      h("div", { class: "rhead" }, h("span", { class: "sdot big " + (SEV_DOT[worst === "info" ? "ok" : worst]) }), h("span", { class: "note0" }, a.name)),
      h("div", { class: "rbig" }, headline[a.name]),
      a.list.slice(0, 3).map(f => h("div", { class: "rfactline" }, dot(f), h("span", {}, brief(f)))),
      h("div", { class: "note0 rcount" }, a.list.length + (a.list.length === 1 ? " check" : " checks") + (bad ? ", " + bad + " to look at" : ", none to look at")));
  })));
  root.append(h("h2", {}, "Everything that was checked"));
  for (const a of areas) {
    const d = h("details", { class: "rcard rall" }, h("summary", {}, a.name + " (" + a.list.length + ")"), a.list.map(line));
    if (a.name === "Subdomains" && live.length) {
      const tbody = h("tbody", {});
      for (const r of live) tbody.append(h("tr", {}, h("td", {}, r.name), h("td", { class: "plain" }, r.service ? h("b", {}, r.service) : (r.network || "–")),
        h("td", { class: "data" }, (r.alias || []).length ? h("span", { class: "rec note0" }, "alias of " + r.alias.join(" → ")) : null, (r.addresses || []).map(x => h("span", { class: "rec" }, x)))));
      d.append(tableBox(["Live name", "Hosted by", "Points to"], tbody));
    }
    root.append(d);
  }
  const about = body.filter(f => sec(f) === "About this report");
  if (about.length) root.append(h("div", { class: "rcard" }, about.map(line)));

  // Evidence, at the end.
  root.append(h("h2", {}, "Evidence"));
  root.append(h("p", { class: "note" }, "Every statement above in technical terms, with each question asked, who answered and the answer in full."));
  for (const g of groups) {
    root.append(h("h3", { class: "rsub" }, g.name));
    const card = h("div", { class: "rcard revi" });
    for (const f of g.list) {
      const inner = h("div", {});
      renderFindings([f], inner, ["rows", "requests", "section", "samples", "vendors", "about", "security", "hops"]);
      const d = h("details", {}, h("summary", {}, dot(f), num(f) + " · " + f.title), inner);
      boxes.set(f, d);
      card.append(d);
    }
    root.append(card);
  }
  const sent = thirdParty(res);
  if (sent) root.append(sent);
  if (res.queries.length) root.append(allQueries(res));
}
