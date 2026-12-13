const DRIFT_STATE = { match: ["ok", "Match"], differs: ["warn", "Differs"], missing: ["warn", "Missing"], uncertain: ["idle", "May differ"], unchecked: ["bad", "No answer"], skipped: ["idle", "Not compared"] };

function compareZone(zone) {
  if (state.running) return;
  runFeature("provider", "/api/provider", { zone }, zone);
}

function renderProvider() {
  const root = $("provider");
  root.replaceChildren();
  const info = { provider: "your provider", ...state.providerInfo };
  if (!info.configured && !state.provider) {
    root.append(h("p", { class: "empty" }, "No provider key is set. Add a Porkbun API key in the app's settings to use this tab."));
    return;
  }
  const res = state.provider;
  if (res && !res.pending && res.findings.some(f => f.evidence && f.evidence.zones)) state.providerZones = res;
  const zonesRes = state.providerZones;
  if (!res && !zonesRes) {
    root.append(h("p", { class: "empty" }, "Press Run to list the domains in your " + info.provider + " account. dnsview only reads from " + info.provider + "; it cannot change anything there."));
    return;
  }
  if (res) root.append(summaryLine(res));
  const zones = zonesRes ? (zonesRes.findings.find(f => f.evidence && f.evidence.zones) || { evidence: {} }).evidence.zones || [] : [];
  const zoneTable = () => {
    if (!zones.length) return;
    const tbody = h("tbody", {});
    for (const z of zones) {
      tbody.append(h("tr", {},
        h("td", {}, z.name), h("td", { class: "plain" }, z.status || "–"), h("td", { class: "plain nowrap" }, fmtDay(z.expires)),
        h("td", { class: "plain" }, z.auto_renew ? "On" : "Off"),
        h("td", { class: "plain" }, z.api_access ? "On" : h("span", { class: "pill idle" }, "Off")),
        h("td", { class: "act" }, h("button", { class: "mini", type: "button", disabled: state.running, onclick: () => compareZone(z.name) }, "Compare records"))));
    }
    root.append(h("h2", {}, "Domains at " + info.provider), tableBox(["Domain", "Status", "Expires", "Auto-renew", "API access", ""], tbody));
  };
  if (!res || res.pending) { zoneTable(); return; }
  const head = (res.findings[0] || {}).evidence || {};
  renderFindings(res.findings, root, ["rows", "zones", "requests"]);
  if ((head.rows || []).length) {
    const tbody = h("tbody", {});
    for (const r of head.rows) {
      const st = DRIFT_STATE[r.state] || ["idle", r.state];
      const bad = r.state === "differs" || r.state === "missing";
      tbody.append(h("tr", { class: bad ? "differs" : "" },
        h("td", {}, r.name), h("td", {}, r.type), h("td", { class: "plain" }, h("span", { class: "pill " + st[0] }, st[1])),
        h("td", { class: "data" }, r.provider.map(v => h("span", { class: "rec" }, v)), h("span", { class: "rec note0" }, "TTL " + r.provider_ttl + "s")),
        h("td", { class: "data" }, r.live.length ? r.live.map(v => h("span", { class: "rec" + (bad ? " diff" : "") }, v)) : h("span", { class: "note0" }, r.note || (r.state === "missing" ? "No such record" : "–")),
          r.live.length && r.live_ttl ? h("span", { class: "rec note0" + (r.ttl_differs ? " diff" : "") }, "TTL " + r.live_ttl + "s") : null,
          (r.differing || []).length && r.differing.length < (head.servers || []).length ? h("span", { class: "rec note0" }, "at " + r.differing.join(", ")) : null)));
    }
    root.append(h("h2", {}, "Records of " + head.zone), tableBox(["Name", "Type", "Result", "At " + info.provider, "Live answer"], tbody));
  }
  zoneTable();
  const sent = thirdParty(res);
  if (sent) root.append(sent);
  if (res.queries.length) root.append(allQueries(res));
}
