function renderHealth() {
  const root = $("health");
  root.replaceChildren();
  const res = state.health;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter a name and press Run to check its zone: nameservers, SOA values, and records that are known to cause trouble."));
    return;
  }
  root.append(summaryLine(res));
  if (res.pending) return;
  renderFindings(res.findings, root);
  const over = (res.findings.find(f => f.evidence && f.evidence.servers) || {}).evidence;
  if (over) {
    const mark = v => h("span", { class: "pill " + (v === "ok" ? "ok" : v === "failed" ? "bad" : "idle") }, v === "ok" ? "Answers" : v === "failed" ? "No answer" : "Not tested");
    const tbody = h("tbody", {});
    for (const r of over.servers) {
      tbody.append(h("tr", { class: r.udp !== "ok" || r.tcp === "failed" ? "failed" : "" },
        h("td", { class: "plain" }, r.nameserver), h("td", {}, r.server || "–"), h("td", {}, mark(r.udp)), h("td", {}, mark(r.tcp)),
        h("td", {}, r.serial || "–"), h("td", { class: "nowrap" }, r.rtt_ms !== undefined ? r.rtt_ms + " ms" : "–"), h("td", { class: "data" }, r.why || "")));
    }
    root.append(h("h2", {}, "Nameservers of " + over.zone), tableBox(["Nameserver", "Server", "UDP", "TCP", "SOA serial", "Time", "Detail"], tbody));
  }
  root.append(allQueries(res));
}
