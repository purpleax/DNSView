function rrLine(r) { return [r.name, r.ttl, r.class, r.type, r.data].join("\t"); }

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const old = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = old; }, 1200);
  } catch (e) {
    showBanner("Could not copy to the clipboard.");
  }
}

function recordRows(title, records, tbody) {
  if (!records.length) return;
  if (title) tbody.append(h("tr", { class: "section" }, h("td", { colspan: 5 }, title)));
  for (const r of records) {
    const raw = h("tr", { class: "rawrow hidden" }, h("td", { colspan: 5 }, rrLine(r)));
    const toggle = h("button", { class: "mini", type: "button", "aria-expanded": "false", onclick: () => {
      const open = raw.classList.toggle("hidden") === false;
      toggle.textContent = open ? "Hide raw" : "Show raw";
      toggle.setAttribute("aria-expanded", String(open));
    } }, "Show raw");
    const copy = h("button", { class: "mini", type: "button", onclick: () => copyText(r.data, copy) }, "Copy");
    tbody.append(h("tr", {},
      h("td", {}, r.name), h("td", {}, r.ttl), h("td", {}, r.type), h("td", { class: "data" }, r.data),
      h("td", { class: "act" }, copy, toggle)), raw);
  }
}

function renderQuery(q) {
  const st = status(q);
  const box = h("div", { class: "query" });
  const copyAll = h("button", { class: "mini", type: "button", onclick: () => copyText(q.raw || q.error, copyAll) }, "Copy raw");
  box.append(h("div", { class: "head" }, h("h3", {}, q.question), q.resolver ? h("span", { class: "note0" }, "asked of " + q.resolver) : null, h("span", { class: "pill " + st.cls }, st.text), q.raw ? copyAll : null));
  if (q.error) {
    box.append(h("p", { class: "msg err" }, q.error));
    return box;
  }
  const minTTL = q.answers.length ? Math.min(...q.answers.map(r => r.ttl)) + " s" : "none";
  const fact = (k, v) => h("div", {}, h("dt", {}, k), h("dd", {}, v));
  box.append(h("dl", { class: "facts" },
    fact("Status", q.rcode), fact("Flags", q.flags.join(" ") || "none"), fact("Lowest TTL", minTTL),
    fact("Time", q.rtt_ms + " ms"), fact("Server", q.server + (q.server_name ? " as " + q.server_name : "")), fact("Transport", VIA[q.transport] || q.transport),
    fact("Size", q.size + " bytes"),
    fact("Truncated", q.truncated ? "yes over UDP; answer shown is the TCP retry" : "no")));
  if (state.view === "raw") {
    box.append(h("pre", { class: "raw" }, q.raw));
    return box;
  }
  if (!q.answers.length) box.append(h("p", { class: "msg" }, emptyReason(q)));
  if (q.answers.length || q.authority.length || q.additional.length) {
    const tbody = h("tbody", {});
    recordRows(q.answers.length && (q.authority.length || q.additional.length) ? "Answer" : "", q.answers, tbody);
    recordRows("Authority", q.authority, tbody);
    recordRows("Additional", q.additional, tbody);
    box.append(h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "TTL"), h("th", {}, "Type"), h("th", {}, "Data"), h("th", {}, ""))), tbody));
  }
  return box;
}
