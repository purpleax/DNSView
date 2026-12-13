async function renderLog() {
  const root = $("log");
  let entries;
  try {
    entries = (await apiJSON("/api/log")).entries;
  } catch (e) {
    showBanner(e.message);
    return;
  }
  root.replaceChildren();
  root.append(h("div", { class: "tools" },
    h("p", {}, "Recent engine requests, newest first. Includes DNS, web paths and external services. The log keeps up to 1,000 entries in memory. ", entries.length, " shown."),
    h("button", { class: "mini", type: "button", onclick: renderLog }, "Refresh")));
  if (!entries.length) {
    root.append(h("p", { class: "empty" }, "Nothing has been sent yet."));
    return;
  }
  const tbody = h("tbody", {});
  for (const e of entries.slice().reverse()) {
    tbody.append(h("tr", {}, h("td", {}, new Date(e.time).toLocaleTimeString([], { hour12: false }) + "." + String(new Date(e.time).getMilliseconds()).padStart(3, "0")),
      h("td", {}, e.destination), h("td", {}, VIA[e.transport] || e.transport), h("td", { class: "data" }, e.question)));
  }
  root.append(h("div", { class: "query" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Time"), h("th", {}, "Destination"), h("th", {}, "Transport"), h("th", {}, "Question"))), tbody)));
}
