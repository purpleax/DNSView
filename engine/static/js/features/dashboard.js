const dashboard = { name: "", domains: [], data: null, request: 0, error: "" };
const DASHBOARD_SECTIONS = [
  ["dns", "DNS", "lookup", "Single lookup", 24],
  ["email", "Email", "email", "Email", 24],
  ["certificate", "Certificate", "web", "Web check", 168],
  ["registration", "Registration", "registration", "Registration", 168],
  ["providers", "Providers", "vendors", "Vendors", 24],
  ["snapshot", "Recent changes", "snapshot", "Before and after", 24],
];

// Both reads stay on the loopback API. Only Run in a tool starts a check.
async function loadDashboard(selected) {
  const request = ++dashboard.request;
  dashboard.error = "";
  dashboard.data = null;
  if (selected) dashboard.name = selected;
  renderDashboard();
  try {
    if (!selected) {
      const { domains } = await apiJSON("/api/domains");
      if (request !== dashboard.request || state.tab !== "dashboard") return;
      dashboard.domains = domains;
      if (!domains.some(d => d.name === dashboard.name)) {
        dashboard.name = domains.find(d => d.name === $("name").value.trim().toLowerCase().replace(/\.$/, ""))?.name || domains[0]?.name || "";
      }
    }
    const data = dashboard.name ? await apiJSON("/api/dashboard?name=" + encodeURIComponent(dashboard.name)) : {};
    if (request === dashboard.request) dashboard.data = data;
  } catch (e) {
    if (request === dashboard.request) dashboard.error = e.message;
  }
  if (request === dashboard.request && state.tab === "dashboard") renderDashboard();
}

function openDashboardTool(tool) {
  $("name").value = dashboard.name;
  if (state[tool]?.target !== dashboard.name) state[tool] = null;
  switchTab(tool);
  $("name").focus();
}

function dashboardStatus(item, hours) {
  if (!item) return h("span", { class: "pill idle" }, "Missing");
  const time = Date.parse(item.started);
  const unknown = !Number.isFinite(time) || item.started.startsWith("0001-") || time > Date.now();
  const stale = !unknown && Date.now() - time >= hours * 3600000;
  const incomplete = item.incomplete || unknown;
  return [
    incomplete && h("span", { class: "pill warn" }, "Incomplete"),
    stale && h("span", { class: "pill warn" }, "Stale"),
    !incomplete && !stale && h("span", { class: "pill ok" }, "Recent")
  ];
}

function dashboardCard([key, title, tool, label, hours]) {
  const item = dashboard.data.sections[key];
  const watch = key === "snapshot" && dashboard.data.watch;
  const link = (text, onclick) => h("button", { class: "link", disabled: state.running, onclick }, text);
  const card = h("article", { class: "dashboardCard", "data-section": key });
  const newest = watch && (!item || Date.parse(watch.at) > Date.parse(item.started));
  const main = newest ? { started: watch.at, headline: watch.type + " changed" } : item;
  card.append(h("div", { class: "dashboardTop" }, h("strong", {}, title), dashboardStatus(main, hours)),
    h("h3", { class: main?.severity === "error" ? "dashboardProblem" : "" }, main?.headline || "No saved results"));
  if (main?.detail) card.append(h("div", { class: "dashboardDetail" }, main.detail));
  if (!main) card.append(h("div", {}, "Open " + label + " to get started."));
  if (watch) {
    const details = h("details", { class: "dashboardMeta" },
      h("summary", {}, "Watch · " + fmtTime(watch.at), !newest && [" ", dashboardStatus({ started: watch.at }, hours)]),
      h("div", {}, watch.type + " · " + profileName(watch.source)),
      h("div", {}, "Before ", answerCell(watch.before_status, watch.before)),
      h("div", {}, "After ", answerCell(watch.after_status, watch.after)));
    card.append(details);
  }
  if (item) {
    card.append(h("div", { class: "dashboardMeta" },
      newest && h("div", {}, item.headline, " ", item.detail, " ", dashboardStatus(item, hours)),
      FEATURE_NAMES[item.feature], " · ", fmtTime(item.started)));
  }
  card.append(h("div", { class: "dashboardActions" },
    item ? link(watch ? "Snapshot evidence" : "View evidence", () => openHistory(item.id)) : h("span"),
    link("Open " + label + " →", () => openDashboardTool(tool))));
  return card;
}

function renderDashboard() {
  const { domains, name, data, error } = dashboard;
  const header = $("dashboardHeader"), root = $("dashboard");
  header.replaceChildren(h("strong", {}, "Dashboard"));
  if (domains.length) header.append(h("select", { id: "dashboardPicker", "aria-label": "Saved domain",
    onchange: e => loadDashboard(e.target.value) },
    domains.map(d => h("option", { value: d.name, selected: d.name === name }, (d.favourite ? "★ " : "") + d.name))));
  if (name && domains.length) header.append(h("button", { class: "secondary", onclick: () => {
    infrastructure.name = name;
    switchTab("infrastructure");
  } }, "Infrastructure →"));
  if (error) return root.replaceChildren(h("p", { role: "alert" }, error, " ",
    h("button", { class: "secondary", onclick: () => loadDashboard() }, "Retry")));
  if (!data) return root.replaceChildren(h("p", { class: "empty" }, "Loading saved results…"));
  if (!name) return root.replaceChildren(h("p", { class: "empty" }, "Save a domain to view its dashboard. ",
    h("button", { class: "link", onclick: () => switchTab("domains") }, "Open Saved domains")));
  root.replaceChildren(h("div", {}, "Saved results on this Mac. Open a tool and press ", h("strong", {}, "Run"), " to check again."),
    h("div", { class: "dashboardGrid" }, DASHBOARD_SECTIONS.map(dashboardCard)),
    h("p", { class: "hint" }, "Stale after 24 hours for DNS, email, providers and changes. Certificate and registration results stay recent for 7 days."));
}
