const infrastructure = { domains: [], name: "", run: "", view: "Diagram", request: 0, data: null };

async function loadInfrastructure(name, run = "") {
  const s = infrastructure;
  const request = ++s.request;
  if (name) s.name = name;
  Object.assign(s, { data: null, error: "", run, selected: null, search: "", all: false });
  renderInfrastructure();
  try {
    if (!name) {
      const { domains } = await apiJSON("/api/domains");
      if (request !== s.request || state.tab !== "infrastructure") return;
      s.domains = domains;
      if (!domains.some(d => d.name === s.name)) s.name = domains[0]?.name || "";
    }
    const q = new URLSearchParams({ name: s.name });
    if (run) q.set("id", run);
    const data = s.name ? await apiJSON("/api/infrastructure?" + q) : {};
    if (request !== s.request) return;
    s.data = data;
    if (s.name) {
      s.sources = new Map(data.runs.map(r => [r.id, r]));
      s.out = new Map();
      data.links.forEach((edge, index) => {
        edge.index = index;
        if (!s.out.has(edge.from)) s.out.set(edge.from, []);
        s.out.get(edge.from).push(edge);
      });
      s.children = Object.keys(data.roots).filter(v => v !== s.name).sort();
      // A single subdomain run has no parent records to display.
      if (run && !s.out.has(s.name) && s.children.length) {
        const target = s.sources.get(Number(run)).target;
        if (target !== s.name) s.search = target;
      }
    }
  } catch (e) {
    if (request === s.request) s.error = e.message;
  }
  if (request === s.request && state.tab === "infrastructure") renderInfrastructure();
}

function renderInfrastructure() {
  const s = infrastructure, root = $("infrastructure"), head = $("infraHeader");
  head.replaceChildren(h("strong", {}, "Infrastructure"));
  if (s.domains.length) head.append(h("select", { id: "infraPicker", "aria-label": "Saved domain",
    onchange: e => loadInfrastructure(e.target.value) }, s.domains.map(d =>
      h("option", { value: d.name, selected: d.name === s.name }, (d.favourite ? "★ " : "") + d.name))));
  if (s.error) return root.replaceChildren(h("p", { role: "alert" }, s.error, " ",
    h("button", { class: "secondary", onclick: () => loadInfrastructure() }, "Reload")));
  if (!s.data) return root.replaceChildren(h("p", { class: "empty" }, "Reading saved evidence…"));
  if (!s.name) return root.replaceChildren(h("p", { class: "empty" }, "Save a domain to see its infrastructure. ",
    h("button", { class: "link", onclick: () => switchTab("domains") }, "Open Saved domains")));
  head.append(h("select", { id: "infraRun", "aria-label": "Evidence source", onchange: e => loadInfrastructure(s.name, e.target.value) },
    h("option", { value: "" }, "Combined evidence"), s.data.runs.map(r => h("option", { value: r.id, selected: String(r.id) === s.run },
      FEATURE_NAMES[r.feature] + " · " + r.target + " · " + fmtTime(r.started) + " (#" + r.id + ")"))));
  if (!s.data.runs.length) return root.replaceChildren(h("p", { class: "empty" }, "No saved DNS evidence for " + s.name + ". Run a lookup or Discovery report first."));
  const search = h("input", { type: "text", id: "infraSearch", value: s.search, placeholder: "Search " + s.children.length + " subdomains",
    "aria-label": "Search subdomains", oninput: () => { s.search = search.value; s.all = false; update(); } });
  const show = h("button", { class: "secondary", onclick: () => {
    s.all = !s.all && !s.search;
    search.value = s.search = "";
    update();
  } });
  function update() {
    show.textContent = s.all || s.search ? "Main domain" : "Show all";
    drawInfrastructure();
  }
  root.replaceChildren(h("div", { class: "formrow tight" },
    h("div", { class: "infraSwitch" }, ["Diagram","Paths"].map(v => h("button", { "aria-pressed": String(v === s.view),
      onclick: () => { s.view = v; renderInfrastructure(); } }, v))),
    s.children.length > 0 && [search, show]),
    h("div", { class: "infraLegend" }, h("span", {}, "→ Observed DNS records"), h("span", { class: "infraProvider" }, "◇ Inferred provider"),
      h("span", { class: "infraGap" }, "○ Incomplete path"), h("span", {}, s.run ? "One saved run" : "Latest saved evidence per record type")),
    h("div", { id: "infraMap" }), h("div", { id: "infraEvidence", "aria-live": "polite" }));
  update();
}

function infraLabel(e) { return e.type + (e.priority == null ? "" : " " + e.priority); }
function infraTarget(e) { return e.issue || (e.to === "." ? "No mail accepted" : e.to); }
function infraTerminal(e) { return !!e.issue || e.to === "." || e.type === "A" || e.type === "AAAA"; }

// Each branch has its own ancestry. Two routes ending at the same address
// are shared dependencies, whereas returning to an ancestor closes a loop.
function infrastructurePaths(roots) {
  const paths = [], s = infrastructure;
  const limit = 2000;
  function walk(root, host, edges, ancestors) {
    if (paths.length >= limit) return;
    const next = (s.out.get(host) || []).filter(e => !edges.length || ["CNAME","A","AAAA"].includes(e.type));
    const end = (list, gap = "") => paths.push({ root, edges: list, gap });
    if (!next.length) return end(edges, edges.length ? "No saved address" : "No saved records");
    if (edges.length >= 32) return end(edges, "Path limit reached");
    for (const e of next) {
      if (paths.length >= limit) break;
      const list = [...edges, e];
      if (infraTerminal(e)) end(list, e.issue || "");
      else if (ancestors.includes(e.to)) end(list, "Loop");
      else walk(root, e.to, list, [...ancestors, e.to]);
    }
  }
  for (const root of roots) walk(root, root, [], [root]);
  return { paths, limited: paths.length >= limit };
}

function drawInfrastructure() {
  const s = infrastructure, map = $("infraMap");
  const q = s.search.toLowerCase().trim();
  const roots = q ? s.children.filter(n => n.includes(q)) : s.all ? [s.name, ...s.children] : [s.name];
  const { paths, limited } = infrastructurePaths(roots);
  map.replaceChildren();
  $("infraEvidence").replaceChildren();
  if (!paths.length) return map.append(h("p", { class: "empty" }, "No matching subdomains."));
  const edges = [...new Set(paths.flatMap(p => p.edges))];
  const incoming = new Map();
  for (const e of edges) if (e.to && e.to !== ".") incoming.set(e.to, (incoming.get(e.to) || 0) + 1);
  if (s.view === "Diagram") map.append(infraDiagram(paths, incoming));
  else map.append(infraRows(paths, incoming));
  if (limited) map.append(h("p", { class: "infraGap" }, "Showing up to 2,000 paths. Narrow the subdomain search to see more."));
  const selected = edges.find(e => e.index === s.selected) || edges[0];
  if (selected) selectDependency(selected);
  else {
    const id = s.data.roots[roots[0]] || Number(s.run);
    if (id) $("infraEvidence").append(infraOpen(id));
  }
}

function infraOpen(id) {
  return h("button", { class: "secondary", disabled: state.running, onclick: () => openHistory(id) }, "View evidence");
}

function selectDependency(e) {
  infrastructure.selected = e.index;
  for (const el of $("infraMap").querySelectorAll("[data-edge]")) el.setAttribute("aria-pressed", String(el.dataset.edge === String(e.index)));
  const r = infrastructure.sources.get(e.run);
  $("infraEvidence").replaceChildren(h("div", {},
    h("strong", {}, e.from + " → " + infraTarget(e)),
    h("div", { class: "note" }, (e.issue ? "Incomplete " : "Observed ") + infraLabel(e) + " · " + FEATURE_NAMES[r.feature] + " · " + fmtTime(r.started)),
    e.provider && h("div", { class: "infraProvider" }, "◇ " + e.provider + " inferred from the target hostname")),
    infraOpen(e.run));
}

function infraRows(paths, incoming) {
  const groups = new Map();
  for (const {root, edges, gap} of paths) {
    const kind = ({ NS: "Nameservers", MX: "Mail routes" })[edges[0]?.type] || "Addresses and aliases";
    if (!groups.has(kind)) groups.set(kind, h("div", {}, h("h3", {}, kind)));
    groups.get(kind).append(h("div", { class: "infraRow" }, h("strong", {}, root),
      edges.map(e => h("button", { "data-edge": e.index, onclick: () => selectDependency(e) },
        h("span", { class: "note" }, infraLabel(e) + " → "), infraTarget(e),
        e.provider && h("small", { class: "infraProvider" }, "◇ " + e.provider + " · inferred"),
        incoming.get(e.to) > 1 && h("small", {}, "Shared target"))),
      gap && gap !== edges.at(-1)?.issue && h("span", { class: "infraGap" }, "○ " + gap)));
  }
  return h("div", { class: "infraRows" }, [...groups.values()]);
}

// Give each hostname or address a single box. Position shared targets at
// their deepest occurrence so shorter branches can converge on that box.
function infraDiagram(paths, incoming) {
  const nodes = new Map(), links = new Map();
  function node(key, label, depth) {
    if (!nodes.has(key)) nodes.set(key, { label, depth, info: new Set() });
    const n = nodes.get(key);
    n.depth = Math.max(n.depth, depth);
    return n;
  }
  for (const { root, edges, gap } of paths) {
    let from = node(root, root, 0);
    from.info.add(root === infrastructure.name ? "Saved domain" : "Subdomain");
    edges.forEach((e, i) => {
      const loop = gap === "Loop" && i === edges.length - 1;
      const key = e.issue || e.to === "." ? e : e.to;
      const to = node(key, infraTarget(e), loop ? 0 : i + 1);
      if (e.provider) to.info.add("◇ " + e.provider + " · inferred");
      if (incoming.get(e.to) > 1) to.info.add("Shared target");
      if (loop) to.gap = "Loop";
      if (e.issue) to.gap = "Incomplete path";
      if (!links.has(e)) links.set(e, { from, to, loop });
      from = to;
    });
    if (gap && !edges.at(-1)?.issue) from.gap = gap;
  }
  const layers = [];
  for (const n of nodes.values()) (layers[n.depth] ??= []).push(n);
  const cols = layers.filter(Boolean);
  const width = 208, stride = 340, row = 92;
  const height = Math.max(260, Math.max(...cols.map(c => c.length)) * row + 24);
  const canvas = svg("svg", { width: (cols.length - 1) * stride + width + 54, height, "aria-label": "Infrastructure diagram" });
  cols.forEach((col,i) => col.forEach((n,j) => {
    n.x = 26 + i * stride;
    n.y = (height - col.length * row) / 2 + j * row + row / 2;
  }));
  // Keep labels selectable where multiple curves cross or run together.
  const occupied = new Map(), labels = [];
  for (const [e, {from, to, loop}] of links) {
    const back = to.x <= from.x;
    const x = from.x + (back ? 0 : width), y = from.y;
    const tx = to.x + (back ? width : 0), ty = to.y;
    const mx = (x + tx) / 2;
    const curve = back ? "M" + x + " " + y + " Q" + mx + " " + (Math.min(y, ty) - 108) + " " + tx + " " + ty :
      "M" + x + " " + y + " C" + mx + " " + y + " " + mx + " " + ty + " " + tx + " " + ty;
    const label = infraLabel(e) + (loop ? " ↩" : " →");
    let labelY = back ? (y + ty) / 4 + Math.min(y,ty) / 2 - 54 : (y + ty) / 2;
    const used = occupied.get(mx) || new Set();
    labelY = Math.max(14, Math.round(labelY));
    while (used.has(labelY)) labelY += 26;
    for (let y = labelY - 25; y <= labelY + 25; y++) used.add(y);
    occupied.set(mx, used);
    if (labelY + 14 > Number(canvas.getAttribute("height"))) canvas.setAttribute("height", labelY + 14);
    const line = svg("g", { class: "infraEdge", "data-edge": e.index, "aria-hidden": "true" },
      svg("path", { d: curve, class: "infraHit" }), svg("path", { d: curve, class: "infraLine" }));
    line.addEventListener("click", () => selectDependency(e));
    canvas.append(line);
    const group = svg("g", { class: "infraEdge", tabindex: 0, role: "button", "data-edge": e.index,
      "aria-label": e.from + " " + label + " " + infraTarget(e) },
      svg("g", { transform: "translate(" + mx + " " + labelY + ")" },
        svg("rect", { x: -43, y: -12, width: 86, height: 24, rx: 6 }),
        svg("text", { y: 4, "text-anchor": "middle" }, label)));
    group.addEventListener("click", () => selectDependency(e));
    group.addEventListener("keydown", ev => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); selectDependency(e); }
    });
    labels.push(group);
  }
  for (const label of labels) canvas.append(label);
  for (const n of nodes.values()) {
    const box = svg("foreignObject", { x: n.x, y: n.y - 50, width, height: 100 });
    box.append(h("div", { class: "infraBox" }, h("div", { title: n.label },
      h("strong", {}, n.label), [...n.info].map(v => h("small", { class: v.startsWith("◇") ? "infraProvider" : "" }, v)),
      n.gap && h("small", { class: "infraGap" }, "○ " + n.gap))));
    canvas.append(box);
  }
  return h("div", { class: "infraCanvas", tabindex: 0 }, canvas);
}
