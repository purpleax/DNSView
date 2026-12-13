// renderEvidenceChoice is the first thing in Settings: whether the evidence
// under each finding starts open.
function renderEvidenceChoice(root) {
  if (!state.settings) return;
  root.append(h("h2", {}, "Evidence"));
  const expand = h("input", { type: "checkbox", onchange: async () => {
    try {
      state.settings = await apiJSON("/api/settings", { method: "POST", body: JSON.stringify({ settings: { ...state.settings.settings, expand_evidence: expand.checked ? 1 : 0 } }) });
      showBanner("");
    } catch (e) {
      showBanner(e.message);
    }
    renderSettings();
  } });
  expand.checked = evidenceOpen();
  root.append(h("div", { class: "set" },
    h("label", {}, expand, " Show the evidence under each finding already open"),
    h("p", { class: "hint" }, "The evidence is the table \"What this is based on\": each question asked, who answered and the answer in full. With this off, every table starts closed and opens when clicked; off is the default. A table of more than 30 rows, and the full list of headers in Web check, always start closed. The change is saved at once.")));
}

function renderSettings() {
  const root = $("settings");
  root.replaceChildren();
  if (!state.draft) state.draft = JSON.parse(JSON.stringify(state.profiles));
  const draft = state.draft;
  renderEvidenceChoice(root);
  root.append(h("h2", {}, "Resolvers"));
  root.append(h("p", { class: "note" }, "Built-in resolvers cannot be removed. Give Home the address of your own resolver, such as your router. Saved changes are kept when dnsview is closed."));

  const transportSelect = (p) => {
    const sel = h("select", { "aria-label": "Transport for " + p.name, onchange: () => { p.transport = sel.value; } },
      Object.entries(VIA).map(([v, t]) => h("option", { value: v }, t)));
    sel.value = p.transport;
    return sel;
  };
  const textInput = (label, value, placeholder, set) => {
    const el = h("input", { type: "text", "aria-label": label, placeholder, spellcheck: "false", oninput: () => set(el.value) });
    el.value = value || "";
    return el;
  };
  const tbody = h("tbody", {});
  for (const p of draft) {
    const editable = !p.builtin || p.id === "home";
    const def = h("input", { type: "checkbox", "aria-label": "Include " + p.name + " in the default comparison", onchange: () => { p.default = def.checked; } });
    def.checked = p.default;
    let where = p.kind === "system" ? "This Mac's own resolver" : p.kind === "authoritative" ? "The zone's own nameservers, found for each name" : p.addresses.join(", ");
    tbody.append(h("tr", {},
      h("td", { class: "plain" }, p.builtin ? p.name : textInput("Name of this resolver", p.name, "Name", v => { p.name = v; }), p.operator ? h("span", { class: "pill idle" }, "Public: " + p.operator) : null),
      h("td", { class: "plain" }, editable ? transportSelect(p) : (p.kind === "server" ? VIA[p.transport] : "UDP")),
      h("td", {}, editable ? textInput("Addresses for " + p.name, p.addresses.join(", "), "192.168.1.1", v => { p.addresses = v.split(",").map(x => x.trim()).filter(Boolean); }) : where),
      h("td", {}, editable ? textInput("Certificate name for " + p.name, p.server_name, "optional", v => { p.server_name = v.trim(); }) : (p.server_name || "–")),
      h("td", {}, def),
      h("td", { class: "act" }, p.builtin ? null : h("button", { class: "mini", type: "button", onclick: () => { state.draft = draft.filter(x => x !== p); renderSettings(); } }, "Remove"))));
  }
  root.append(h("div", { class: "query" },
    h("table", {}, h("thead", {}, h("tr", {}, ["Name", "Via", "Addresses", "Certificate name", "In default comparison", ""].map(t => h("th", {}, t)))), tbody),
    h("div", { class: "formrow" },
      h("button", { class: "secondary", type: "button", onclick: () => { draft.push({ id: "", name: "", kind: "server", transport: "udp", addresses: [], builtin: false, default: false }); renderSettings(); } }, "Add resolver"),
      h("span", { class: "spacer" }),
      state.saved ? h("span", { class: "saved", role: "status" }, "Saved") : null,
      h("button", { class: "primary", type: "button", onclick: saveProfiles }, "Save changes"))));
  root.append(h("p", { class: "note" }, "A resolver left without a name is named after its first address. Addresses can be IPs or hostnames, with an optional port. The certificate name is only needed for an encrypted transport reached by IP address."));
  renderLimits(root);
}
