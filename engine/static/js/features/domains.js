const domainList = { items: [], parents: {}, collapsed: new Set(), search: "", group: "", favourites: false, busy: false, error: "" };

async function saveCurrentDomain() {
  const input = $("name").value.trim();
  const tab = state.tab;
  const data = await refreshDomains(null, input);
  if (tab !== state.tab || input !== $("name").value.trim()) return;
  if (!data) return showBanner(domainList.error);
  const saved = data.domains.find(d => d.name === data.canonical);
  if (saved) domainDialog("edit", saved);
  else domainDialog("add");
}

async function refreshDomains(change, prefill = "") {
  if (domainList.busy) return;
  domainList.busy = true;
  $("saveDomain").disabled = true;
  domainList.error = "";
  if (state.tab === "domains") render();
  try {
    const opts = change ? { method: "POST", body: JSON.stringify(change) } : undefined;
    const query = prefill ? "?prefill=" + encodeURIComponent(prefill) : "";
    const data = await apiJSON("/api/domains" + query, opts);
    domainList.items = data.domains;
    domainList.parents = data.parents;
    if (change?.action === "add") domainList.collapsed.clear();
    if (change?.action === "add") {
      domainList.search = domainList.group = "";
      domainList.favourites = false;
    }
    if (!data.domains.some(d => d.group === domainList.group)) domainList.group = "";
    return data;
  } catch (e) {
    domainList.error = e.message;
    return false;
  } finally {
    domainList.busy = false;
    $("saveDomain").disabled = false;
    if (state.tab === "domains") render();
  }
}

// All depths of a saved family share one map. Keep the full bookmarks
// available for individual actions and per-host results.
function savedDomainRoots({ domains, parents }, selected) {
  const roots = domains.filter(d => !Object.hasOwn(parents, d.name));
  const root = Object.hasOwn(parents, selected) ? parents[selected] : selected;
  return { domains: roots, name: roots.some(d => d.name === root) ? root : roots[0]?.name || "" };
}

function domainGroups() {
  return [...new Set(domainList.items.map(d => d.group).filter(Boolean))].sort();
}

function renderDomains() {
  const search = h("input", { type: "text", placeholder: "Search names, tags and notes", "aria-label": "Search saved domains",
    value: domainList.search, oninput: () => { domainList.search = search.value; renderDomainRows(); } });
  const groups = h("select", { "aria-label": "Group", onchange: () => { domainList.group = groups.value; renderDomainRows(); } },
    h("option", { value: "" }, "All groups"), domainGroups().map(g => h("option", { selected: domainList.group === g, value: g }, g)));
  const favourites = h("input", { type: "checkbox", checked: domainList.favourites,
    onchange: () => { domainList.favourites = favourites.checked; renderDomainRows(); } });
  $("domains").replaceChildren(h("div", { class: "formrow tight" }, search, groups, h("label", {}, favourites, " Favourites only"),
    h("button", { class: "primary", disabled: domainList.busy, onclick: () => domainDialog("add") }, "Add domain")),
    domainList.error && h("p", { role: "alert" }, domainList.error, " ", h("button", { class: "secondary", onclick: () => refreshDomains() }, "Reload")),
    h("div", { id: "domainRows", "aria-live": "polite" }));
  renderDomainRows();
}

function renderDomainRows() {
  const { items, search, group, favourites, busy } = domainList;
  const matches = items.filter(d => (!group || d.group === group) && (!favourites || d.favourite) &&
    [d.name, d.group, ...d.tags, d.notes].some(v => v.toLowerCase().includes(search.trim().toLowerCase())));
  const rows = $("domainRows");
  if (busy || !matches.length) {
    rows.replaceChildren(h("p", { class: "empty" }, busy ? "Updating saved domains…" :
      items.length ? "No domains match these filters." : "Use Add domain to save a hostname here."));
    return;
  }
  const groups = new Map();
  const top = [];
  for (const d of matches) {
    const parent = Object.hasOwn(domainList.parents, d.name) ? domainList.parents[d.name] : null;
    if (!parent) { top.push(d); continue; }
    if (!groups.has(parent)) groups.set(parent, []);
    groups.get(parent).push(d);
  }
  const filtered = !!(search.trim() || group || favourites);
  function family(name, children) {
    const count = children.length;
    const details = h("details", { class: "domainFamily" },
      h("summary", {}, count + (count === 1 ? " subdomain of " : " subdomains of ") + name),
      children.map(domainRow));
    details.open = filtered || !domainList.collapsed.has(name);
    details.ontoggle = () => {
      if (filtered || !details.isConnected) return;
      if (details.open) domainList.collapsed.delete(name);
      else domainList.collapsed.add(name);
    };
    return details;
  }
  const content = [];
  for (const d of top) {
    content.push(domainRow(d));
    if (groups.has(d.name)) content.push(family(d.name, groups.get(d.name)));
    groups.delete(d.name);
  }
  // Keep matching children visible when the parent fails a filter.
  for (const [name, children] of groups) content.push(family(name, children));
  rows.replaceChildren(...content);
}

function domainRow(d) {
  return h("article", { class: "domainRow", "data-name": d.name },
    h("button", { class: "domainStar", "aria-pressed": String(d.favourite), "aria-label": "Favourite " + d.name,
      onclick: () => refreshDomains({ action: "edit", name: d.name, favourite: !d.favourite }) }, d.favourite ? "★" : "☆"),
    h("div", { class: "domainInfo" }, h("strong", {}, d.name), d.group && h("span", { class: "note" }, " · " + d.group),
      d.tags.map(t => h("span", { class: "pill" }, t)), d.notes && h("div", { class: "domainNotes" }, d.notes)),
    h("button", { class: "secondary", disabled: state.running, onclick: () => {
      $("name").value = d.name;
      if (state.overview?.target !== d.name) state.overview = null;
      switchTab("overview");
      $("name").focus();
    } }, "Use in Overview"),
    h("button", { class: "secondary", onclick: () => domainDialog("edit", d) }, "Edit"),
    h("button", { class: "secondary", onclick: () => domainDialog("remove", d) }, "Remove"));
}

function domainDialog(action, d = {}) {
  const adding = action === "add", removing = action === "remove";
  const dialog = h("dialog", { id: "domainDialog", "aria-labelledby": "domainTitle" });
  const name = h("input", { type: "text", required: true, readonly: !adding, id: "domainName", value: d.name || $("name").value.trim(), placeholder: "example.com" });
  const group = h("input", { type: "text", id: "domainGroup", list: "domainGroups", value: d.group || "" });
  const tags = h("input", { type: "text", id: "domainTags", value: (d.tags || []).join(", ") });
  const notes = h("textarea", { id: "domainNotes" }, d.notes || "");
  const favourite = h("input", { type: "checkbox", checked: d.favourite });
  const error = h("div", { role: "alert" });
  const save = h("button", { type: "submit", class: "primary" }, removing ? "Remove domain" : "Save");
  const cancel = h("button", { type: "button", class: "secondary", autofocus: removing, onclick: () => dialog.remove() }, "Cancel");
  const childCount = removing ? Object.values(domainList.parents).filter(name => name === d.name).length : 0;
  const whole = h("input", { type: "checkbox", id: "removeFamily", onchange: () => {
    save.textContent = whole.checked ? "Remove whole group" : "Remove domain";
  } });
  const form = h("form", {}, h("h2", { id: "domainTitle" }, removing ? "Remove " + d.name + "?" : adding ? "Add domain" : "Edit domain"),
    removing ? [
      h("p", {}, "This deletes the saved entry and its notes. History and watches are kept."),
      childCount > 0 && h("label", {}, whole, " Also remove " + childCount + (childCount === 1 ? " saved subdomain" : " saved subdomains") + " and their notes")
    ] : [
      adding && h("p", { class: "hint" }, "Saving a subdomain also saves its root domain if needed."),
      h("label", {}, "Hostname", name), h("label", {}, "Group", group),
      h("datalist", { id: "domainGroups" }, domainGroups().map(value => h("option", { value }))),
      h("label", {}, "Tags (comma-separated)", tags), h("label", {}, "Notes", notes),
      h("label", {}, favourite, " Favourite")], error, h("div", { class: "formrow tight" }, cancel, save));
  form.onsubmit = async event => {
    event.preventDefault();
    cancel.disabled = save.disabled = true;
    const change = { action: removing && whole.checked ? "remove_family" : action, name: name.value };
    if (!removing) Object.assign(change, { group: group.value, tags: tags.value.split(","), notes: notes.value, favourite: favourite.checked });
    if (await refreshDomains(change)) dialog.remove();
    else error.textContent = domainList.error;
    cancel.disabled = save.disabled = false;
  };
  dialog.onclose = () => dialog.remove();
  dialog.append(form);
  document.body.append(dialog);
  dialog.showModal();
  if (adding) name.select();
}
