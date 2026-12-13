function setWatch(view) {
  state.watch = view;
  const badge = $("watchbadge");
  badge.textContent = view.unseen || "";
  badge.classList.toggle("hidden", !view.unseen);
  badge.title = view.unseen ? view.unseen + (view.unseen === 1 ? " change" : " changes") + " not looked at yet" : "";
}

async function loadWatch() { setWatch(await apiJSON("/api/watch")); }

async function watchAct(body) {
  const view = await apiJSON("/api/watch", { method: "POST", body: JSON.stringify(body) });
  setWatch(view);
  return view;
}

// refreshWatch reloads the list. While the Watch tab is showing, changes
// not looked at before are marked New and then recorded as seen.
async function refreshWatch(quiet) {
  if (state.watchBusy) return;
  try {
    await loadWatch();
    // A resolver saved since the page loaded: fetch the list again to name it.
    if (state.watch.entries.some(e => e.source !== "registry" && !state.profiles.some(p => p.id === e.source))) await loadProfiles().catch(() => {});
    if (state.tab !== "watch") return;
    const fresh = state.watch.changes.filter(c => !c.seen).map(c => c.id);
    if (fresh.length) {
      for (const id of fresh) state.watchNew.add(id);
      await watchAct({ action: "seen", ids: fresh });
    }
    // Do not rebuild the form under someone typing in it.
    const active = document.activeElement;
    if (quiet && active && $("watch").contains(active) && /^(INPUT|SELECT)$/.test(active.tagName)) return;
    render();
  } catch (e) {
    if (!quiet) showBanner(e.message);
  }
}

function renderWatch() {
  const root = $("watch");
  root.replaceChildren();
  const view = state.watch;
  if (!view) {
    root.append(h("p", { class: "empty" }, "Loading the watch list…"));
    return;
  }
  const form = state.watchForm;
  const name = h("input", { type: "text", placeholder: "Name or IP address to watch", "aria-label": "Name to watch", spellcheck: "false", autocapitalize: "off",
    oninput: () => { form.name = name.value; },
    onkeydown: e => { if (e.key === "Enter") { e.preventDefault(); add(); } } });
  name.value = form.name;
  const type = h("select", { "aria-label": "What to watch", onchange: () => { form.type = type.value; source.disabled = type.value === "EXPIRY"; } },
    LISTED.map(t => h("option", { value: t }, t)), h("option", { value: "EXPIRY" }, "Expiry date"));
  type.value = form.type;
  const source = h("select", { "aria-label": "Resolver to ask", onchange: () => { form.source = source.value; } },
    state.profiles.filter(usable).map(p => h("option", { value: p.id }, profileName(p.id))));
  source.value = state.profiles.some(p => p.id === form.source && usable(p)) ? form.source : "system";
  source.disabled = form.type === "EXPIRY";
  const act = async (body, after) => {
    state.watchBusy++;
    try {
      showBanner("");
      const v = await watchAct(body);
      if (after) after(v);
    } catch (e) { showBanner(e.message); }
    state.watchBusy--;
    if (state.tab === "watch") refreshWatch();
  };
  const add = () => act({ action: "add", name: form.name.trim(), type: form.type, source: form.type === "EXPIRY" ? "" : form.source }, v => {
    form.name = "";
    // Take the first answer straight away, so the list shows what is being watched.
    if (v.added) act({ action: "check", id: v.added });
  });
  const third = [...new Set(state.profiles.filter(p => p.operator && view.entries.some(e => e.source === p.id)).map(p => p.operator))];
  root.append(h("div", { class: "set" },
    h("div", { class: "formrow tight" }, name, type, source, h("button", { class: "primary", type: "button", onclick: add }, "Watch")),
    h("p", { class: "hint" }, "A change is a different set of records; TTLs and record order are ignored. A check that gets no answer is shown as failed, not as a change. " +
      "Names behind a CDN or load balancer can return different addresses each time and will show as changing; watching them at the zone's own nameservers is steadier. " +
      "Expiry date watches a domain's registration: the date is read from its registry, a third party, once a day." +
      (third.length ? " Names on this list are sent to " + third.join(", ") + ", run by third parties." : ""))));

  if (!view.entries.length) {
    root.append(h("p", { class: "empty" }, "Nothing is being watched. Add a name above to be told when its records change."));
  } else {
    const tbody = h("tbody", {});
    for (const e of view.entries) {
      const pill = e.paused ? ["idle", "Paused"] : e.error ? ["bad", "Check failed"] : !e.has_state ? ["idle", "Not checked yet"] : ["ok", "Watching"];
      tbody.append(h("tr", { class: e.error && !e.paused ? "failed" : "" },
        h("td", {}, e.name, " ", e.type === "EXPIRY" ? "expiry" : e.type, h("span", { class: "rec note0" }, "via " + profileName(e.source))),
        h("td", { class: "data" }, answerCell(e.status, e.values), e.error ? h("span", { class: "rec note0" }, e.error) : null),
        h("td", { class: "plain nowrap" }, fmtTime(e.last_checked)),
        h("td", { class: "plain nowrap" }, fmtTime(e.last_changed)),
        h("td", { class: "plain" }, h("span", { class: "pill " + pill[0] }, pill[1])),
        h("td", { class: "act" },
          h("button", { class: "mini", type: "button", onclick: () => act({ action: "check", id: e.id }) }, "Check now"),
          h("button", { class: "mini", type: "button", onclick: () => act({ action: e.paused ? "resume" : "pause", id: e.id }) }, e.paused ? "Resume" : "Pause"),
          h("button", { class: "mini", type: "button", onclick: () => act({ action: "remove", id: e.id }) }, "Remove"))));
    }
    root.append(tableBox(["Name", "Latest answer", "Last checked", "Last changed", "Status", ""], tbody));
    root.append(h("p", { class: "note" }, view.entries.length + " of " + view.max_entries + " names. Each is re-checked every " + minutes(view.interval_min) +
      " while dnsview is open; change the interval in Settings. Nothing is checked while dnsview is closed."));
  }

  root.append(h("h2", {}, "Change log"));
  if (!view.changes.length) {
    root.append(h("p", { class: "note" }, "No changes have been seen yet."));
    return;
  }
  const log = h("tbody", {});
  for (const c of view.changes) {
    log.append(h("tr", { class: state.watchNew.has(c.id) ? "differs" : "" },
      h("td", { class: "plain nowrap" }, fmtTime(c.at), state.watchNew.has(c.id) ? h("span", { class: "pill warn" }, "New") : null),
      h("td", {}, c.name, " ", c.type === "EXPIRY" ? "expiry" : c.type, h("span", { class: "rec note0" }, "via " + profileName(c.source))),
      h("td", { class: "data" }, answerCell(c.before_status, c.before)),
      h("td", { class: "data" }, answerCell(c.after_status, c.after))));
  }
  root.append(tableBox(["When", "Name", "Before", "After"], log));
  root.append(h("div", { class: "buttons" }, h("button", { class: "secondary", type: "button", onclick: () => { state.watchNew.clear(); act({ action: "clear_changes" }); } }, "Clear change log")));
}
