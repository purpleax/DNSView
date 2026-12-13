// Ask for one extra row so a full final page has no "Show older" button.
const SNAP_PAGE = 100;

async function loadSnaps(page, delay = 0) {
  if (page !== state.snaps || page.loading) return;
  page.loading = true;
  page.error = "";
  renderSnapList();
  if (delay) {
    await new Promise(resolve => setTimeout(resolve, delay));
    if (page !== state.snaps) return;
  }
  const params = new URLSearchParams({ feature: "snapshot", baselines: "1", limit: SNAP_PAGE + 1 });
  if (page.host) params.set("host", page.host);
  if (page.items.length) params.set("before", page.items.at(-1).id);
  try {
    const { items } = await apiJSON("/api/history?" + params);
    if (!Array.isArray(items)) throw new Error("Invalid history response.");
    page.items.push(...items.slice(0, SNAP_PAGE));
    page.more = items.length > SNAP_PAGE;
  } catch (e) {
    page.error = e.message || "History is unavailable.";
  }
  page.loading = false;
  // A slower reply for a previous hostname must not replace the active list.
  if (page === state.snaps && state.tab === "snapshot") renderSnapList();
}

function refreshSnaps(delay = 0) {
  const host = $("name").value.trim();
  if (state.snaps?.host === host) return renderSnapList();
  state.snaps = { host, items: [], more: false, loading: false, error: "" };
  loadSnaps(state.snaps, delay);
}

const DIFF_PILL = { added: ["ok", "Added"], removed: ["bad", "Removed"], ttl: ["warn", "TTL changed"], same: ["idle", "Same"] };

function renderSnapshot() {
  const root = $("snapshot");
  root.replaceChildren();
  const res = state.snapshot;
  if (!res) {
    root.append(h("p", { class: "empty" }, "Enter the hostname you are about to change, such as www.example.com, and press Run to take a snapshot of its records."));
  } else {
    root.append(summaryLine(res));
    if (!res.pending) {
      const head = res.findings[0], ev = (head && head.evidence) || {};
      const tbody = h("tbody", {});
      if (ev.diff) {
        for (const d of ev.diff) {
          const [cls, label] = DIFF_PILL[d.state] || ["idle", d.state];
          const ttl = d.state === "ttl" ? d.ttl_before + " → " + d.ttl_after : d.state === "removed" ? String(d.ttl_before) : String(d.ttl_after);
          tbody.append(h("tr", { class: d.state === "same" ? "" : "differs" }, h("td", { class: "plain" }, h("span", { class: "pill " + cls }, label)), h("td", {}, d.type), h("td", {}, d.data), h("td", {}, ttl)));
        }
      } else {
        for (const r of ev.records || []) tbody.append(h("tr", {}, h("td", {}, r.type), h("td", {}, r.data), h("td", {}, String(r.ttl))));
      }
      const hero = h("div", { class: "hero " + ({ ok: "ok", warn: "warn", error: "bad" }[head.severity] || "") },
        h("div", { class: "big" }, h("span", { class: "what" }, head.title)), findingText(head));
      root.append(hero);
      if (tbody.children.length) root.append(tableBox(ev.diff ? ["Change", "Type", "Record", "TTL (s)"] : ["Type", "Record", "TTL (s)"], tbody));
      renderFindings(res.findings.slice(1), root);
      const based = sourcesBox((head.evidence && head.evidence.sources) || []);
      if (based) { based.open = false; root.append(based); }
      if (res.queries.length) root.append(allQueries(res));
    }
  }
  root.append(h("h2", {}, "Saved snapshots"), h("div", { id: "snapList" }));
  refreshSnaps();
}

function renderSnapList() {
  const root = $("snapList"), page = state.snaps;
  root.replaceChildren();
  const list = page.items;
  if (page.host) root.append(h("p", { class: "hint" }, "Showing snapshots for ", h("b", {}, page.host), ". Clear the hostname to see all saved snapshots."));
  if (list.length) {
    const tbody = h("tbody", {}, list.map(it => h("tr", {},
      h("td", {}, it.target), h("td", { class: "plain" }, fmtTime(it.started)), h("td", { class: "plain" }, it.summary),
      h("td", { class: "plain" }, h("button", { class: "mini", type: "button", onclick: () => {
        if (state.running) return;
        $("name").value = it.target;
        runFeature("snapshot", "/api/snapshot", { name: it.target, before: it.id });
      } }, "Compare with now")))));
    root.append(tableBox(["Name", "Taken", "What it held", ""], tbody));
  }
  if (page.loading) {
    root.append(h("p", { class: "note", role: "status" }, "Loading snapshots…"));
  } else if (page.error) {
    root.append(h("div", { class: "buttons" },
      h("span", { role: "alert" }, "Could not load snapshots. " + page.error),
      h("button", { class: "secondary", type: "button", onclick: () => loadSnaps(page) }, "Retry")));
  } else if (!list.length) {
    root.append(h("p", { class: "note" }, page.host ? "No usable snapshots for this hostname." : "No usable snapshots yet. Take one before you make a change."));
  } else if (page.more) {
    root.append(h("div", { class: "buttons" }, h("button", { class: "secondary", type: "button", onclick: () => loadSnaps(page) }, "Show older snapshots")));
  }
  if (list.length) {
    root.append(h("p", { class: "hint" }, "Each comparison saves the latest reading. Only readings with at least one usable answer appear here. All runs are available in History."));
  }
}
