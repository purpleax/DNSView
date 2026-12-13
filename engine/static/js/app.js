// A token arriving in the fragment of an already open page needs a reload to take effect.
window.addEventListener("hashchange", () => { if (/token=/.test(location.hash)) location.reload(); });

async function init() {
  const sel = $("type");
  sel.append(h("option", { value: "ALL" }, "All common types"));
  for (const t of LISTED) sel.append(h("option", { value: t }, t));
  sel.append(h("option", { value: "OTHER" }, "Other, by number…"));
  sel.value = "A";
  sel.addEventListener("change", () => $("typenum").classList.toggle("hidden", sel.value !== "OTHER"));
  $("resolver").addEventListener("change", () => { $("server").classList.toggle("hidden", $("resolver").value !== "CUSTOM"); updateHint(); });
  $("name").addEventListener("input", () => { if (state.tab === "snapshot") refreshSnaps(250); });
  $("form").addEventListener("submit", e => { e.preventDefault(); run(); });
  $("saveDomain").addEventListener("click", saveCurrentDomain);
  for (const b of document.querySelectorAll("nav [data-tab]")) b.addEventListener("click", () => switchTab(b.dataset.tab));

  if (!token) {
    $("form").querySelectorAll("input, select, button").forEach(el => { el.disabled = true; });
    showBanner("This page needs the launch token. Open dnsview from the app, or use the address that “dnsview serve” printed in the terminal.");
    return;
  }
  try {
    await loadProfiles();
    await loadSettings();
    await loadWatch();
    state.providerInfo = await apiJSON("/api/provider");
    $("providertab").classList.toggle("hidden", !state.providerInfo.configured);
    await loadRegional();
  } catch (e) {
    showBanner(e.message);
  }
  switchTab("overview");
  // Keep the Watch tab and its badge current. This asks only the local
  // engine; the engine does the checking.
  setInterval(() => { if (!document.hidden) refreshWatch(true); }, 30000);
  // The same for a regional run: the engine re-checks, the page reads the state.
  setInterval(() => { if (!document.hidden && state.regional && state.regional.job && state.regional.job.active) refreshRegional(true); }, 15000);
}
init();
