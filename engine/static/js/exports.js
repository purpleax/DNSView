// download saves text as a file. The content never touches the page as
// markup: it goes from memory straight to the file.
function download(filename, type, text) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

const EXPORT_TYPES = { md: "text/markdown", csv: "text/csv", json: "application/json" };

// fetchExport downloads a saved run in one format. Markdown and CSV are
// made by the engine, which escapes all record content.
async function fetchExport(res, format) {
  const r = await api("/api/history?id=" + encodeURIComponent(res.history_id) + "&format=" + format);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.error || "The engine answered " + r.status + " for the export.");
  }
  download("dnsview-" + res.feature + "-" + res.history_id + "." + format, EXPORT_TYPES[format], await r.text());
}

function exportButtons(res) {
  const button = (label, fn) => h("button", { class: "secondary", type: "button", onclick: async () => {
    try { await fn(); } catch (e) { showBanner(e.message); }
  } }, label);
  const out = h("div", { class: "buttons" });
  if (res.history_id) out.append(button("Download Markdown", () => fetchExport(res, "md")));
  if (res.feature === "bulk" || res.feature === "bench") out.append(button("Download CSV", async () => {
    if (res.history_id) return fetchExport(res, "csv");
    const r = await api("/api/runs/" + encodeURIComponent(res.run_id) + "/csv");
    if (!r.ok) throw new Error(r.status === 404 ? "This run is no longer held by the engine. Run it again to export it." : "The engine answered " + r.status + " for the export.");
    download("dnsview-" + res.feature + ".csv", "text/csv", await r.text());
  }));
  out.append(button("Download JSON", () => {
    const { run_id, history_id, opened, save_error, ...rest } = res;
    download("dnsview-" + res.feature + (res.history_id ? "-" + res.history_id : "") + ".json", "application/json", JSON.stringify(rest, null, 2));
  }));
  if (res.save_error) out.append(h("p", { class: "note" }, res.save_error));
  return out;
}
