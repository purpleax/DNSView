// ---- Saved data: watch list, history and settings ----

function fmtTime(s) {
  if (!s || s.startsWith("0001-")) return "never";
  return new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}

function profileName(id) {
  if (id === "registry") return "the domain's registry";
  const p = state.profiles.find(x => x.id === id);
  return p ? (p.kind === "system" ? "System resolver" : p.kind === "authoritative" ? "The zone's own nameservers" : p.name) : id + " (removed)";
}

function answerCell(status, values) {
  if (values && values.length) return values.map(v => h("span", { class: "rec" }, v));
  if (status === "NXDOMAIN") return h("span", { class: "note0" }, "The name does not exist");
  if (status === "NODATA") return h("span", { class: "note0" }, "No records of this type");
  return h("span", { class: "note0" }, "–");
}
