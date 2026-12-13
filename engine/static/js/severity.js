const SEV = { error: 0, warn: 1, info: 2, ok: 3 };
const SEV_LABEL = { ok: "OK", info: "Note", warn: "Warning", error: "Problem" };
const SEV_CLS = { ok: "ok", info: "idle", warn: "warn", error: "bad" };

// counts says how many findings there are of each severity, worst first.
function counts(findings) {
  const n = { error: 0, warn: 0, info: 0, ok: 0 };
  for (const f of findings) n[f.severity] = (n[f.severity] || 0) + 1;
  const word = { error: ["problem", "problems"], warn: ["warning", "warnings"], info: ["note", "notes"], ok: ["OK", "OK"] };
  return ["error", "warn", "info", "ok"].filter(k => n[k]).map(k => h("span", { class: "pill " + SEV_CLS[k] }, n[k] + " " + word[k][n[k] === 1 ? 0 : 1]));
}
