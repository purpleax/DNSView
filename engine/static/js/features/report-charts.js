// The areas of a report's "whole picture", each drawn from one or more of
// the engine's sections.
const REPORT_AREAS = [
  { name: "Website", sections: ["Hosting", "Website"] },
  { name: "Email", sections: ["Email"] },
  { name: "DNS", sections: ["DNS"] },
  { name: "Subdomains", sections: ["Subdomains"] },
  { name: "Services in use", sections: ["Services in use"] },
  { name: "Registration", sections: ["Registration"] },
];
const SEV_RANK = { error: 0, warn: 1, ok: 2, info: 3 };
const SEV_DOT = { error: "bad", warn: "warn", ok: "ok", info: "idle" };

function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  el.append(...kids.filter(Boolean));
  return el;
}

// reportRing draws how many findings were fine, worth a look and urgent.
function reportRing(o) {
  const total = o.fine + o.look + o.urgent, r = 38, round = 2 * Math.PI * r;
  const svg = svgEl("svg", { class: "ring", viewBox: "0 0 92 92", role: "img", "aria-label": o.fine + " of " + total + " checks fine" },
    svgEl("circle", { class: "track", cx: 46, cy: 46, r }));
  let at = 0;
  for (const [n, cls] of [[o.fine, "ok"], [o.look, "warn"], [o.urgent, "bad"]]) {
    if (!n || !total) continue;
    const len = round * n / total;
    svg.append(svgEl("circle", { class: cls, cx: 46, cy: 46, r, "stroke-dasharray": len + " " + round, "stroke-dashoffset": -at, transform: "rotate(-90 46 46)" }));
    at += len;
  }
  const big = svgEl("text", { class: "big", x: 46, y: 45, "text-anchor": "middle" }); big.textContent = String(o.fine);
  const small = svgEl("text", { class: "small", x: 46, y: 60, "text-anchor": "middle" }); small.textContent = "of " + total + " fine";
  svg.append(big, small);
  return svg;
}
