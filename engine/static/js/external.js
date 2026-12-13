// Both composite checks use the same optional website requests.
const WEBSITE_DISCLOSURE = "Website checks contact the domain, www, sign-in pages and redirect destinations. They read headers, certificates, security.txt and part of the home page to find links. Requests can include a missing-page check.";

function fmtDay(s) { return s ? new Date(s).toLocaleDateString(undefined, { dateStyle: "medium" }) : "–"; }
function fmtClock(s) { return new Date(s).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }); }

// thirdParty lists the requests a run made to outside services.
function thirdParty(res) {
  const sent = [];
  for (const f of res.findings || []) for (const r of (f.evidence || {}).requests || []) {
    if (!sent.some(x => x.time === r.time && x.question === r.question)) sent.push(r);
  }
  if (!sent.length) return null;
  const tbody = h("tbody", {});
  for (const r of sent) tbody.append(h("tr", {}, h("td", { class: "plain nowrap" }, fmtTime(r.time)), h("td", {}, r.destination), h("td", { class: "plain" }, r.transport === "whois" ? "WHOIS" : "HTTPS"), h("td", { class: "data" }, r.question)));
  return h("details", { class: "all" }, h("summary", {}, "Requests to outside services (" + sent.length + ")"), tableBox(["Time", "Destination", "Transport", "Request"], tbody));
}
