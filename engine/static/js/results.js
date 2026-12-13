function status(q) {
  if (q.error) return { cls: "bad", text: "Failed" };
  if (q.rcode === "NOERROR") return q.answers.length ? { cls: "ok", text: "NOERROR" } : { cls: "idle", text: "No records" };
  if (q.rcode === "NXDOMAIN") return { cls: "warn", text: "NXDOMAIN" };
  return { cls: "bad", text: q.rcode };
}

function qtype(q) { return q.question.slice(q.question.lastIndexOf(" ") + 1); }

function emptyReason(q) {
  if (q.rcode === "NOERROR") return "The server answered, and this name has no records of this type.";
  if (q.rcode === "NXDOMAIN") return "The server says this name does not exist.";
  if (q.rcode === "SERVFAIL") return "The server could not complete the lookup (SERVFAIL).";
  if (q.rcode === "REFUSED") return "The server refused to answer this question.";
  return "The server returned " + q.rcode + " with no answer.";
}

function summaryLine(res) {
  if (res.pending) return h("p", { class: "summary" }, "Running: ", h("b", {}, res.target), ", ", res.queries.length, " answered so far…");
  const all = [...new Set(res.queries.map(q => q.server).filter(Boolean))];
  const servers = all.length > 2 ? all.length + " servers" : all.join(", ");
  const failed = res.queries.filter(q => q.error).length;
  if (!res.queries.length) return h("p", { class: "summary" }, h("b", {}, res.target), " · no DNS queries · ", res.duration_ms, " ms");
  return h("p", { class: "summary" },
    h("b", {}, res.target), " · ", res.queries.length, res.queries.length === 1 ? " query" : " queries",
    " to ", servers, " · ", res.duration_ms, " ms",
    failed ? " · " + failed + " failed" : "");
}
