async function api(path, opts = {}) {
  const headers = { Authorization: "Bearer " + token };
  if (opts.body) headers["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(path, { ...opts, headers });
  } catch (e) {
    throw new Error("Cannot reach the dnsview engine. It may have stopped; reopen the app.");
  }
  return res;
}

async function apiJSON(path, opts) {
  const res = await api(path, opts);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || ("The engine answered " + res.status));
  return body;
}

// streamRun reads a run's server-sent events with fetch, because EventSource
// cannot send the Authorization header.
async function streamRun(id, onEvent) {
  const res = await api("/api/runs/" + encodeURIComponent(id) + "/events");
  if (!res.ok) throw new Error("The engine answered " + res.status + " for the result stream");
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, i);
      buf = buf.slice(i + 2);
      let name = "message", data = "";
      for (const line of block.split("\n")) {
        if (line.startsWith("event: ")) name = line.slice(7);
        else if (line.startsWith("data: ")) data += line.slice(6);
      }
      if (name === "done") continue; // the server closes the stream next
      if (data) onEvent(name, JSON.parse(data));
    }
  }
}
