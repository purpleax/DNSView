const LISTED = ["A","AAAA","CNAME","MX","TXT","NS","SOA","CAA","SRV","PTR","HTTPS","SVCB","DS","DNSKEY","TLSA"];
const $ = id => document.getElementById(id);

// h builds an element. Record content only ever reaches the page as text
// nodes, never as markup, because TXT records can hold anything.
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
