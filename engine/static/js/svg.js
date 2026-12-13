// The SVG namespace is read from an empty element in the page, so the page
// holds no URL of any kind, not even this one that is never fetched.
const SVGNS = $("svgns").namespaceURI;
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  for (const kid of kids) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}
