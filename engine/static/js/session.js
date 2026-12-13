// The token comes from the Mac app, which sets window.DNSVIEW_TOKEN, or from
// the URL fragment when the engine is opened in a browser. The fragment is
// never sent over the network. It is kept for this tab only.
const token = (() => {
  if (window.DNSVIEW_TOKEN) return window.DNSVIEW_TOKEN;
  const m = /(?:^#|&)token=([^&]+)/.exec(location.hash);
  if (m) {
    sessionStorage.setItem("dnsview-token", m[1]);
    history.replaceState(null, "", location.pathname);
    return m[1];
  }
  return sessionStorage.getItem("dnsview-token") || "";
})();
