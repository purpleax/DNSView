const TABS = ["overview", "domains", "dashboard", "infrastructure", "lookup", "compare", "trace", "propagation", "dnssec", "health", "email", "edge", "bench", "bulk", "subdomains", "registration", "provider", "vendors", "report", "security", "cutover", "snapshot", "web", "hosts", "watch", "history", "system", "settings", "log"];
// Tabs whose section shows one result, which can be exported.
const RESULT_TABS = ["overview", "lookup", "compare", "trace", "propagation", "dnssec", "health", "email", "edge", "bulk", "bench", "subdomains", "registration", "provider", "vendors", "report", "security", "cutover", "snapshot", "web", "hosts"];
const VIA = { udp: "UDP", tcp: "TCP", dot: "DNS over TLS", doh: "DNS over HTTPS", doq: "DNS over QUIC" };
const state = {
  tab: "overview", view: "table", running: false,
  overview: null, lookup: null, compare: null, trace: null, propagation: null, dnssec: null, health: null, email: null, system: null,
  summary: null, selector: "",
  edge: null, edgeOwner: true, edgeSubnets: "",
  bulk: null, bulkNames: "", bulkTypes: "A",
  bench: null, benchSet: null, benchNames: "", benchCustom: "",
  profiles: [], compareSet: null, draft: null, saved: false,
  settings: null, setDraft: null, setSaved: false,
  watch: null, watchForm: { name: "", type: "A", source: "system" }, watchNew: new Set(), watchBusy: 0,
  hist: { items: [], total: 0, q: "", feature: "", more: false, confirm: false, loaded: false },
  benchRuns: null,
  registration: null, subdomains: null, vendors: null, report: null, security: null, securityParts: { web: true, owner: true }, cutover: null, web: null, hosts: null, hostsNew: "", snapshot: null, snaps: null, cutoverTo: "", cutoverTarget: "", services: null, reportParts: { subdomains: true, registration: true, owner: true, web: true }, subOwner: true, subFilter: "",
  provider: null, providerZones: null, providerInfo: { configured: false },
  regional: null, regionalLive: null, regionalOpened: null, regionalForm: { expected: "", movedProvider: "", movedTo: "" }, world: null,
};
