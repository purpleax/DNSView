// What each tab is for, in plain words, shown at the top of the tab.
const ABOUT = {
  domains: ["Saved domains", "Expand a root to see its saved subdomains. Saving a subdomain adds its root automatically. Use in Overview fills in the name. Press Run when you’re ready to look it up."],
  overview: ["Everything DNS says about a name, at a glance.", "DNS is the internet's address book: it turns a name such as example.com into the addresses of the servers behind it. Enter a name and press Run. The cards give the headline for each area, such as who hosts it and whether its email is set up properly, and every common record for the name is listed underneath."],
  lookup: ["Ask one question and see the full answer.", "Choose a record type and a resolver (the server that looks names up for you) and this shows everything that comes back, including how long the answer may be kept. Use it when you need the detail behind one record."],
  compare: ["See whether DNS servers agree.", "This asks several well-known public resolvers and the domain's own nameservers the same question and puts the answers side by side. If they differ, a change may still be spreading or one server may be out of date."],
  trace: ["Follow a name from the top of DNS down.", "A lookup starts at the root servers, which point to the servers for the ending (such as .com), which point to the domain's own nameservers. This walks that path one step at a time and shows where it breaks if it does."],
  propagation: ["Check whether a DNS change has reached the rest of the world.", "After a record is changed, resolvers around the world keep the old answer for a while. This asks from many countries and shows how many places already see the new value."],
  dnssec: ["Check a domain's DNS signatures.", "DNSSEC signs DNS answers so that nobody can forge them on the way to you. This checks every link of the chain from the root down to the name. A broken chain can make a domain unreachable for many people."],
  health: ["A check-up for a domain's DNS setup.", "This inspects the domain's nameservers and core settings and points out mistakes that are known to cause slow, unreliable or failed lookups."],
  email: ["Check a domain's email setup.", "It reads the records that say which servers receive mail for the domain and which are allowed to send as it (SPF, DKIM and DMARC), and flags what would let others forge its mail or send real mail to spam."],
  edge: ["Find out where a name is hosted.", "This follows the name through its aliases to the addresses it ends at and names the CDN or hosting company behind it, such as Fastly, Cloudflare or AWS. It can also show whether visitors in different regions are sent to different places."],
  bench: ["Find the fastest DNS resolver for you.", "Every website visit starts with a DNS lookup, so a slow resolver slows everything. This times this Mac's resolver against well-known public ones, and any of your own, from where you are now."],
  bulk: ["Look up many names at once.", "Paste a list of names and choose the record types, and you get one table of answers that can be exported."],
  subdomains: ["Find a domain's subdomains and see where each one is hosted.", "Every certificate issued for a website is recorded in public logs. This searches those logs for names under a domain, such as shop.example.com, checks which still resolve, and names the CDN or host behind each, so you can see the whole estate at once."],
  web: ["See what the website itself says about who serves it.", "DNS shows where a name points; the site's own answer shows more. This fetches the address once and reads the headers that CDNs, hosting platforms and security products add to a response, which confirms the CDN and often reveals a second layer or a firewall behind it. It also reads the certificate: who issued it, which names it covers and when it expires. Unlike the DNS sections, this connects to the website."],
  hosts: ["Test a new CDN or host before pointing the site at it.", "Enter the site's address above and the new host below: an address, or the hostname the new provider gave you. dnsview asks both the current host and the new one for the same page and compares the status, the headers, the certificate and how quickly each starts to answer. Nothing in DNS is changed, so visitors are unaffected."],
  snapshot: ["See exactly what a DNS change did.", "Take a snapshot of a hostname's records before a change. Afterwards, press Compare with now beside it: dnsview reads the records again and lists what was added, what was removed and which TTLs moved. Only record types read successfully both times are compared. Missing answers produce a warning, and if no types can be compared you’ll see an error. Enter a hostname to find its saved snapshots or clear the field to browse all names. Use Show older snapshots to go further back."],
  cutover: ["Check a hostname is ready to move to a new CDN or host.", "Before a site's DNS record is pointed somewhere new, four things decide whether the move goes smoothly: how long resolvers keep the old answer, whether the name is allowed to be an alias, whether the new provider is allowed to get a certificate for it, and whether that certificate can be ready beforehand. This checks each one and changes nothing. Choosing the provider, or entering the hostname it gave you, makes the certificate checks specific."],
  vendors: ["See which companies a domain relies on.", "A domain's public records give away who runs its DNS, who handles its email, which services may send mail in its name, and which products it has signed up to and proved its ownership for. This reads those records and names the companies."],
  security: ["Every protection on a domain that shows from outside.", "This looks for the security products and settings a domain gives away in its records and its website's responses: bot defence, web firewalls, attack absorption, human checks, encryption, browser protections, cookie settings, email filtering and forged-mail policy, signed DNS answers, who may issue its certificates, its sign-in provider and how to report a security problem. Bot defence is often switched on only where people sign in, so it finds the sign-in pages and checks those as well as the front page. It only reads what an ordinary visit shows and never sends a test attack, so a product that stays silent is not listed."],
  report: ["Everything about a domain on one page, in plain words.", "This runs every discovery check together: who delivers the website, the security tools that show from outside, email, DNS, subdomains, the services the domain relies on and its registration. It opens with a summary and what needs attention; the technical evidence for every statement is at the end. Choose Export to save selected sections as a PDF or standalone HTML file. Compare uses two saved reports for the same domain and works offline. Expand a change to review both sets of evidence."],
  registration: ["See who a domain is registered with and when it expires.", "This reads the public registration record: the registrar, the important dates and the nameservers the registry has on file."],
  provider: ["Compare what your DNS provider holds with what the world sees.", "This reads your zones from your provider account and checks each record against the live answers. It only reads; it never changes anything at the provider."],
  watch: ["Be told when a record changes.", "Add names to keep an eye on. While dnsview is running it checks them regularly and sends a notification when an answer changes."],
  history: ["Every check you have run.", "Results are saved on this Mac only. Search them by name, answer or finding, and open any one again without sending anything."],
  system: ["How this Mac looks names up.", "This shows the resolvers this Mac is set to use, including any that a VPN or a network profile has added, and which one would answer for the name you enter."],
  log: ["Everything dnsview has sent.", "Every question the app sends to a DNS server or an outside service is listed here, so you can see exactly what left this Mac and where it went."],
};

function render() {
  ({ overview: renderOverview, domains: renderDomains, dashboard: renderDashboard, infrastructure: renderInfrastructure, lookup: renderLookup, compare: renderCompare, trace: renderTrace, propagation: renderPropagation, dnssec: renderDNSSEC, health: renderHealth, email: renderEmail, edge: renderEdge, bulk: renderBulk, bench: renderBench, subdomains: renderSubdomains, vendors: renderVendors, report: renderReport, security: renderSecurity, cutover: renderCutover, snapshot: renderSnapshot, web: renderWeb, hosts: renderHosts, registration: renderRegistration, provider: renderProvider, watch: renderWatch, history: renderHistory, system: () => renderSystem(), settings: renderSettings, log: renderLog })[state.tab]();
  const about = ABOUT[state.tab];
  if (about) $(state.tab).prepend(h("p", { class: "about" }, h("strong", {}, about[0] + " "), about[1]));
  // Every finished result can be exported. Bulk and Performance place
  // their own buttons beside their tables.
  const res = RESULT_TABS.includes(state.tab) ? state[state.tab] : null;
  if (!res || res.pending || !res.feature) return;
  const root = $(state.tab);
  if (res.opened) root.prepend(h("p", { class: "note" }, "This is a saved run from " + fmtTime(res.started) + ", opened from History. Press Run to ask again."));
  if (state.tab !== "propagation") {
    const overview = state.tab === "overview" ? state.summary || {} : null;
    const action = reportExportButton(() => checkDocument(res, overview));
    if (state.tab === "report") root.querySelector(".reportCompare").prepend(action, " ");
    else root.insertBefore(action, root.querySelector(".about")?.nextSibling || root.firstChild);
  }
  if (!["bulk", "bench", "propagation"].includes(state.tab)) root.append(h("h2", {}, "Export"), exportButtons(res));
}

// Tabs where the Run button has nothing to run.
const NO_RUN = ["infrastructure", "dashboard", "domains", "watch", "history", "settings", "log"];

function switchTab(tab) {
  state.tab = tab;
  $("toolHeader").classList.toggle("hidden", tab === "dashboard" || tab === "infrastructure");
  $("infraHeader").classList.toggle("hidden", tab !== "infrastructure");
  $("dashboardHeader").classList.toggle("hidden", tab !== "dashboard");
  for (const b of document.querySelectorAll("nav [data-tab]")) b.setAttribute("aria-selected", String(b.dataset.tab === tab));
  for (const id of TABS) $(id).classList.toggle("hidden", id !== tab);
  // The type picker applies to Lookup, Compare, Trace and Propagation;
  // Overview always runs the common set. The resolver picker applies to
  // Overview and Lookup.
  const noResolver = ["compare", "system", "trace", "propagation", "dnssec", "health", "email", "edge", "bench", "subdomains", "registration", "provider", "vendors", "report", "security", "cutover", "snapshot", "web", "hosts", ...NO_RUN].includes(tab);
  $("name").disabled = !token || tab === "bulk" || tab === "bench" || tab === "provider" || NO_RUN.includes(tab);
  $("saveDomain").classList.toggle("hidden", $("name").disabled);
  const typed = ["lookup", "compare", "trace", "propagation", "dnssec"].includes(tab);
  $("type").disabled = !typed;
  $("typenum").disabled = !typed;
  $("resolver").disabled = noResolver;
  $("server").disabled = noResolver;
  $("run").disabled = !token || state.running || NO_RUN.includes(tab);
  updateHint();
  render();
  if (!token) return;
  if (tab === "dashboard") loadDashboard();
  if (tab === "infrastructure") loadInfrastructure();
  if (tab === "domains") refreshDomains();
  if (tab === "watch") refreshWatch();
  if (tab === "propagation") refreshRegional();
  if (tab === "history" && !state.hist.loaded) loadHistory();
  if (tab === "bench" && !state.benchRuns) loadBenchRuns();
  // Show the saved values afresh, unless there are edits not yet saved.
  if (tab === "settings") loadSettings().then(() => { if (!state.setDirty) state.setDraft = null; if (state.tab === "settings") render(); }).catch(e => showBanner(e.message));
}
