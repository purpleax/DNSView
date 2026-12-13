function showBanner(msg) {
  $("banner").textContent = msg || "";
  $("banner").classList.toggle("hidden", !msg);
}

function selectedTypes() {
  const v = $("type").value;
  if (v === "ALL") return { all: true, types: [] };
  if (v === "OTHER") return { all: false, types: [$("typenum").value.trim()] };
  return { all: false, types: [v] };
}

function usable(p) { return p.kind !== "server" || p.addresses.length > 0; }

// resolverChoice is what the input bar's resolver picker adds to a lookup.
function resolverChoice() {
  const v = $("resolver").value;
  if (v === "CUSTOM") return { server: $("server").value.trim() };
  if (v === "system") return {};
  return { profile: v };
}

function updateHint() {
  const p = state.profiles.find(x => x.id === $("resolver").value);
  let text = "The name you look up is sent to the resolver chosen here and nowhere else.";
  if (state.tab === "domains") text = "Domains and notes stay on this Mac. Saving a name sends no DNS queries.";
  else if (state.tab === "compare") text = "Compare sends the name to every resolver ticked below.";
  else if (state.tab === "trace") text = "Trace asks the system resolver for the root servers, then sends the name to one nameserver of each zone on the way down, and to every nameserver of the last zone.";
  else if (state.tab === "propagation") text = "Run sends the name to every nameserver of its zone, and, to check the rest of the world, to Globalping (api.globalping.io) and to Google, Quad9 and OpenDNS. Those four are third parties.";
  else if (state.tab === "cutover") text = "Cutover readiness asks the system resolver and the name's own nameservers about the name, its CAA records, its _acme-challenge record and the new target, if one is entered. Nothing goes to another service, and nothing is changed.";
  else if (state.tab === "web") text = "Web check contacts the site and follows up to five redirects, which may lead to other hosts. It reads headers and certificates. Request paths and query strings can appear in the log.";
  else if (state.tab === "hosts") text = "Compare hosts connects to the website itself: 3 requests to the host its DNS points at and 3 to the new host you enter, asking for the same address. Only the response headers and the certificate are read, and no redirect is followed.";
  else if (state.tab === "snapshot") text = "Snapshots query the authoritative nameservers, falling back to the system resolver if necessary. It is saved on this Mac with the rest of your history. Nothing goes to another service.";
  else if (state.tab === "vendors") text = "Vendors looks up the domain's NS, MX and TXT records through the system resolver, and nothing else. The companies are recognised from a list built into dnsview.";
  else if (state.tab === "security") text = "Security uses DNS. Website requests and Team Cymru network lookups start enabled. Review the options below before running.";
  else if (state.tab === "report") text = "Discovery uses DNS. Website requests, crt.sh, registration services and Team Cymru lookups start enabled. Review the options below before running.";
  else if (state.tab === "registration") text = "Registration sends the domain to its registry's RDAP server, or WHOIS server where the registry has no RDAP. The server is found through IANA (data.iana.org, or whois.iana.org). All of these are third parties, and nothing is sent until you press Run.";
  else if (state.tab === "subdomains") text = "Subdomains sends the domain to crt.sh, a third party that searches public certificate logs, once for each run, and up to three more times if crt.sh answers that it is busy. Each name found is then looked up through the system resolver, and one address from each network is sent to Team Cymru, a third party, unless you untick the box. Nothing is sent until you press Run.";
  else if (state.tab === "provider") text = "Provider reads your domains and records from Porkbun (api.porkbun.com), a third party, with the key from the Keychain, then asks each zone's own nameservers. It only reads. The name field above is not used.";
  else if (state.tab === "dnssec") text = "DNSSEC follows the delegations as Trace does and asks the nameservers of each zone on the way for its keys and signatures.";
  else if (state.tab === "health") text = "Health sends the name to the nameservers of its zone, and looks up the hosts its records point at through the system resolver.";
  else if (state.tab === "email") text = "Email looks up the domain's mail records through the system resolver, including the domains its SPF record includes.";
  else if (state.tab === "edge") text = "CDN & Hosting looks the name up through the system resolver. Each address is then sent to Team Cymru, a third party, to find its network owner, unless you untick the box; client subnets are sent to the name's own nameservers.";
  else if (state.tab === "bulk") text = "Bulk sends every name in the list below to the resolver chosen here, at most 20 questions a second. The name field above is not used.";
  else if (state.tab === "bench") text = "Performance sends about " + benchQuestions() + " questions to each resolver ticked below, one at a time. The name field above is not used.";
  else if (state.tab === "watch") text = "Each watched name is sent to the resolver chosen for it every " + minutes(state.settings ? state.settings.settings.watch_interval_min : 15) + ", only while dnsview is running. A watched expiry date is read from the domain's registry, a third party, once a day. The name field above is not used.";
  else if (state.tab === "history") text = "History is kept on this Mac only. Opening a saved run sends nothing.";
  else if (state.tab === "settings" || state.tab === "log") text = "Nothing is sent from this tab.";
  else if (state.tab === "overview") text = "Overview sends the name to the resolver chosen here, then runs the hosting, email, health and DNSSEC checks, which also send it to the root servers, the nameservers of its zone and the system resolver. Nothing goes to another service unless you press a card's Check button.";
  else if (state.tab === "system") text = "Enter a name and press Run to see which of this Mac's resolvers it would use. Nothing is sent.";
  else if (p && p.operator) text = "The name you look up is sent to " + p.operator + ", a public resolver run by a third party.";
  else if ($("resolver").value === "CUSTOM") text = "The name you look up is sent to the address you enter. Use a scheme for other transports: tcp://, tls://, quic://, or a DNS over HTTPS address.";
  $("hint").textContent = text;
}

function fillResolverPicker() {
  const sel = $("resolver"), keep = sel.value;
  sel.replaceChildren();
  for (const p of state.profiles) {
    if (p.kind === "authoritative" || !usable(p)) continue;
    sel.append(h("option", { value: p.id }, p.kind === "system" ? "System resolver" : p.name));
  }
  sel.append(h("option", { value: "CUSTOM" }, "Custom address…"));
  sel.value = [...sel.options].some(o => o.value === keep) ? keep : "system";
  $("server").classList.toggle("hidden", sel.value !== "CUSTOM");
}

async function loadProfiles() {
  state.profiles = (await apiJSON("/api/profiles")).profiles;
  if (!state.compareSet) state.compareSet = new Set(state.profiles.filter(p => p.default).map(p => p.id));
  if (!state.benchSet) {
    const pub = ["google", "google-dot", "google-doh", "quad9", "quad9-dot", "quad9-doh", "opendns", "opendns-dot", "opendns-doh"];
    state.benchSet = new Set(state.profiles.filter(p => p.kind !== "authoritative" && usable(p) && (p.kind === "system" || !p.builtin || p.id === "home" || pub.includes(p.id))).map(p => p.id));
  }
  fillResolverPicker();
  updateHint();
}
