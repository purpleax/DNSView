// Run via make ui-test. The API test supplies a disposable loopback origin.
import AppKit
import WebKit

let script = #"""
const one = s => document.querySelector(s);
const button = (parent, text) => [...document.querySelectorAll(parent + " button")].find(b => b.textContent === text);
async function waitFor(description, ready) {
    document.title = description;
    const deadline = Date.now() + 7500;
    while (Date.now() < deadline) {
        if (ready()) return;
        await new Promise(resolve => setTimeout(resolve, 50));
    }
    throw Error(description + " — " + one("#banner").textContent + " " + (one("#domainDialog")?.textContent || "") + " " + (one("#domainRows")?.textContent || ""));
}
function open(tab) {
    one('[data-tab="' + tab + '"]').click();
    if (one("#" + tab).classList.contains("hidden")) throw Error("Tab " + tab);
}
await waitFor("Initial page", () => one("#overview .about"));
one("#name").value = "example.test";
for (const tab of ["snapshot", "email", "health", "report", "security", "lookup"]) {
    open(tab);
    if (one("#name").value !== "example.test") throw Error("Lost hostname");
    if (tab === "report" || tab === "security") {
        const options = one("#" + tab + " .reportparts");
        if (!options.textContent.includes("redirect destinations") || !options.textContent.includes("security.txt")) throw Error("Missing website disclosure");
        if (options.querySelectorAll("input:checked").length !== (tab === "report" ? 4 : 2)) throw Error("Unexpected defaults");
    }
}
one("#resolver").value = "system";
one("#run").click();
await waitFor("Local DNS result", () => button("#lookup", "Download Markdown") && one("#lookup").textContent.includes("192.0.2.10"));
open("history");
await waitFor("Saved lookup", () => button("#history", "Open"));
button("#history", "Open").click();
await waitFor("Reopened lookup", () => one("#lookup").textContent.includes("saved run from") && !one("#lookup").classList.contains("hidden"));

// Capture the export before WebKit hands it to the system download UI.
let exported;
const create = URL.createObjectURL;
URL.createObjectURL = blob => { exported = blob; return create.call(URL, blob); };
document.addEventListener("click", e => { if (e.target.matches("a[download]")) e.preventDefault(); });
button("#lookup", "Download JSON").click();
await waitFor("JSON export", () => exported);
const result = JSON.parse(await exported.text());
if (result.target !== "example.test" || result.queries[0].answers[0].data !== "192.0.2.10") throw Error("Wrong export");
exported = null;
button("#lookup", "Download Markdown").click();
await waitFor("Markdown export", () => exported);
if (!(await exported.text()).includes("192.0.2.10")) throw Error("Missing Markdown record");
async function saveHTML() {
    exported = null;
    one("#exportFormat").value = "html";
    button("#exportSheet", "Save").click();
    await waitFor("Standalone HTML", () => exported && !one("#exportSheet"));
    const html = await exported.text();
    const doc = new DOMParser().parseFromString(html, "text/html");
    if (doc.querySelector("script,link,[src],[href]") || !html.includes("default-src 'none'")) throw Error("Active content");
    return doc;
}
button("#lookup", "Export").click();
if (document.querySelectorAll("#exportSheet input:checked").length !== 1 ||
    !one('#exportSheet input[value="Summary"]').checked || !one("#exportEvidence").disabled) throw Error("Wrong defaults");
const summaryDoc = await saveHTML();
if (summaryDoc.body.textContent.includes("192.0.2.10") || !summaryDoc.body.textContent.includes("usable responses")) throw Error("Unexpected summary");
button("#lookup", "Export").click();
one('#exportSheet input[value="DNS answers"]').click();
one("#exportEvidence").click();
const answersDoc = await saveHTML();
if (!answersDoc.querySelector("pre").textContent.includes("192.0.2.10")) throw Error("Missing evidence");
const unsafe = '<img src="https://example.invalid/" onerror="alert(1)"> & <script>bad()</script>';
const long = "X".repeat(12000);
const fixture = { feature:"report", target:"example.test", started: new Date().toISOString(), findings:[
    {title: unsafe, severity:"warn", plain:"Review mail.", evidence:{section:"Email", text:long}},
    {title:"Omitted", severity:"ok", evidence:{section:"Hosting", text:"SECRET"}}
]};
exportSheet(checkDocument(fixture));
one('#exportSheet input[value="Summary"]').click();
if (!button("#exportSheet","Save").disabled) throw Error("Empty export enabled");
one('#exportSheet input[value="Email"]').click();
one("#exportEvidence").click();
const escaped = await saveHTML();
if (!escaped.body.textContent.includes(unsafe) || !escaped.body.textContent.includes(long) ||
    escaped.body.textContent.includes("SECRET") || escaped.body.textContent.includes("Omitted")) throw Error("Escaping or section selection");
for (const feature of Object.keys(FEATURE_NAMES)) {
    const model = checkDocument({...result, feature});
    if (!exportBlocks(model, new Set(["Summary"]), false).some(b => b.text === FEATURE_NAMES[feature])) throw Error("Missing title for " + feature);
}
button("#lookup", "Export").click();
button("#exportSheet", "Save").click();
await waitFor("Native PDF request", () => !one("#exportSheet"));
open("history");
const old = [...document.querySelectorAll("#history tbody tr")].find(row => row.textContent.includes("legacy.test"));
old.querySelector("button").click();
await waitFor("Legacy history", () => one("#health .meaning"));
const finding = one("#health .finding");
if (!finding.innerText.includes("Plain summary.") || !one("#health").innerText.includes("No plain text available")) throw Error("Missing explanation");
finding.querySelector(".technical summary").click();
finding.querySelector(".proof").open = true;
if (!finding.innerText.includes("Legacy explanation") || !finding.innerText.includes("192.0.2.20")) throw Error("Missing evidence");
one("#name").value = "Example.TEST.";
one("#saveDomain").click();
await waitFor("Prefilled Save form", () => one("#domainName"));
if (one("#domainName").value !== "Example.TEST." || one("#domainName").readOnly) throw Error("Wrong prefill");
one("#domainGroup").value = "Work";
one("#domainTags").value = "Prod,prod";
one("#domainNotes").value = "<b>Local</b>";
button("#domainDialog", "Save").click();
await waitFor("Saved domain", () => !one("#domainDialog"));
if (one("#health").classList.contains("hidden") || one("#run").disabled) throw Error("Save started a lookup or changed tools");
open("domains");
await waitFor("Domain list", () => one(".domainRow"));
button("#domains", "Add domain").click();
button("#domainDialog", "Cancel").click();
if (!one(".domainRow").textContent.includes("<b>Local</b>") || document.querySelectorAll(".domainRow .pill").length !== 1) throw Error("Domain metadata");
const search = one('#domains input[type="text"]');
function filterDomains(value) {
    search.value = value;
    search.dispatchEvent(new Event("input"));
}
filterDomains("missing");
if (one(".domainRow")) throw Error("Search should exclude domain");
filterDomains("PROD");
if (!one(".domainRow") || !one('#domains option[value="Work"]')) throw Error("Missing tag match or group");
filterDomains("");
const only = one('#domains input[type="checkbox"]');
only.click();
if (one(".domainRow")) throw Error("Unexpected favourite");
only.click();
one(".domainStar").click();
await waitFor("Favourite", () => one('.domainStar[aria-pressed="true"]'));
button("#domains", "Edit").click();
one("#domainNotes").value = "Edited";
button("#domainDialog", "Save").click();
await waitFor("Edited domain", () => one(".domainNotes")?.textContent === "Edited" && !one("#domainDialog"));
one("#name").value = "other.test";
button("#domains", "Use in Overview").click();
if (one("#name").value !== "example.test" || !one("#overview .empty") || one("#overview").classList.contains("hidden")) throw Error("Domain selection");
one("#name").value = "EXAMPLE.test.";
one("#saveDomain").click();
await waitFor("Existing details", () => one("#domainName"));
if (!one("#domainName").readOnly || one("#domainNotes").value !== "Edited" ||
    one("#domainGroup").value !== "Work" || one("#domainTags").value !== "Prod" ||
    !one('#domainDialog input[type="checkbox"]').checked) throw Error("Lost saved details");
button("#domainDialog", "Cancel").click();
open("domains");
await waitFor("Reloaded favourite", () => one('.domainStar[aria-pressed="true"]'));
button("#domains", "Add domain").click();
one("#domainName").value = "empty.test";
button("#domainDialog", "Save").click();
await waitFor("Second domain", () => document.querySelectorAll(".domainRow").length === 2);
open("dashboard");
const card = key => one('[data-section="' + key + '"]');
await waitFor("Dashboard cards", () => document.querySelectorAll(".dashboardCard").length === 6);
if (one("#dashboardPicker").value !== "example.test" || !card("dns").textContent.includes("192.0.2.10")) throw Error("Dashboard target");
for (const [key, label] of [["dns","Recent"], ["email","Incomplete"], ["email","Stale"], ["certificate","Recent"], ["registration","Stale"], ["providers","Missing"], ["snapshot","Missing"]]) {
    if (!card(key).textContent.includes(label)) throw Error(key + " expected " + label + " got " + card(key).textContent);
}
function pickDomain(name) {
    const picker = one("#dashboardPicker");
    picker.value = name;
    picker.dispatchEvent(new Event("change"));
}
pickDomain("empty.test");
await waitFor("Switch dashboard", () => document.querySelectorAll(".dashboardCard .pill.idle").length === 6);
pickDomain("example.test");
await waitFor("Return to example", () => card("dns")?.textContent.includes("192.0.2.10"));
button('[data-section="dns"]', "View evidence").click();
await waitFor("Dashboard evidence", () => !one("#lookup").classList.contains("hidden") && one("#lookup").textContent.includes("saved run from"));
open("dashboard");
await waitFor("Dashboard return", () => card("providers"));
button("#dashboardHeader", "Infrastructure →").click();
await waitFor("Infrastructure", () => one(".infraCanvas svg"));
const mapText = () => one("#infraMap").textContent;
checkConnections();
if (!mapText().includes("www.example.test") || !mapText().includes("loop.example.test")) throw Error("Show all should be the default");
button("#infrastructure", "Main domain").click();
if (one("#infraPicker").value !== "example.test" || mapText().includes("www.example.test") || !mapText().includes("Cloudflare · inferred") || !mapText().includes("No saved address") || !mapText().includes("192.0.2.10")) throw Error("Main dependencies " + mapText());
button("#infrastructure", "Show all").click();
function checkConnections() {
    if (/retired\.example|isolated\.example|failed\.example|Query failed|No saved records/.test(mapText())) throw Error("Disconnected entry " + mapText());
}
checkConnections();
if (!mapText().includes("Shared target") || !mapText().includes("Loop") || !mapText().includes("www.example.test")) throw Error("Shared or circular route " + mapText());
const alias = [...document.querySelectorAll('.infraEdge[role="button"]')].find(e => e.getAttribute("aria-label").startsWith("www.example.test CNAME"));
alias.dispatchEvent(new MouseEvent("click"));
button("#infrastructure", "Paths").click();
checkConnections();
if (!one('.infraRow [aria-pressed="true"]') || !one("#infraEvidence").textContent.includes("www.example.test → edge.example.net")) throw Error("Path selection");
one("#infraSearch").value = "www";
one("#infraSearch").dispatchEvent(new Event("input"));
if (mapText().includes("loop.example.test") || !mapText().includes("192.0.2.24")) throw Error("Filter");
one("#infraSearch").value = "";
one("#infraSearch").dispatchEvent(new Event("input"));
if (!mapText().includes("loop.example.test") || !mapText().includes("192.0.2.10")) throw Error("Clearing the filter should restore all connections");
one("#infraRun").selectedIndex = 1;
one("#infraRun").dispatchEvent(new Event("change"));
await waitFor("Isolated observation", () => one(".infraRow") && mapText().includes("192.0.2.10"));
if (mapText().includes("mail.example.test")) throw Error("Leaked evidence");
button("#infraEvidence","View evidence").click();
await waitFor("Infrastructure history", () => !one("#lookup").classList.contains("hidden") && one("#lookup").textContent.includes("saved run from"));
open("dashboard");
await waitFor("Dashboard after map", () => card("providers"));
one("#name").value = "other.test";
button('[data-section="providers"]', "Open Vendors →").click();
if (one("#name").value !== "example.test" || one("#vendors").classList.contains("hidden") || one("#run").disabled || !one("#vendors .empty")) throw Error("Tool should wait for Run");
open("domains");
await waitFor("Saved domains return", () => one(".domainRow"));
button("#domains", "Remove").click();
button("#domainDialog", "Remove domain").click();
await waitFor("Removed first domain", () => !one("#domainDialog") && document.querySelectorAll(".domainRow").length === 1);
button("#domains", "Remove").click();
button("#domainDialog", "Remove domain").click();
await waitFor("Removed domain", () => !one("#domainDialog") && !one(".domainRow"));
async function addBookmark(name) {
    button("#domains", "Add domain").click();
    one("#domainName").value = name;
    button("#domainDialog", "Save").click();
    await waitFor("Added " + name, () => !one("#domainDialog") && one('.domainRow[data-name="' + name + '"]'));
}
await addBookmark("ns2.example.test");
await addBookmark("dev.api.example.test");
const familyRoot = '.domainRow[data-name="example.test"]';
if (!one(familyRoot) || document.querySelectorAll(".domainFamily .domainRow").length !== 2) throw Error("Missing saved family");
one(".domainFamily summary").click();
if (one(".domainFamily").open) throw Error("Cannot collapse family");
one(".domainFamily summary").click();
const familySearch = one('#domains input[type="text"]');
familySearch.value = "dev.api";
familySearch.dispatchEvent(new Event("input"));
if (!one(".domainFamily").open || document.querySelectorAll(".domainRow").length !== 1) throw Error("Subdomain filter");
open("infrastructure");
await waitFor("Missing saved hosts", () => one('#infraMissing [aria-label="Look up ns2.example.test"]'));
function assertInfraNames(...names) {
    const options = [...one("#infraPicker").options].map(o => o.value).sort();
    if (options.join() !== names.sort().join()) throw Error("Infrastructure picker " + options);
}
assertInfraNames("example.test");
const originalFetch = window.fetch;
let sent;
window.fetch = (url, opts) => {
    if (url === "/api/lookup") sent = JSON.parse(opts.body);
    return originalFetch(url, opts);
};
one('#infraMissing [aria-label="Look up ns2.example.test"]').click();
await waitFor("Updated family graph", () => one("#infraMap")?.textContent.includes("ns2.example.test") &&
    !one('#infraMissing [aria-label="Look up ns2.example.test"]'));
if (sent.name !== "ns2.example.test" || sent.types.join() !== "A,AAAA,CNAME,MX,NS" || sent.profile || sent.server) throw Error("Wrong system lookup");
open("lookup");
one("#resolver").value = "CUSTOM";
one("#server").value = fixtureResolver;
open("infrastructure");
await waitFor("Selected resolver", () => one("#infraMissing")?.textContent.includes(fixtureResolver));
one('#infraMissing [aria-label="Look up dev.api.example.test"]').click();
await waitFor("Negative result", () => one("#infraMissing [role=status]"));
if (sent.server !== fixtureResolver) throw Error("Custom resolver ignored");
if (mapText().includes("dev.api.example.test")) throw Error("Isolated name leaked");
window.fetch = originalFetch;
open("domains");
await waitFor("Return to family", () => one(".domainFamily"));
const clearFilter = one('#domains input[type="text"]');
clearFilter.value = "";
clearFilter.dispatchEvent(new Event("input"));
button(familyRoot, "Remove").click();
if (one("#removeFamily").checked) throw Error("Unsafe removal default");
button("#domainDialog", "Remove domain").click();
await waitFor("Children kept", () => !one("#domainDialog") && !one(familyRoot) && document.querySelectorAll(".domainRow").length === 2);
open("infrastructure");
await waitFor("Independent hosts", () => one("#infraPicker")?.options.length === 2 && one("#infraMap"));
assertInfraNames("dev.api.example.test", "ns2.example.test");
open("domains");
await waitFor("Standalone bookmarks", () => document.querySelectorAll(".domainRow").length === 2);
await addBookmark("example.test");
button(familyRoot, "Remove").click();
one("#removeFamily").click();
button("#domainDialog", "Remove whole group").click();
await waitFor("Group removed", () => !one("#domainDialog") && !one(".domainRow"));
open("dashboard");
await waitFor("No saved domains", () => button("#dashboard","Open Saved domains") && !one("#dashboardPicker"));
open("report");
button("#report","Compare").click();
const changedRow = () => one('.compareGroup[data-status="changed"] .compareRow');
await waitFor("Report comparison", changedRow);
if (one("#compareBefore").selectedIndex !== 1 || one("#compareAfter").selectedIndex !== 0 ||
    one('.compareGroup[data-status="unchanged"]').open || !one(".compareCounts").textContent.includes("Changed (1)")) throw Error("Comparison defaults");
button("#reportComparison","Export").click();
one('#exportSheet input[value="Changed"]').click();
const comparisonText = (await saveHTML()).body.textContent;
if (!comparisonText.includes("Middle") || !comparisonText.includes("Latest") || comparisonText.includes("Mail") ||
    !comparisonText.includes("Earlier") || !comparisonText.includes("Later")) throw Error("Wrong comparison content");
changedRow().querySelector("summary").click();
await waitFor("Earlier and later evidence", () => one(".compareSides")?.textContent.includes("Middle") && one(".compareSides").textContent.includes("Latest"));
function changeReport(id,index) {
    one(id).selectedIndex = index;
    one(id).dispatchEvent(new Event("change"));
}
changeReport("#compareBefore",2);
changeReport("#compareAfter",1);
await waitFor("Changed dates", () => changedRow()?.textContent.includes("Middle"));
changedRow().querySelector("summary").click();
await waitFor("Earlier date changed", () => one(".compareSides")?.textContent.includes("First"));
changeReport("#compareDomain",1);
await waitFor("Single saved report", () => one("#reportComparison").textContent.includes("Only one saved report") && !changedRow());
button("#report","Close comparison").click();
if (!one("#reportComparison").hidden) throw Error("Comparison stayed open");
return escaped.documentElement.outerHTML;
"""#

final class Smoke: NSObject, WKNavigationDelegate, WKScriptMessageHandlerWithReply {
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage,
                               replyHandler: @escaping (Any?, String?) -> Void) {
        guard message.frameInfo.isMainFrame, message.frameInfo.request.url?.host == "127.0.0.1",
              let text = message.body as? String, text.contains("Single lookup"),
              !text.contains("192.0.2.10") else {
            print("Wrong PDF payload or origin")
            exit(1)
        }
        replyHandler(true, nil)
    }

    private var standalone = false

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if standalone {
            webView.evaluateJavaScript("""
            document.body.textContent.includes("X".repeat(12000)) &&
            document.documentElement.scrollWidth <= innerWidth &&
            performance.getEntriesByType("resource").length === 0
            """) { result, error in
                guard result as? Bool == true else {
                    print("Offline rendering failed", error as Any)
                    exit(1)
                }
                print("Navigation, saved results, comparisons, PDF payload, standalone HTML, Markdown and JSON passed")
                exit(0)
            }
            return
        }
        webView.callAsyncJavaScript(script, arguments: ["fixtureResolver": CommandLine.arguments[2]], in: nil, in: .page) { result in
            switch result {
            case .success(let value):
                guard let html = value as? String else { exit(1) }
                self.standalone = true
                webView.loadHTMLString("<!doctype html>" + html, baseURL: nil)
            case .failure(let error):
                print((error as NSError).userInfo)
                exit(1)
            }
        }
    }
}

let app = NSApplication.shared
let config = WKWebViewConfiguration()
config.websiteDataStore = .nonPersistent()
let delegate = Smoke()
config.userContentController.addScriptMessageHandler(delegate, contentWorld: .page, name: "reportPDF")
let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1200, height: 850), configuration: config)
view.navigationDelegate = delegate
view.load(URLRequest(url: URL(string: CommandLine.arguments[1])!))
DispatchQueue.main.asyncAfter(deadline: .now() + 45) { print("WebKit timed out during", view.title ?? "load"); exit(1) }
app.run()
