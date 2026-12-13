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
if (one("#infraPicker").value !== "example.test" || mapText().includes("www.example.test") || !mapText().includes("Cloudflare · inferred") || !mapText().includes("No saved address") || !mapText().includes("192.0.2.10")) throw Error("Main dependencies " + mapText());
button("#infrastructure", "Show all").click();
if (!mapText().includes("Shared target") || !mapText().includes("Loop") || !mapText().includes("www.example.test")) throw Error("Shared or circular route " + mapText());
const alias = [...document.querySelectorAll('.infraEdge[role="button"]')].find(e => e.getAttribute("aria-label").startsWith("www.example.test CNAME"));
alias.dispatchEvent(new MouseEvent("click"));
button("#infrastructure", "Paths").click();
if (!one('.infraRow [aria-pressed="true"]') || !one("#infraEvidence").textContent.includes("www.example.test → edge.example.net")) throw Error("Path selection");
one("#infraSearch").value = "www";
one("#infraSearch").dispatchEvent(new Event("input"));
if (mapText().includes("loop.example.test") || !mapText().includes("192.0.2.24")) throw Error("Filter");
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
open("dashboard");
await waitFor("No saved domains", () => button("#dashboard","Open Saved domains") && !one("#dashboardPicker"));
return "Navigation, lookup, history, JSON export, legacy evidence, saved domains, dashboard and infrastructure passed";
"""#

final class Smoke: NSObject, WKNavigationDelegate {
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.callAsyncJavaScript(script, arguments: [:], in: nil, in: .page) { result in
            switch result {
            case .success(let value):
                print(value ?? "")
                exit(0)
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
let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1200, height: 850), configuration: config)
let delegate = Smoke()
view.navigationDelegate = delegate
view.load(URLRequest(url: URL(string: CommandLine.arguments[1])!))
DispatchQueue.main.asyncAfter(deadline: .now() + 45) { print("WebKit timed out during", view.title ?? "load"); exit(1) }
app.run()
