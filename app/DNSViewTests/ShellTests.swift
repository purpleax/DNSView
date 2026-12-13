import XCTest
@testable import DNSView

/// Tests for the parts of the shell that can be checked without the engine
/// or the network.
final class ShellTests: XCTestCase {
    // MARK: launch token and port

    func testTokenIsLongRandomHex() {
        let a = EngineProcess.makeToken(), b = EngineProcess.makeToken()
        XCTAssertEqual(a.count, 64)
        XCTAssertTrue(a.allSatisfy { $0.isHexDigit })
        XCTAssertNotEqual(a, b)
    }

    func testFreePortIsOnLoopbackAndUsable() throws {
        let port = try EngineProcess.freePort()
        XCTAssertGreaterThan(port, 1023)
        XCTAssertEqual(Endpoint(port: port, token: "t").base.absoluteString, "http://127.0.0.1:\(port)/")
    }

    // MARK: credentials

    func testCredentialsJSONMatchesTheEngineContract() throws {
        let both = Credentials(porkbunKey: "pk1_a\"b", porkbunSecret: "sk1_c\\d", globalpingToken: "gp")
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: both.engineJSON()) as? [String: [String: String]])
        XCTAssertEqual(obj, ["porkbun": ["api_key": "pk1_a\"b", "secret_key": "sk1_c\\d"], "globalping": ["token": "gp"]])
    }

    func testCredentialsJSONLeavesOutWhatIsNotSet() {
        XCTAssertEqual(String(decoding: Credentials().engineJSON(), as: UTF8.self), "{}")
        // A key without its secret is not a provider.
        XCTAssertEqual(String(decoding: Credentials(porkbunKey: "pk1_x").engineJSON(), as: UTF8.self), "{}")
        XCTAssertEqual(String(decoding: Credentials(globalpingToken: "t").engineJSON(), as: UTF8.self), #"{"globalping":{"token":"t"}}"#)
    }

    func testKeychainRoundTrip() throws {
        let store = KeychainStore(service: "me.pm.guybrown.dnsview.tests." + UUID().uuidString)
        defer { try? store.save(Credentials()) }
        XCTAssertEqual(try store.load(), Credentials())
        let made = Credentials(porkbunKey: "pk1_test", porkbunSecret: "sk1_test", globalpingToken: "token")
        try store.save(made)
        XCTAssertEqual(try store.load(), made)
        try store.write(KeychainStore.porkbunKey, "pk1_changed")
        XCTAssertEqual(try store.read(KeychainStore.porkbunKey), "pk1_changed")
        try store.save(Credentials())
        XCTAssertEqual(try store.load(), Credentials())
    }

    // MARK: notifications

    private func change(_ id: Int64, _ name: String = "example.test", type: String = "A", notified: Bool = false) -> WatchChange {
        WatchChange(id: id, name: name, type: type, beforeStatus: "NOERROR", before: ["192.0.2.1"], afterStatus: "NOERROR", after: ["192.0.2.2", "192.0.2.3"], notified: notified)
    }

    func testOnlyChangesNotYetNotifiedAreAnnounced() {
        let alerts = AlertPlanner.changes([change(1, notified: true), change(2)])
        XCTAssertEqual(alerts, [Alert(id: "change-2", title: "example.test A changed", body: "Was: 192.0.2.1. Now: 192.0.2.2, 192.0.2.3.", tab: "watch", changeIDs: [2])])
        XCTAssertTrue(AlertPlanner.changes([change(1, notified: true)]).isEmpty)
    }

    func testManyChangesAreFoldedIntoASummary() {
        let alerts = AlertPlanner.changes((1...9).map { change(Int64($0), "host\($0).test") })
        XCTAssertEqual(alerts.count, AlertPlanner.limit + 1)
        XCTAssertEqual(alerts.last?.title, "5 more changes to watched names")
        XCTAssertEqual(Set(alerts.map(\.id)).count, alerts.count)
    }

    func testChangeWording() {
        XCTAssertEqual(AlertPlanner.describe(status: "NXDOMAIN", values: nil), "the name does not exist")
        XCTAssertEqual(AlertPlanner.describe(status: "NODATA", values: []), "no records of this type")
        let expiry = WatchChange(id: 3, name: "example.test", type: "EXPIRY", beforeStatus: "REGISTERED", before: ["expires 2027-01-01"], afterStatus: "REGISTERED", after: ["expires 2028-01-01"], notified: false)
        XCTAssertEqual(AlertPlanner.changes([expiry]).first?.title, "example.test: registration changed")
    }

    @MainActor
    func testWatchRetrySkipsAcceptedBanners() async {
        let delivery = NotificationDelivery()
        let batch = (1...7).map { change(Int64($0)) }
        var posted: [String] = []
        let first = await delivery.watch(batch, allowed: true) { alert in
            posted.append(alert.id)
            if alert.id == "change-2" { throw URLError(.timedOut) }
        }
        XCTAssertEqual(first, [1, 3, 4, 5, 6, 7])
        XCTAssertEqual(posted.count, 5)
        // The engine missed our acknowledgement and sends the full batch again.
        posted.removeAll()
        let retry = await delivery.watch(batch, allowed: true) { posted.append($0.id) }
        XCTAssertEqual(posted, ["change-2"])
        XCTAssertEqual(retry, [1, 2, 3, 4, 5, 6, 7])
    }

    @MainActor
    func testFailedSummaryAndNotificationPermissions() async {
        let delivery = NotificationDelivery()
        let batch = (1...6).map { change(Int64($0)) }
        let waiting = await delivery.watch(batch, allowed: nil) { _ in XCTFail() }
        XCTAssertTrue(waiting.isEmpty)
        let ids = await delivery.watch(batch, allowed: true) { alert in
            if alert.changeIDs.count > 1 { throw URLError(.timedOut) }
        }
        XCTAssertEqual(ids, [1, 2, 3, 4])
        let silenced = await delivery.watch(Array(batch.suffix(2)), allowed: false) { _ in XCTFail() }
        XCTAssertEqual(silenced, [5, 6])
        let retry = await delivery.watch(Array(batch.suffix(2)), allowed: true) { _ in XCTFail() }
        XCTAssertEqual(retry, [5, 6])
    }

    @MainActor
    func testRegionalRetryIsScopedToRun() async {
        let delivery = NotificationDelivery()
        func job(_ started: String) -> RegionalJob {
            RegionalJob(started: started, rounds: [.init(probeAnswered: 3, probeRequested: 20)],
                        name: "example.test", type: "A", expected: "192.0.2.9", status: "done", notified: false)
        }
        let failed = await delivery.regional(job("first"), allowed: true) { _ in throw URLError(.timedOut) }
        XCTAssertFalse(failed)
        var posted: [String] = []
        for run in ["first", "first", "second"] {
            let accepted = await delivery.regional(job(run), allowed: true) { posted.append($0.id) }
            XCTAssertTrue(accepted)
        }
        XCTAssertEqual(posted, ["regional-first", "regional-second"])
        let disabled = await delivery.regional(job("third"), allowed: false) { _ in XCTFail() }
        XCTAssertTrue(disabled)
    }

    func testRegionalRunNotifiesOnceWhenDone() throws {
        func alert(_ status: String, replies: Int, notified: Bool = false) throws -> Alert? {
            let json = """
            {"started":"2026-12-13T00:00:00Z","name":"example.test","type":"A","expected":"192.0.2.9","status":"\(status)","notified":\(notified),
             "rounds":[{"probe_answered":1,"probe_requested":20},{"probe_answered":\(replies),"probe_requested":20}]}
            """
            return AlertPlanner.regional(try JSONDecoder().decode(RegionalJob.self, from: Data(json.utf8)))
        }
        let done = try XCTUnwrap(alert("done", replies: 2))
        XCTAssertEqual(done.title, "example.test A matches at responding locations")
        XCTAssertTrue(done.body.contains("2 of 20 regional probes answered"))
        XCTAssertNil(try alert("done", replies: 0))
        XCTAssertNil(try alert("done", replies: 2, notified: true))
        XCTAssertNil(try alert("waiting", replies: 0))
        XCTAssertNil(try alert("waiting", replies: 2))
        XCTAssertNil(AlertPlanner.regional(nil))
    }

    // MARK: engine JSON and event stream

    func testEventStreamParsing() {
        var p = EventParser()
        XCTAssertNil(p.feed("event: query"))
        XCTAssertEqual(p.feed(#"data: {"a":1}"#), ServerEvent(name: "query", data: #"{"a":1}"#))
        XCTAssertNil(p.feed(": comment"))
        XCTAssertEqual(p.feed("data: x"), ServerEvent(name: "message", data: "x"))
    }

    func testWatchViewDecodesTheEngineShape() throws {
        let json = #"{"entries":[{"id":1,"name":"a.test","type":"A","source":"system","paused":false,"error":"timed out","values":null},{"id":2,"name":"b.test","type":"MX","paused":true,"error":""}],"changes":null,"unseen":2,"unnotified":0,"interval_min":15}"#
        let view = try JSONDecoder().decode(WatchView.self, from: Data(json.utf8))
        let status = WatchStatus(view)
        XCTAssertEqual(status.text, "2 names watched · 2 changes not looked at · 1 check failing · 1 paused")
        XCTAssertEqual(WatchStatus().text, "Nothing is being watched")
    }

    // MARK: quick lookup

    func testQuickLookupParsing() {
        XCTAssertEqual(QuickLookup.parse("example.com")?.type, "A")
        XCTAssertEqual(QuickLookup.parse("  example.com   mx ")?.name, "example.com")
        XCTAssertEqual(QuickLookup.parse("example.com mx")?.type, "MX")
        XCTAssertNil(QuickLookup.parse(""))
        XCTAssertNil(QuickLookup.parse("a b c"))
    }

    func testQuickLookupSummary() throws {
        func result(_ json: String) throws -> LookupResult { try JSONDecoder().decode(LookupResult.self, from: Data(json.utf8)) }
        let ok = try result(#"{"target":"a.test","queries":[{"question":"a.test. IN A","rcode":"NOERROR","answers":[{"name":"a.test.","ttl":60,"class":"IN","type":"CNAME","data":"b.test."},{"name":"b.test.","ttl":60,"class":"IN","type":"A","data":"192.0.2.1"}]}]}"#)
        XCTAssertEqual(QuickLookup.summarise(ok, name: "a.test", type: "A").lines, ["192.0.2.1"])
        let gone = try result(#"{"target":"a.test","queries":[{"question":"a.test. IN A","rcode":"NXDOMAIN","answers":null}]}"#)
        XCTAssertEqual(QuickLookup.summarise(gone, name: "a.test", type: "A").lines, ["The name does not exist"])
        let failed = try result(#"{"target":"a.test","queries":[{"question":"a.test. IN A","rcode":"","answers":[],"error":"no answer from 192.0.2.53: timed out"}]}"#)
        let summary = QuickLookup.summarise(failed, name: "a.test", type: "A")
        XCTAssertTrue(summary.failed)
        XCTAssertEqual(summary.lines, ["no answer from 192.0.2.53: timed out"])
        let empty = try result(#"{"target":"a.test","queries":[{"question":"a.test. IN MX","rcode":"NOERROR","answers":[]}]}"#)
        XCTAssertEqual(QuickLookup.summarise(empty, name: "a.test", type: "MX").lines, ["No records of this type"])
    }

    // MARK: command-line tool

    func testInstallScriptQuotesThePath() {
        XCTAssertEqual(CommandLineTool.literal(#"/A "b"\c"#), #""/A \"b\"\\c""#)
        let script = CommandLineTool.script(binary: "/Applications/My Apps/DNSView.app/Contents/Helpers/dnsview")
        XCTAssertTrue(script.contains(#"quoted form of "/Applications/My Apps/DNSView.app/Contents/Helpers/dnsview""#))
        XCTAssertTrue(script.contains("/bin/ln -sfn"))
        XCTAssertTrue(script.hasSuffix("with administrator privileges"))
    }

    // MARK: updates

    func testVersionsCompareByNumber() throws {
        let v = { (t: String) in try XCTUnwrap(AppVersion(t)) }
        XCTAssertTrue(try v("1.1.2") < v("1.2.0"))
        XCTAssertTrue(try v("1.9") < v("1.10"))
        XCTAssertTrue(try v("v1.2.0") == v("1.2"))
        XCTAssertFalse(try v("2.0.0") < v("1.99.99"))
        XCTAssertEqual(try v("v1.2.0").description, "1.2.0")
        for bad in ["", "v", "1..2", "1.2.x", "1.2.3.4.5", "-1", "1.2 beta", "9999999"] {
            XCTAssertNil(AppVersion(bad), bad)
        }
    }

    private func release(_ assets: String, tag: String = "v1.2.0", draft: Bool = false) throws -> ReleaseInfo {
        let json = #"{"tag_name":"\#(tag)","name":"dnsview","body":"Notes","html_url":"https://github.com/purpleax/DNSView/releases/tag/\#(tag)","draft":\#(draft),"prerelease":false,"assets":[\#(assets)]}"#
        return try JSONDecoder().decode(ReleaseInfo.self, from: Data(json.utf8))
    }

    func testOnlyTheReleasesOwnDiskImageIsAccepted() throws {
        let good = #"{"name":"DNSView-1.2.0.dmg","browser_download_url":"https://github.com/purpleax/DNSView/releases/download/v1.2.0/DNSView-1.2.0.dmg","size":13000000,"digest":"sha256:ab"}"#
        let r = try release(good)
        XCTAssertEqual(r.version, AppVersion("1.2.0"))
        XCTAssertEqual(Updates.diskImage(in: r)?.size, 13_000_000)
        XCTAssertEqual(Updates.page(of: r)?.host, "github.com")
        for bad in [
            #"{"name":"DNSView-1.2.0.dmg","browser_download_url":"https://example.com/purpleax/DNSView/releases/download/v1.2.0/DNSView-1.2.0.dmg","size":1}"#,
            #"{"name":"DNSView-1.2.0.dmg","browser_download_url":"http://github.com/purpleax/DNSView/releases/download/v1.2.0/DNSView-1.2.0.dmg","size":1}"#,
            #"{"name":"DNSView-1.2.0.dmg","browser_download_url":"https://github.com/someone/else/releases/download/v1.2.0/DNSView-1.2.0.dmg","size":1}"#,
            #"{"name":"DNSView-9.9.9.dmg","browser_download_url":"https://github.com/purpleax/DNSView/releases/download/v1.2.0/DNSView-9.9.9.dmg","size":1}"#,
            #"{"name":"Other.zip","browser_download_url":"https://github.com/purpleax/DNSView/releases/download/v1.2.0/Other.zip","size":1}"#,
        ] {
            XCTAssertNil(Updates.diskImage(in: try release(bad)), bad)
        }
        XCTAssertNil(Updates.diskImage(in: try release(good, tag: "nightly")))
    }

    func testSignatureRequirementNamesTheTeamAndNotarisation() {
        XCTAssertEqual(Updates.requirement(team: "ABCDE12345", app: true),
            #"anchor apple generic and identifier "me.pm.guybrown.dnsview" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "ABCDE12345" and notarized"#)
        XCTAssertFalse(Updates.requirement(team: "ABCDE12345", app: false)!.contains("identifier"))
        for bad in ["", "SHORT", #"ABCDE1234""#, "ABCDE 2345", #"A" or anchor apple or "B"#] {
            XCTAssertNil(Updates.requirement(team: bad, app: true), bad)
        }
    }

    /// An app signed only for this Mac, which is what hosts these tests,
    /// never passes as an update.
    func testAnUnnotarisedAppIsRefused() throws {
        let rule = try XCTUnwrap(Updates.requirement(team: "ABCDE12345", app: true))
        XCTAssertThrowsError(try Updates.verify(Bundle.main.bundleURL, requirement: rule))
        XCTAssertThrowsError(try Updates.verify(URL(fileURLWithPath: "/bin/ls"), requirement: rule))
    }

    /// The real signed and notarised build, when "make sign" has made one,
    /// passes for its own team and for no other.
    func testTheNotarisedBuildPassesOnlyForItsOwnTeam() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let app = root.appendingPathComponent("build/DNSView.app")
        guard let team = Updates.team(at: app), let rule = Updates.requirement(team: team, app: true) else {
            throw XCTSkip("no Developer ID build at build/DNSView.app")
        }
        do {
            try Updates.verify(app, requirement: rule)
        } catch {
            throw XCTSkip("build/DNSView.app is signed but not notarised: \(error.localizedDescription)")
        }
        let other = try XCTUnwrap(Updates.requirement(team: "ABCDE12345", app: true))
        XCTAssertThrowsError(try Updates.verify(app, requirement: other))
        XCTAssertNotNil(Updates.version(ofApp: app))
    }

    func testAnAppRunningFromItsDownloadCannotReplaceItself() {
        XCTAssertNotNil(Updates.blocker(for: URL(fileURLWithPath: "/private/var/folders/x/AppTranslocation/ABC/d/DNSView.app")))
        XCTAssertNotNil(Updates.blocker(for: URL(fileURLWithPath: "/Volumes/DNSView 1.2.0/DNSView.app")))
        XCTAssertNotNil(Updates.blocker(for: URL(fileURLWithPath: "/usr/bin/DNSView.app")))
        XCTAssertNil(Updates.blocker(for: FileManager.default.temporaryDirectory.appendingPathComponent("DNSView.app")))
    }

    func testChecksumAndRelaunchCommand() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data("abc".utf8).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        XCTAssertEqual(try Updates.sha256(of: file), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        let args = Updates.relaunchArguments(pid: 42, app: URL(fileURLWithPath: "/Applications/My Apps/DNSView.app"))
        // The path is passed as an argument, never pasted into the command.
        XCTAssertEqual(Array(args.suffix(3)), ["sh", "42", "/Applications/My Apps/DNSView.app"])
        XCTAssertFalse(args[1].contains("My Apps"))
    }

    /// The whole update against the real release on GitHub: ask for the
    /// latest release, download its disk image, check it and put it in place
    /// of a copy of the app. It contacts GitHub, so it runs only when asked:
    ///
    ///     TEST_RUNNER_DNSVIEW_LIVE_UPDATE_TEST=<folder holding a signed DNSView.app> make app-test
    func testLiveUpdateReplacesACopyOfTheApp() async throws {
        guard let folder = ProcessInfo.processInfo.environment["DNSVIEW_LIVE_UPDATE_TEST"], !folder.isEmpty else {
            throw XCTSkip("set DNSVIEW_LIVE_UPDATE_TEST to run the live update")
        }
        let app = URL(fileURLWithPath: folder).appendingPathComponent("DNSView.app")
        let team = try XCTUnwrap(Updates.team(at: app), "the copy at \(app.path) is not signed by a team")
        let before = try XCTUnwrap(Updates.version(ofApp: app))

        let release = try await Updates.latest()
        let version = try XCTUnwrap(release.version)
        let asset = try XCTUnwrap(Updates.diskImage(in: release))
        let image = try await Updates.download(asset)
        defer { try? FileManager.default.removeItem(at: image.deletingLastPathComponent()) }

        // Not newer than what is "running": refused, and nothing is replaced.
        XCTAssertThrowsError(try Updates.install(image: image, expecting: version, newerThan: version, team: team, over: app))
        // Another team: refused.
        XCTAssertThrowsError(try Updates.install(image: image, expecting: version, newerThan: AppVersion("0.0.1")!, team: "ABCDE12345", over: app))
        XCTAssertEqual(Updates.version(ofApp: app), before)

        try Updates.install(image: image, expecting: version, newerThan: AppVersion("0.0.1")!, team: team, over: app)
        XCTAssertEqual(Updates.version(ofApp: app), version)
        try Updates.verify(app, requirement: try XCTUnwrap(Updates.requirement(team: team, app: true)))
        print("LIVE UPDATE: \(before) replaced by \(version) at \(app.path)")
    }
}
