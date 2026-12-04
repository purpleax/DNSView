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
        XCTAssertEqual(alerts, [Alert(id: "change-2", title: "example.test A changed", body: "Was: 192.0.2.1. Now: 192.0.2.2, 192.0.2.3.", tab: "watch")])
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

    func testRegionalRunNotifiesOnceWhenDone() {
        let done = RegionalJob(name: "example.test", type: "A", expected: "192.0.2.9", status: "done", notified: false)
        XCTAssertEqual(AlertPlanner.regional(done)?.title, "example.test A has propagated")
        XCTAssertNil(AlertPlanner.regional(RegionalJob(name: "example.test", type: "A", expected: "x", status: "done", notified: true)))
        XCTAssertNil(AlertPlanner.regional(RegionalJob(name: "example.test", type: "A", expected: "x", status: "waiting", notified: false)))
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
}
