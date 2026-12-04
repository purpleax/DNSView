import Foundation
import UserNotifications
import os

/// One system notification to show.
struct Alert: Equatable, Sendable {
    let id: String
    let title: String
    let body: String
    /// The tab of the page the notification opens.
    let tab: String
}

/// Turns what the engine reports into the notifications to show. It holds
/// no state: the engine records which changes have been notified.
enum AlertPlanner {
    /// How many separate change notifications one check may post; the rest
    /// are folded into a single summary.
    static let limit = 4

    static func describe(status: String?, values: [String]?) -> String {
        if let values, !values.isEmpty { return values.joined(separator: ", ") }
        switch status {
        case "NXDOMAIN": return "the name does not exist"
        case "NODATA": return "no records of this type"
        case .some(let s) where !s.isEmpty: return s
        default: return "nothing"
        }
    }

    static func changes(_ all: [WatchChange]) -> [Alert] {
        let pending = all.filter { !$0.notified }.sorted { $0.id < $1.id }
        var out: [Alert] = []
        for c in pending.prefix(limit) {
            let what = c.type == "EXPIRY" ? "\(c.name): registration changed" : "\(c.name) \(c.type) changed"
            let body = "Was: \(describe(status: c.beforeStatus, values: c.before)). Now: \(describe(status: c.afterStatus, values: c.after))."
            out.append(Alert(id: "change-\(c.id)", title: what, body: body, tab: "watch"))
        }
        let rest = pending.count - out.count
        if rest > 0 {
            let names = Set(pending.dropFirst(limit).map(\.name)).sorted().prefix(3).joined(separator: ", ")
            out.append(Alert(
                id: "changes-more-\(pending.last?.id ?? 0)",
                title: rest == 1 ? "1 more watched name changed" : "\(rest) more changes to watched names",
                body: "Including \(names). The Watch tab has the full change log.",
                tab: "watch"))
        }
        return out
    }

    static func regional(_ job: RegionalJob?) -> Alert? {
        guard let job, job.status == "done", !job.notified else { return nil }
        return Alert(
            id: "regional-\(job.name)-\(job.expected)",
            title: "\(job.name) \(job.type ?? "A") has propagated",
            body: "Every vantage point that answered returns \(job.expected).",
            tab: "propagation")
    }
}

/// Posts system notifications for watch changes and a finished regional
/// propagation run, then tells the engine they were shown.
@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    /// Called when a notification is clicked, with the tab to show.
    var onOpen: ((String) -> Void)?

    private var center: UNUserNotificationCenter { .current() }

    func activate() {
        center.delegate = self
    }

    private var asking = false
    /// Says in the system log what happened to a notification; never its content.
    private let log = Logger(subsystem: "me.pm.guybrown.dnsview", category: "notifications")

    /// Whether notifications may be shown: true, false, or nil while macOS
    /// is still waiting for the answer to its permission question. The
    /// question is asked the first time there is something to say, and is
    /// not waited for, so an unanswered prompt never holds anything up.
    private func allowed() async -> Bool? {
        switch await center.notificationSettings().authorizationStatus {
        case .authorized, .provisional:
            return true
        case .notDetermined:
            if !asking {
                asking = true
                Task { _ = try? await self.center.requestAuthorization(options: [.alert, .sound]) }
            }
            return nil
        default:
            return false
        }
    }

    private func post(_ alert: Alert) async {
        let content = UNMutableNotificationContent()
        content.title = alert.title
        content.body = alert.body
        content.sound = .default
        content.userInfo = ["tab": alert.tab]
        try? await center.add(UNNotificationRequest(identifier: alert.id, content: content, trigger: nil))
    }

    /// One check: asks the local engine what is new and notifies about it.
    /// While the permission question is unanswered nothing is marked, so
    /// the notification is shown once it is allowed. When notifications are
    /// switched off a change is still marked as notified, so turning them on
    /// later does not replay old changes; the Watch tab still shows them.
    func check(_ client: EngineClient, watch: WatchView) async {
        let alerts = AlertPlanner.changes(watch.changes ?? [])
        if !alerts.isEmpty, let ok = await allowed() {
            if ok {
                for a in alerts { await post(a) }
                log.notice("posted \(alerts.count) watch notifications")
            } else {
                log.notice("notifications are switched off for dnsview; \(alerts.count) not shown")
            }
            let ids = (watch.changes ?? []).filter { !$0.notified }.map(\.id)
            _ = try? await client.post("api/watch", ["action": "notified", "ids": ids])
        }
        if let view: RegionalView = try? await client.get("api/propagation"), let alert = AlertPlanner.regional(view.job),
           let ok = await allowed() {
            if ok { await post(alert) }
            log.notice("propagation finished; notification \(ok ? "posted" : "not shown, notifications are off")")
            _ = try? await client.post("api/propagation", ["action": "notified"])
        }
    }

    // Show the banner even while dnsview is the front app.
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound, .list]
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let tab = response.notification.request.content.userInfo["tab"] as? String ?? "watch"
        await MainActor.run { self.onOpen?(tab) }
    }
}
