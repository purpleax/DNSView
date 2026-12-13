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
    var changeIDs: [Int64] = []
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
            out.append(Alert(id: "change-\(c.id)", title: what, body: body, tab: "watch", changeIDs: [c.id]))
        }
        let rest = pending.count - out.count
        if rest > 0 {
            let names = Set(pending.dropFirst(limit).map(\.name)).sorted().prefix(3).joined(separator: ", ")
            out.append(Alert(
                id: "changes-more-\(pending.last?.id ?? 0)",
                title: rest == 1 ? "1 more watched name changed" : "\(rest) more changes to watched names",
                body: "Including \(names). The Watch tab has the full change log.",
                tab: "watch", changeIDs: pending.dropFirst(limit).map(\.id)))
        }
        return out
    }

    static func regional(_ job: RegionalJob?) -> Alert? {
        guard let job, job.status == "done", !job.notified,
              let round = job.rounds.last, round.probeAnswered > 0 else { return nil }
        return Alert(
            id: "regional-\(job.started)",
            title: "\(job.name) \(job.type ?? "A") matches at responding locations",
            body: "\(round.probeAnswered) of \(round.probeRequested) regional probes answered. All usable replies match \(job.expected).",
            tab: "propagation")
    }
}

/// Keep accepted submissions until the engine stops returning them.
/// A lost acknowledgement should retry the API call, never the banner.
@MainActor
final class NotificationDelivery {
    private var accepted = Set<Int64>()
    private var acceptedRun: String?
    private let log = Logger(subsystem: "me.pm.guybrown.dnsview", category: "notifications")

    // An unanswered permission prompt leaves work pending. With notifications
    // disabled, consume changes silently so enabling them won't replay history.
    private func submit(_ alert: Alert, allowed: Bool?, post: (Alert) async throws -> Void) async -> Bool {
        guard let allowed, !Task.isCancelled else { return false }
        guard allowed else { return true }
        do {
            try await post(alert)
            return true
        } catch {
            log.error("Notification submission failed. Will retry on the next poll.")
            return false
        }
    }

    func watch(_ changes: [WatchChange], allowed: Bool?, post: (Alert) async throws -> Void) async -> [Int64] {
        let pending = changes.filter { !$0.notified }
        accepted.formIntersection(pending.map(\.id))
        let remaining = pending.filter { !accepted.contains($0.id) }
        for alert in AlertPlanner.changes(remaining) {
            if await submit(alert, allowed: allowed, post: post) {
                accepted.formUnion(alert.changeIDs)
            }
        }
        return accepted.sorted()
    }

    func regional(_ job: RegionalJob, allowed: Bool?, post: (Alert) async throws -> Void) async -> Bool {
        guard let alert = AlertPlanner.regional(job) else { return false }
        if acceptedRun == job.started { return true }
        guard await submit(alert, allowed: allowed, post: post) else { return false }
        acceptedRun = job.started
        return true
    }
}

/// Posts system notifications and acknowledges accepted submissions.
@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    /// Called when a notification is clicked, with the tab to show.
    var onOpen: ((String) -> Void)?

    private var center: UNUserNotificationCenter { .current() }

    func activate() {
        center.delegate = self
    }

    private let delivery = NotificationDelivery()
    private var checking = false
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
                Task {
                    defer { self.asking = false }
                    do { _ = try await self.center.requestAuthorization(options: [.alert, .sound]) }
                    catch { self.log.error("Could not request notification permission.") }
                }
            }
            return nil
        default:
            return false
        }
    }

    private func post(_ alert: Alert) async throws {
        let content = UNMutableNotificationContent()
        content.title = alert.title
        content.body = alert.body
        content.sound = .default
        content.userInfo = ["tab": alert.tab]
        try await center.add(UNNotificationRequest(identifier: alert.id, content: content, trigger: nil))
    }

    func check(_ client: EngineClient, watch: WatchView) async {
        guard !checking, !Task.isCancelled else { return }
        checking = true
        defer { checking = false }

        let changes = watch.changes ?? []
        let permission = changes.isEmpty ? nil : await allowed()
        let ids = await delivery.watch(changes, allowed: permission, post: post)
        // An empty IDs list would mark the entire change log as notified.
        if !ids.isEmpty {
            do { try await client.post("api/watch", ["action": "notified", "ids": ids]) }
            catch { log.error("Could not acknowledge watch notifications. Will retry.") }
        }
        guard let view: RegionalView = try? await client.get("api/propagation"),
              let job = view.job, job.status == "done", !job.notified else { return }
        if await delivery.regional(job, allowed: allowed(), post: post) {
            do { try await client.post("api/propagation", ["action": "notified", "started": job.started]) }
            catch { log.error("Could not acknowledge propagation notification. Will retry.") }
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
