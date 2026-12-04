import SwiftUI

/// One finished quick lookup, as the menu bar lists it.
struct QuickResult: Identifiable, Equatable, Sendable {
    let id = UUID()
    let name: String
    let type: String
    let at: Date
    let lines: [String]
    let failed: Bool

    static func == (a: QuickResult, b: QuickResult) -> Bool { a.id == b.id }
}

enum QuickLookup {
    /// How many results the menu keeps.
    static let kept = 5

    /// Splits what was typed into a name and a record type: "example.com"
    /// or "example.com MX". The engine validates the name itself.
    static func parse(_ text: String) -> (name: String, type: String)? {
        let parts = text.split(whereSeparator: \.isWhitespace).map(String.init)
        guard let name = parts.first, parts.count <= 2 else { return nil }
        return (name, parts.count == 2 ? parts[1].uppercased() : "A")
    }

    /// Reduces a lookup result to the few lines the menu shows.
    static func summarise(_ result: LookupResult, name: String, type: String, at: Date = Date()) -> QuickResult {
        let queries = result.queries ?? []
        if let failure = queries.compactMap(\.error).first(where: { !$0.isEmpty }), queries.allSatisfy({ ($0.answers ?? []).isEmpty }) {
            return QuickResult(name: name, type: type, at: at, lines: [failure], failed: true)
        }
        let answers = queries.flatMap { $0.answers ?? [] }
        var lines = answers.filter { $0.type == type }.map(\.data)
        if lines.isEmpty { lines = answers.map { "\($0.type) \($0.data)" } }
        if lines.isEmpty {
            let gone = queries.contains { $0.rcode == "NXDOMAIN" }
            let other = queries.compactMap(\.rcode).first { $0 != "NOERROR" && $0 != "NXDOMAIN" }
            lines = [gone ? "The name does not exist" : other.map { "The resolver answered \($0)" } ?? "No records of this type"]
        }
        return QuickResult(name: name, type: type, at: at, lines: lines, failed: false)
    }
}

/// What the menu bar says about the watch list.
struct WatchStatus: Equatable, Sendable {
    var watched = 0
    var failing = 0
    var paused = 0
    var unseen = 0

    init() {}

    init(_ view: WatchView) {
        let entries = view.entries ?? []
        watched = entries.count
        paused = entries.filter(\.paused).count
        failing = entries.filter { !$0.paused && !($0.error ?? "").isEmpty }.count
        unseen = view.unseen
    }

    var text: String {
        if watched == 0 { return "Nothing is being watched" }
        var parts = [watched == 1 ? "1 name watched" : "\(watched) names watched"]
        if unseen > 0 { parts.append(unseen == 1 ? "1 change not looked at" : "\(unseen) changes not looked at") }
        if failing > 0 { parts.append(failing == 1 ? "1 check failing" : "\(failing) checks failing") }
        if paused > 0 { parts.append("\(paused) paused") }
        return parts.joined(separator: " · ")
    }
}

/// The menu bar icon. It also keeps hold of the action that opens the main
/// window, because this view exists for as long as the app runs.
struct MenuBarLabel: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        HStack(spacing: 3) {
            Image(systemName: "network")
            if model.watch.unseen > 0 { Text("\(model.watch.unseen)") }
        }
        .accessibilityLabel(model.watch.unseen > 0 ? "dnsview, \(model.watch.unseen) changes not looked at" : "dnsview")
        .task { model.openWindow = { openWindow(id: "main") } }
    }
}

/// The panel under the menu bar icon: a quick lookup, the last few results,
/// the watch list's status and a button that opens the window.
struct MenuBarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @FocusState private var focused: Bool

    private var ready: Bool {
        if case .ready = model.phase { return true }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                TextField("Name or IP, then a type if not A", text: $text)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .focused($focused)
                    .onSubmit(run)
                    .accessibilityLabel("Quick lookup")
                Button("Look up", action: run)
                    .disabled(!ready || model.lookupBusy || text.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            Text("Sent to this Mac's own resolver and nowhere else.")
                .font(.caption).foregroundStyle(.secondary)

            if let problem = model.lookupProblem {
                Text(problem).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            if model.lookupBusy { ProgressView().controlSize(.small) }

            if !model.recent.isEmpty {
                Divider()
                ForEach(model.recent) { r in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack {
                            Text("\(r.name) \(r.type)").font(.callout.weight(.semibold))
                            Spacer()
                            Text(r.at, style: .time).font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(Array(r.lines.prefix(4).enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(.callout, design: .monospaced))
                                .foregroundStyle(r.failed ? Color.red : Color.primary)
                                .textSelection(.enabled)
                                .lineLimit(2)
                        }
                        if r.lines.count > 4 {
                            Text("and \(r.lines.count - 4) more").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Divider()
            switch model.phase {
            case .starting:
                Text("Starting the engine…").font(.callout).foregroundStyle(.secondary)
            case .failed(let why):
                Text(why).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            case .ready:
                Label(model.watch.text, systemImage: model.watch.unseen > 0 ? "bell.badge" : "eye")
                    .font(.callout)
            }

            HStack {
                Button("Open dnsview") {
                    dismiss()
                    model.showMain(tab: model.watch.unseen > 0 ? "watch" : nil)
                }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
        }
        .padding(12)
        .frame(width: 340)
        .onAppear {
            focused = true
            Task { await model.refreshStatus() }
        }
    }

    private func run() {
        let asked = text
        Task { await model.quickLookup(asked) }
    }
}
