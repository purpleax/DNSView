import AppKit
import SwiftUI
import WebKit

/// The app's state: the engine, what the menu bar shows, and the timers.
/// The shell holds no DNS logic; everything it knows it asks the engine.
@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        case starting
        case ready(Endpoint)
        case failed(String)
    }

    static let shared = AppModel()

    /// How often the shell asks the local engine for watch changes and a
    /// finished propagation run. Only the engine on this Mac is asked.
    static let pollSeconds: UInt64 = 30

    var phase: Phase = .starting
    var recent: [QuickResult] = []
    var lookupBusy = false
    var lookupProblem: String?
    var watch = WatchStatus()
    var saved = Credentials()

    @ObservationIgnored var openWindow: (() -> Void)?
    @ObservationIgnored weak var webView: WKWebView?
    @ObservationIgnored private var pendingTab: String?
    @ObservationIgnored private var poller: Task<Void, Never>?
    @ObservationIgnored private var generation = 0

    @ObservationIgnored let engine = EngineProcess()
    @ObservationIgnored let keychain = KeychainStore()
    @ObservationIgnored let notifier = Notifier()

    /// True while the unit tests are hosted in the app: nothing is started.
    static let underTest = ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil

    var client: EngineClient? {
        if case .ready(let endpoint) = phase { return EngineClient(endpoint: endpoint) }
        return nil
    }

    func start() async {
        generation += 1
        let mine = generation
        phase = .starting
        notifier.activate()
        notifier.onOpen = { [weak self] tab in self?.showMain(tab: tab) }
        engine.onUnexpectedExit = { [weak self] why in
            Task { @MainActor in
                guard let self, mine == self.generation else { return }
                self.poller?.cancel()
                self.phase = .failed("The engine stopped unexpectedly" + (why.isEmpty ? "." : ": \(why)"))
            }
        }
        do {
            // The secrets go from the Keychain to the engine's standard
            // input and are not kept by the shell beyond "is one set".
            let credentials = (try? keychain.load()) ?? Credentials()
            saved = Credentials(
                porkbunKey: credentials.hasProvider ? "set" : "",
                porkbunSecret: credentials.hasProvider ? "set" : "",
                globalpingToken: credentials.hasGlobalping ? "set" : "")
            let endpoint = try await engine.start(credentials: credentials.engineJSON())
            guard mine == generation else { return }
            phase = .ready(endpoint)
            startPolling()
        } catch {
            guard mine == generation else { return }
            phase = .failed(error.localizedDescription)
        }
    }

    func restart() async {
        poller?.cancel()
        generation += 1
        engine.stop()
        await start()
    }

    func shutdown() {
        poller?.cancel()
        generation += 1
        engine.stop()
    }

    private func startPolling() {
        poller?.cancel()
        poller = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshStatus(notify: true)
                try? await Task.sleep(nanoseconds: Self.pollSeconds * 1_000_000_000)
            }
        }
    }

    /// Reads the watch list from the engine for the menu bar and, on the
    /// timer, posts notifications for anything new.
    func refreshStatus(notify: Bool = false) async {
        guard let client, let view: WatchView = try? await client.get("api/watch?pending=1") else { return }
        watch = WatchStatus(view)
        if notify { await notifier.check(client, watch: view) }
    }

    func quickLookup(_ text: String) async {
        guard let client, !lookupBusy else { return }
        guard let asked = QuickLookup.parse(text) else {
            lookupProblem = "Enter one name or IP address, then a record type if you want one other than A."
            return
        }
        lookupBusy = true
        lookupProblem = nil
        defer { lookupBusy = false }
        do {
            let result = try await client.lookup(name: asked.name, type: asked.type)
            recent.insert(QuickLookup.summarise(result, name: asked.name, type: asked.type), at: 0)
            if recent.count > QuickLookup.kept { recent.removeLast(recent.count - QuickLookup.kept) }
        } catch {
            lookupProblem = error.localizedDescription
        }
    }

    /// Brings the main window forward, opening it if it was closed.
    func showMain(tab: String? = nil) {
        pendingTab = tab
        NSApp.activate(ignoringOtherApps: true)
        openWindow?()
        if webView != nil { pageLoaded() }
    }

    /// Called when the page has loaded, and when the window is shown again.
    func pageLoaded() {
        guard let tab = pendingTab, let webView, !webView.isLoading else { return }
        pendingTab = nil
        guard tab.allSatisfy({ $0.isLetter }) else { return }
        webView.evaluateJavaScript("typeof switchTab === 'function' && switchTab('\(tab)')")
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        guard !AppModel.underTest else { return }
        Task { @MainActor in await AppModel.shared.start() }
    }

    // Closing the window leaves the menu bar icon and the watch list running.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { Task { @MainActor in AppModel.shared.showMain() } }
        return true
    }

    // Quitting ends the engine. If the app is killed instead, the engine
    // notices its parent has gone and exits by itself.
    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated { AppModel.shared.shutdown() }
    }
}

/// The main window: the engine's page, or what went wrong starting it.
struct MainView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            switch model.phase {
            case .starting:
                ProgressView("Starting the engine…")
            case .failed(let why):
                VStack(spacing: 14) {
                    Image(systemName: "exclamationmark.triangle").font(.largeTitle).foregroundStyle(.secondary)
                    Text("dnsview could not start").font(.title3.weight(.semibold))
                    Text(why).multilineTextAlignment(.center).textSelection(.enabled)
                    Button("Start Again") { Task { await model.restart() } }
                        .keyboardShortcut(.defaultAction)
                }
                .padding(40)
                .frame(maxWidth: 520)
            case .ready(let endpoint):
                WebView(endpoint: endpoint, model: model).id(endpoint.token)
            }
        }
        .frame(minWidth: 760, minHeight: 520)
    }
}

/// The Settings window: the keys dnsview keeps in the Keychain. They are
/// typed here, never into the page, and go to the engine only in memory.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var porkbunKey = ""
    @State private var porkbunSecret = ""
    @State private var globalping = ""
    @State private var message = ""
    @State private var failed = false
    @State private var busy = false

    var body: some View {
        Form {
            Section {
                SecureField("API key", text: $porkbunKey, prompt: Text(model.saved.hasProvider ? "Saved. Type to replace" : "pk1_…"))
                SecureField("Secret key", text: $porkbunSecret, prompt: Text(model.saved.hasProvider ? "Saved. Type to replace" : "sk1_…"))
                if model.saved.hasProvider {
                    Button("Remove the Porkbun Key", role: .destructive) { save(removePorkbun: true) }.disabled(busy)
                }
            } header: {
                Text("Porkbun")
            } footer: {
                Text("Turns on the Provider tab. dnsview only reads from Porkbun: it lists your domains and records and can change nothing there.")
            }
            Section {
                SecureField("Token", text: $globalping, prompt: Text(model.saved.hasGlobalping ? "Saved. Type to replace" : "Optional"))
                if model.saved.hasGlobalping {
                    Button("Remove the Globalping Token", role: .destructive) { save(removeGlobalping: true) }.disabled(busy)
                }
            } header: {
                Text("Globalping")
            } footer: {
                Text("Optional. A token raises the hourly limit for regional propagation checks.")
            }
            Section {
                HStack {
                    Button("Save") { save() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(busy || (porkbunKey.isEmpty && porkbunSecret.isEmpty && globalping.isEmpty))
                    if busy { ProgressView().controlSize(.small) }
                    Text(message).foregroundStyle(failed ? Color.red : Color.secondary)
                }
            } footer: {
                Text("Keys are kept in your Keychain and handed to the engine in memory. Saving restarts the engine, which ends a regional propagation run in progress; its rounds stay in History.")
            }
        }
        .formStyle(.grouped)
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func save(removePorkbun: Bool = false, removeGlobalping: Bool = false) {
        if !removePorkbun, porkbunKey.isEmpty != porkbunSecret.isEmpty {
            failed = true
            message = "Enter both the Porkbun API key and its secret."
            return
        }
        busy = true
        failed = false
        message = ""
        let key = porkbunKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = porkbunSecret.trimmingCharacters(in: .whitespacesAndNewlines)
        let token = globalping.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                let store = model.keychain
                if removePorkbun {
                    try store.write(KeychainStore.porkbunKey, "")
                    try store.write(KeychainStore.porkbunSecret, "")
                } else if !key.isEmpty {
                    try store.write(KeychainStore.porkbunKey, key)
                    try store.write(KeychainStore.porkbunSecret, secret)
                }
                if removeGlobalping {
                    try store.write(KeychainStore.globalpingToken, "")
                } else if !token.isEmpty {
                    try store.write(KeychainStore.globalpingToken, token)
                }
                porkbunKey = ""
                porkbunSecret = ""
                globalping = ""
                await model.restart()
                message = "Saved. The engine has restarted."
            } catch {
                failed = true
                message = error.localizedDescription
            }
            busy = false
        }
    }
}

@main
struct DNSViewApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = AppModel.shared

    var body: some Scene {
        Window("dnsview", id: "main") {
            MainView().environment(model)
        }
        .defaultSize(width: 1100, height: 760)
        .commands {
            CommandGroup(after: .appInfo) {
                CheckForUpdatesButton()
            }
            CommandGroup(after: .appSettings) {
                Button("Install Command-Line Tool…") { CommandLineTool.install() }
            }
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .help) {}
        }

        Window("Software Update", id: "update") {
            UpdateView()
        }
        .windowResizability(.contentSize)

        MenuBarExtra {
            MenuBarView().environment(model)
        } label: {
            MenuBarLabel().environment(model)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView().environment(model)
        }
    }
}
