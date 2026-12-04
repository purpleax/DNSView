import AppKit
import CryptoKit
import Foundation
import Security
import SwiftUI

/// A version number such as 1.2.0, compared part by part.
struct AppVersion: Comparable, Equatable, CustomStringConvertible, Sendable {
    let parts: [Int]

    /// Reads "1.2.0" or "v1.2.0". Nil for anything that is not one to four
    /// whole numbers separated by full stops.
    init?(_ text: String) {
        var t = text.trimmingCharacters(in: .whitespaces)
        if t.hasPrefix("v") || t.hasPrefix("V") { t.removeFirst() }
        let pieces = t.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...4).contains(pieces.count) else { return nil }
        var out: [Int] = []
        for p in pieces {
            guard !p.isEmpty, p.count <= 6, p.allSatisfy({ $0.isASCII && $0.isNumber }), let n = Int(p) else { return nil }
            out.append(n)
        }
        parts = out
    }

    var description: String { parts.map(String.init).joined(separator: ".") }

    static func < (a: AppVersion, b: AppVersion) -> Bool {
        for i in 0..<max(a.parts.count, b.parts.count) {
            let x = i < a.parts.count ? a.parts[i] : 0, y = i < b.parts.count ? b.parts[i] : 0
            if x != y { return x < y }
        }
        return false
    }

    static func == (a: AppVersion, b: AppVersion) -> Bool { !(a < b) && !(b < a) }
}

/// One file attached to a release on GitHub.
struct ReleaseAsset: Decodable, Equatable, Sendable {
    let name: String
    let url: String
    let size: Int
    /// "sha256:<hex>", when GitHub gives one.
    let digest: String?

    enum CodingKeys: String, CodingKey {
        case name, size, digest
        case url = "browser_download_url"
    }
}

/// A release as GitHub's API describes it. Only the parts dnsview uses.
struct ReleaseInfo: Decodable, Equatable, Sendable {
    let tag: String
    let title: String?
    let notes: String?
    let page: String
    let draft: Bool
    let prerelease: Bool
    let assets: [ReleaseAsset]

    enum CodingKeys: String, CodingKey {
        case draft, prerelease, assets
        case tag = "tag_name"
        case title = "name"
        case notes = "body"
        case page = "html_url"
    }

    var version: AppVersion? { AppVersion(tag) }
}

enum UpdateError: LocalizedError {
    case network(String)
    case noRelease
    case noDiskImage(String)
    case tooLarge
    case wrongSize
    case wrongChecksum
    case notSigned(String)
    case wrongVersion(String)
    case cannotReplace(String)
    case tool(String)

    var errorDescription: String? {
        switch self {
        case .network(let why): return "GitHub could not be reached: \(why)"
        case .noRelease: return "GitHub has no published release of dnsview to compare with."
        case .noDiskImage(let v): return "Release \(v) has no disk image for this Mac attached."
        case .tooLarge: return "The download is larger than an update should be, so it was not fetched."
        case .wrongSize: return "The download is not the size GitHub lists for it, so it was thrown away."
        case .wrongChecksum: return "The download does not match the checksum GitHub lists for it, so it was thrown away."
        case .notSigned(let why): return "The update was not installed because it failed the signature check: \(why)"
        case .wrongVersion(let why): return "The update was not installed: \(why)"
        case .cannotReplace(let why): return why
        case .tool(let why): return why
        }
    }
}

/// Finds, checks and installs a newer dnsview. Nothing here runs until the
/// user chooses Check for Updates: there is no timer and no check at launch.
enum Updates {
    /// The one outside address the check contacts. The download itself comes
    /// from the release this returns, on github.com.
    static let latestURL = URL(string: "https://api.github.com/repos/purpleax/DNSView/releases/latest")!
    static let bundleIdentifier = "me.pm.guybrown.dnsview"
    /// A disk image is about 13 MB; refuse anything far beyond that.
    static let maxBytes = 300 * 1024 * 1024

    /// The version this copy counts as. DNSVIEW_UPDATE_AS_VERSION is for
    /// testing the updater against an existing release; it cannot make the
    /// app accept anything that is not signed and notarised as described
    /// under `requirement`.
    static var currentVersion: AppVersion {
        if let forced = ProcessInfo.processInfo.environment["DNSVIEW_UPDATE_AS_VERSION"], let v = AppVersion(forced) { return v }
        let own = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        return AppVersion(own) ?? AppVersion("0")!
    }

    /// The disk image of a release: DNSView-<version>.dmg, served by github.com over HTTPS.
    static func diskImage(in release: ReleaseInfo) -> ReleaseAsset? {
        guard let version = release.version else { return nil }
        return release.assets.first { asset in
            guard asset.name == "DNSView-\(version).dmg", let url = URL(string: asset.url) else { return false }
            return url.scheme == "https" && url.host == "github.com" && url.path.hasPrefix("/purpleax/DNSView/releases/download/")
        }
    }

    /// The release page, only if it really is this project's page on github.com.
    static func page(of release: ReleaseInfo) -> URL? {
        guard let url = URL(string: release.page), url.scheme == "https", url.host == "github.com",
              url.path.hasPrefix("/purpleax/DNSView/releases/") else { return nil }
        return url
    }

    /// What an update must satisfy before it is installed: signed with a
    /// Developer ID certificate issued by Apple to the given team, and
    /// notarised by Apple. For the app, also dnsview's own identifier. The
    /// team is the one that signed the copy that is running, so an update can
    /// only come from whoever made the app already trusted on this Mac.
    static func requirement(team: String, app: Bool) -> String? {
        guard team.count == 10, team.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { return nil }
        var parts = ["anchor apple generic"]
        if app { parts.append("identifier \"\(bundleIdentifier)\"") }
        parts += [
            "certificate 1[field.1.2.840.113635.100.6.2.6] exists",
            "certificate leaf[field.1.2.840.113635.100.6.1.13] exists",
            "certificate leaf[subject.OU] = \"\(team)\"",
            "notarized",
        ]
        return parts.joined(separator: " and ")
    }

    /// The team that signed the running app; nil for a build signed only for
    /// this Mac, which therefore cannot update itself.
    static func ownTeam() -> String? {
        var me: SecCode?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me else { return nil }
        var code: SecStaticCode?
        guard SecCodeCopyStaticCode(me, [], &code) == errSecSuccess, let code else { return nil }
        return team(of: code)
    }

    /// The team that signed the code at a path, or nil.
    static func team(at path: URL) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(path as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        return team(of: code)
    }

    private static func team(of code: SecStaticCode) -> String? {
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return nil }
        return dict[kSecCodeInfoTeamIdentifier as String] as? String
    }

    /// Checks a file or app bundle on disk against a requirement, including
    /// everything nested inside it. Throws with macOS's own reason.
    static func verify(_ path: URL, requirement text: String) throws {
        var code: SecStaticCode?
        var status = SecStaticCodeCreateWithPath(path as CFURL, [], &code)
        guard status == errSecSuccess, let code else { throw UpdateError.notSigned(message(status)) }
        var req: SecRequirement?
        status = SecRequirementCreateWithString(text as CFString, [], &req)
        guard status == errSecSuccess, let req else { throw UpdateError.notSigned("the requirement could not be read") }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        var problem: Unmanaged<CFError>?
        status = SecStaticCodeCheckValidityWithErrors(code, flags, req, &problem)
        if status != errSecSuccess {
            let detail = problem?.takeRetainedValue().localizedDescription
            throw UpdateError.notSigned(detail ?? message(status))
        }
    }

    private static func message(_ status: OSStatus) -> String {
        (SecCopyErrorMessageString(status, nil) as String?) ?? "error \(status)"
    }

    /// Asks GitHub for the latest published release.
    static func latest(session: URLSession = .updates) async throws -> ReleaseInfo {
        var request = URLRequest(url: latestURL)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("dnsview", forHTTPHeaderField: "User-Agent")
        let data: Data, response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw UpdateError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else { throw UpdateError.network("no response") }
        if http.statusCode == 404 { throw UpdateError.noRelease }
        guard http.statusCode == 200 else { throw UpdateError.network("GitHub answered \(http.statusCode)") }
        guard data.count < 2 * 1024 * 1024, let release = try? JSONDecoder().decode(ReleaseInfo.self, from: data),
              !release.draft, !release.prerelease, release.version != nil else { throw UpdateError.noRelease }
        return release
    }

    /// Downloads a release's disk image into a new private folder and checks
    /// its size and, when GitHub lists one, its SHA-256.
    static func download(_ asset: ReleaseAsset, session: URLSession = .updates) async throws -> URL {
        guard asset.size > 0, asset.size <= maxBytes, let url = URL(string: asset.url) else { throw UpdateError.tooLarge }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("dnsview-update-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let file = folder.appendingPathComponent("DNSView.dmg")
        do {
            let (temp, response) = try await session.download(from: url)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.url?.scheme == "https" else {
                throw UpdateError.network("the download did not complete")
            }
            try FileManager.default.moveItem(at: temp, to: file)
        } catch let error as UpdateError {
            try? FileManager.default.removeItem(at: folder)
            throw error
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw UpdateError.network(error.localizedDescription)
        }
        do {
            let size = (try FileManager.default.attributesOfItem(atPath: file.path)[.size] as? Int) ?? -1
            guard size == asset.size else { throw UpdateError.wrongSize }
            if let digest = asset.digest, digest.hasPrefix("sha256:") {
                guard try sha256(of: file) == digest.dropFirst(7).lowercased() else { throw UpdateError.wrongChecksum }
            }
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
        return file
    }

    static func sha256(of file: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        var hash = SHA256()
        while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty { hash.update(data: chunk) }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Runs one of macOS's own tools and returns what it printed.
    @discardableResult
    static func run(_ tool: String, _ arguments: [String]) throws -> Data {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        let out = Pipe()
        process.standardOutput = out
        process.standardError = Pipe()
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw UpdateError.tool("\(URL(fileURLWithPath: tool).lastPathComponent) failed with status \(process.terminationStatus).")
        }
        return data
    }

    /// Opens a disk image read-only, out of sight, and returns where it is mounted.
    static func mount(_ image: URL) throws -> URL {
        let data = try run("/usr/bin/hdiutil", ["attach", "-plist", "-nobrowse", "-readonly", "-noautoopen", "-noverify",
                                                 "-mountrandom", image.deletingLastPathComponent().path, image.path])
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let entities = plist["system-entities"] as? [[String: Any]],
              let point = entities.compactMap({ $0["mount-point"] as? String }).first else {
            throw UpdateError.tool("The disk image could not be opened.")
        }
        return URL(fileURLWithPath: point, isDirectory: true)
    }

    static func unmount(_ volume: URL) {
        _ = try? run("/usr/bin/hdiutil", ["detach", volume.path, "-force"])
    }

    /// The version a bundle on disk says it is.
    static func version(ofApp app: URL) -> AppVersion? {
        guard let info = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist")),
              let text = info["CFBundleShortVersionString"] as? String else { return nil }
        return AppVersion(text)
    }

    /// Why the app at this path cannot be replaced where it is, or nil.
    static func blocker(for current: URL) -> String? {
        if current.pathExtension != "app" { return "This copy of dnsview is not an app bundle, so it cannot update itself." }
        if current.path.contains("/AppTranslocation/") || current.path.hasPrefix("/Volumes/") {
            return "Move DNSView to your Applications folder and open it from there; this copy is running from where it was downloaded and cannot replace itself."
        }
        if !FileManager.default.isWritableFile(atPath: current.deletingLastPathComponent().path) {
            return "DNSView cannot write to \(current.deletingLastPathComponent().path), so it cannot replace itself there."
        }
        return nil
    }

    /// Checks the downloaded disk image and the app inside it, then puts the
    /// new app in place of `current`. Nothing is replaced unless every check
    /// passes; the copy that is put in place is checked once more first.
    static func install(image: URL, expecting version: AppVersion, newerThan running: AppVersion, team: String, over current: URL) throws {
        if let why = blocker(for: current) { throw UpdateError.cannotReplace(why) }
        guard let imageRule = requirement(team: team, app: false), let appRule = requirement(team: team, app: true) else {
            throw UpdateError.notSigned("this copy of dnsview has no usable team to compare with")
        }
        try verify(image, requirement: imageRule)
        let volume = try mount(image)
        defer { unmount(volume) }
        let fresh = volume.appendingPathComponent("DNSView.app")
        try verify(fresh, requirement: appRule)
        guard let found = Updates.version(ofApp: fresh), found == version else {
            throw UpdateError.wrongVersion("the app in the download is not version \(version).")
        }
        guard found > running else {
            throw UpdateError.wrongVersion("version \(found) is not newer than the \(running) that is running.")
        }
        let staged = current.deletingLastPathComponent().appendingPathComponent(".DNSView-update-\(UUID().uuidString).app")
        defer { try? FileManager.default.removeItem(at: staged) }
        try run("/usr/bin/ditto", [fresh.path, staged.path])
        try verify(staged, requirement: appRule)
        do {
            _ = try FileManager.default.replaceItemAt(current, withItemAt: staged)
        } catch {
            throw UpdateError.cannotReplace("The new version could not be put in place: \(error.localizedDescription)")
        }
    }

    /// The command that reopens the app once this copy has quit.
    static func relaunchArguments(pid: Int32, app: URL) -> [String] {
        ["-c", #"while /bin/kill -0 "$1" 2>/dev/null; do /bin/sleep 0.2; done; exec /usr/bin/open "$2""#, "sh", String(pid), app.path]
    }

    static func relaunch(_ app: URL) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = relaunchArguments(pid: ProcessInfo.processInfo.processIdentifier, app: app)
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try? process.run()
    }
}

extension URLSession {
    /// A session that keeps no cookies or cache and uses no proxy settings of its own.
    static let updates: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 600
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.httpShouldSetCookies = false
        return URLSession(configuration: config)
    }()
}

/// What the Software Update window shows.
@MainActor
@Observable
final class UpdateModel {
    enum State: Equatable {
        case idle
        case checking
        case upToDate(String)
        case available(ReleaseInfo)
        case working(String)
        case failed(String)
    }

    static let shared = UpdateModel()

    var state: State = .idle
    /// The release last found, kept so a failed install can be tried again.
    var found: ReleaseInfo?

    var running: AppVersion { Updates.currentVersion }

    /// Why this copy cannot install an update itself, or nil when it can.
    var cannotInstall: String? {
        if Updates.ownTeam() == nil { return "This copy was built for this Mac only and is not signed for distribution, so it cannot install updates itself." }
        return Updates.blocker(for: Bundle.main.bundleURL)
    }

    func check() async {
        if case .checking = state { return }
        if case .working = state { return }
        state = .checking
        do {
            let release = try await Updates.latest()
            found = release
            if let version = release.version, version > running {
                state = .available(release)
            } else {
                state = .upToDate(running.description)
            }
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    func install(_ release: ReleaseInfo) async {
        guard let version = release.version else { return }
        guard let asset = Updates.diskImage(in: release) else {
            state = .failed(UpdateError.noDiskImage(version.description).localizedDescription)
            return
        }
        guard let team = Updates.ownTeam() else {
            state = .failed(cannotInstall ?? "This copy cannot install updates itself.")
            return
        }
        let current = Bundle.main.bundleURL, running = self.running
        do {
            state = .working("Downloading version \(version)…")
            let image = try await Updates.download(asset)
            defer { try? FileManager.default.removeItem(at: image.deletingLastPathComponent()) }
            state = .working("Checking the signature and installing…")
            try await Task.detached(priority: .userInitiated) {
                try Updates.install(image: image, expecting: version, newerThan: running, team: team, over: current)
            }.value
            state = .working("Reopening dnsview…")
            Updates.relaunch(current)
            NSApp.terminate(nil)
        } catch {
            state = .failed(error.localizedDescription)
        }
    }
}

/// The menu item that opens the Software Update window and starts a check.
struct CheckForUpdatesButton: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Check for Updates…") {
            openWindow(id: "update")
            Task { await UpdateModel.shared.check() }
        }
    }
}

/// The Software Update window.
struct UpdateView: View {
    @State private var model = UpdateModel.shared
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch model.state {
            case .idle:
                Text("Check for a newer version of dnsview").font(.headline)
                Button("Check Now") { Task { await model.check() } }.keyboardShortcut(.defaultAction)
            case .checking:
                HStack { ProgressView().controlSize(.small); Text("Asking GitHub for the latest release…") }
            case .upToDate(let version):
                Text("dnsview is up to date").font(.headline)
                Text("Version \(version) is the newest release.").foregroundStyle(.secondary)
                HStack { Spacer(); Button("OK") { dismiss() }.keyboardShortcut(.defaultAction) }
            case .available(let release):
                available(release)
            case .working(let what):
                HStack { ProgressView().controlSize(.small); Text(what) }
                Text("dnsview will close and reopen by itself.").font(.callout).foregroundStyle(.secondary)
            case .failed(let why):
                Text("The update did not go through").font(.headline)
                Text(why).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Text("Nothing was changed: the version you have is still in place.").font(.callout).foregroundStyle(.secondary)
                HStack {
                    if let release = model.found, let page = Updates.page(of: release) {
                        Button("Open the Release Page") { NSWorkspace.shared.open(page) }
                    }
                    Spacer()
                    Button("Try Again") { Task { await model.check() } }
                    Button("Close") { dismiss() }.keyboardShortcut(.defaultAction)
                }
            }
            Divider()
            Text("Checking contacts api.github.com, and installing downloads from github.com. Both happen only when you ask here; dnsview never checks by itself. GitHub sees this Mac's network address, as any website does.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .padding(18)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private func available(_ release: ReleaseInfo) -> some View {
        let version = release.version?.description ?? release.tag
        Text("Version \(version) is available").font(.headline)
        Text("You have version \(model.running.description).").foregroundStyle(.secondary)
        if let notes = release.notes, !notes.isEmpty {
            // Shown as plain text: release notes are fetched content, not a page to render.
            ScrollView {
                Text(notes).font(.callout).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 170)
            .padding(8)
            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color(nsColor: .separatorColor)))
        }
        if let why = model.cannotInstall {
            Text(why).font(.callout).fixedSize(horizontal: false, vertical: true)
        } else {
            Text("The download is installed only if it is signed by the same developer as this copy and notarised by Apple.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        HStack {
            if let page = Updates.page(of: release) {
                Button("Open the Release Page") { NSWorkspace.shared.open(page) }
            }
            Spacer()
            Button("Later") { dismiss() }
            Button("Install and Relaunch") { Task { await model.install(release) } }
                .keyboardShortcut(.defaultAction)
                .disabled(model.cannotInstall != nil)
        }
    }
}
