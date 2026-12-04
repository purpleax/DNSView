import Foundation
import Security

/// Where the running engine listens, and the token that opens it.
struct Endpoint: Equatable, Sendable {
    let port: UInt16
    let token: String

    var base: URL { URL(string: "http://127.0.0.1:\(port)/")! }
}

enum EngineError: LocalizedError {
    case missingBinary
    case noPort
    case notReady(String)

    var errorDescription: String? {
        switch self {
        case .missingBinary:
            return "The dnsview engine is missing from the app. Build the app again with “make app”."
        case .noPort:
            return "No free port could be found on this Mac for the engine to listen on."
        case .notReady(let why):
            return why.isEmpty ? "The engine did not start." : "The engine did not start: \(why)"
        }
    }
}

/// Starts and stops the bundled Go engine. The engine is the same binary as
/// the command-line tool, run as `dnsview serve`.
final class EngineProcess: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var stopping = false

    /// Called on the main queue when the engine ends without being asked to.
    var onUnexpectedExit: (@Sendable (String) -> Void)?

    /// The engine inside the app bundle.
    static var bundledBinary: URL? {
        let url = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/dnsview")
        return FileManager.default.isExecutableFile(atPath: url.path) ? url : nil
    }

    /// A random launch token: 32 bytes from the system generator, as hex.
    static func makeToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "the system random generator failed")
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// Asks the system for a free port on 127.0.0.1.
    static func freePort() throws -> UInt16 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw EngineError.noPort }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) }
        }
        guard bound == 0 else { throw EngineError.noPort }
        let named = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        guard named == 0, addr.sin_port != 0 else { throw EngineError.noPort }
        return UInt16(bigEndian: addr.sin_port)
    }

    /// Starts the engine and returns once it has printed `ready`.
    /// `credentials` is the JSON object written to its standard input; it is
    /// held in memory only and the pipe is closed straight after.
    func start(credentials: Data) async throws -> Endpoint {
        guard let binary = Self.bundledBinary else { throw EngineError.missingBinary }
        let endpoint = Endpoint(port: try Self.freePort(), token: Self.makeToken())

        let proc = Process()
        proc.executableURL = binary
        proc.arguments = ["serve"]
        var env = ProcessInfo.processInfo.environment
        env["DNSVIEW_PORT"] = String(endpoint.port)
        env["DNSVIEW_TOKEN"] = endpoint.token
        proc.environment = env

        let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
        proc.standardInput = stdin
        proc.standardOutput = stdout
        proc.standardError = stderr

        let errors = LineBuffer()
        stderr.fileHandleForReading.readabilityHandler = { handle in
            errors.append(handle.availableData)
        }

        proc.terminationHandler = { [weak self] _ in
            stderr.fileHandleForReading.readabilityHandler = nil
            guard let self else { return }
            self.lock.lock()
            let expected = self.stopping
            if self.process === proc { self.process = nil }
            self.lock.unlock()
            if !expected {
                let why = errors.lastLine
                DispatchQueue.main.async { self.onUnexpectedExit?(why) }
            }
        }

        adopt(proc)
        try proc.run()

        // Hand over the credentials, then close the pipe. Nothing else is
        // ever written to the engine's standard input.
        let input = stdin.fileHandleForWriting
        try? input.write(contentsOf: credentials)
        try? input.close()

        let ready = await Self.waitForReady(stdout.fileHandleForReading, seconds: 15)
        if !ready {
            let why = errors.lastLine
            stop()
            throw EngineError.notReady(why)
        }
        return endpoint
    }

    /// Reads the engine's output until the line `ready`, the end of the
    /// output, or the time limit.
    private static func waitForReady(_ handle: FileHandle, seconds: Double) async -> Bool {
        await withCheckedContinuation { (done: CheckedContinuation<Bool, Never>) in
            let once = Once(done)
            let lines = LineBuffer()
            handle.readabilityHandler = { h in
                let data = h.availableData
                if data.isEmpty {
                    h.readabilityHandler = nil
                    once.finish(false)
                    return
                }
                lines.append(data)
                if lines.contains("ready") {
                    // Keep draining so the engine never blocks on a full pipe.
                    h.readabilityHandler = { _ = $0.availableData }
                    once.finish(true)
                }
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { once.finish(false) }
        }
    }

    private func adopt(_ proc: Process) {
        lock.lock()
        stopping = false
        process = proc
        lock.unlock()
    }

    /// Ends the engine. Safe to call more than once.
    func stop() {
        lock.lock()
        stopping = true
        let proc = process
        process = nil
        lock.unlock()
        guard let proc, proc.isRunning else { return }
        proc.terminate()
        let deadline = Date().addingTimeInterval(2)
        while proc.isRunning && Date() < deadline { usleep(20_000) }
        if proc.isRunning { kill(proc.processIdentifier, SIGKILL) }
    }

    var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return process?.isRunning ?? false
    }

    var processID: Int32? {
        lock.lock()
        defer { lock.unlock() }
        return process?.processIdentifier
    }
}

/// Collects output a chunk at a time and answers questions about its lines.
private final class LineBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var text = ""

    func append(_ data: Data) {
        guard !data.isEmpty, let s = String(data: data, encoding: .utf8) else { return }
        lock.lock()
        text += s
        if text.count > 8192 { text = String(text.suffix(4096)) }
        lock.unlock()
    }

    func contains(_ line: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return text.split(whereSeparator: \.isNewline).contains { $0.trimmingCharacters(in: .whitespaces) == line }
    }

    var lastLine: String {
        lock.lock()
        defer { lock.unlock() }
        let last = text.split(whereSeparator: \.isNewline).last.map(String.init) ?? ""
        return last.replacingOccurrences(of: "dnsview: ", with: "")
    }
}

/// Resumes a continuation exactly once.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Bool, Never>?

    init(_ c: CheckedContinuation<Bool, Never>) { continuation = c }

    func finish(_ value: Bool) {
        lock.lock()
        let c = continuation
        continuation = nil
        lock.unlock()
        c?.resume(returning: value)
    }
}
