import Foundation

/// What the engine says when it refuses a request.
struct EngineFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

// The parts of the engine's JSON the shell reads. Lists can be null in the
// engine's output, so they are optional here.

struct DNSRecord: Decodable, Sendable {
    let type: String
    let data: String
}

struct DNSQuery: Decodable, Sendable {
    let question: String
    let rcode: String?
    let answers: [DNSRecord]?
    let error: String?
}

struct LookupResult: Decodable, Sendable {
    let target: String
    let queries: [DNSQuery]?
}

struct WatchEntry: Decodable, Sendable {
    let id: Int64
    let name: String
    let type: String
    let paused: Bool
    let error: String?
}

struct WatchChange: Decodable, Sendable, Equatable {
    let id: Int64
    let name: String
    let type: String
    let beforeStatus: String?
    let before: [String]?
    let afterStatus: String?
    let after: [String]?
    let notified: Bool

    enum CodingKeys: String, CodingKey {
        case id, name, type, before, after, notified
        case beforeStatus = "before_status"
        case afterStatus = "after_status"
    }
}

struct WatchView: Decodable, Sendable {
    let entries: [WatchEntry]?
    let changes: [WatchChange]?
    let unseen: Int
    let unnotified: Int
}

struct RegionalJob: Decodable, Sendable, Equatable {
    struct Round: Decodable, Sendable, Equatable {
        let probeAnswered: Int
        let probeRequested: Int

        enum CodingKeys: String, CodingKey {
            case probeAnswered = "probe_answered"
            case probeRequested = "probe_requested"
        }
    }

    let started: String
    let rounds: [Round]
    let name: String
    let type: String?
    let expected: String
    let status: String
    let notified: Bool
}

struct RegionalView: Decodable, Sendable {
    let job: RegionalJob?
}

/// One server-sent event from a run's stream.
struct ServerEvent: Equatable {
    let name: String
    let data: String
}

/// Reads a run's event stream a line at a time. The engine writes each
/// event as an `event:` line followed by one `data:` line.
struct EventParser {
    private var name = "message"

    mutating func feed(_ line: String) -> ServerEvent? {
        if line.hasPrefix("event:") {
            name = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
            return nil
        }
        if line.hasPrefix("data:") {
            let event = ServerEvent(name: name, data: line.dropFirst(5).trimmingCharacters(in: .whitespaces))
            name = "message"
            return event
        }
        return nil
    }
}

/// Talks to the local engine. Every request goes to 127.0.0.1 and carries
/// the launch token; nothing here contacts any other host.
struct EngineClient: Sendable {
    let endpoint: Endpoint

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForRequest = 60
        return URLSession(configuration: config)
    }()

    func request(_ path: String, method: String = "GET", body: Data? = nil) -> URLRequest {
        var req = URLRequest(url: URL(string: path, relativeTo: endpoint.base)!)
        req.httpMethod = method
        req.setValue("Bearer \(endpoint.token)", forHTTPHeaderField: "Authorization")
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return req
    }

    private static func check(_ response: URLResponse, _ data: Data) throws {
        guard let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) else { return }
        let said = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"] as? String
        throw EngineFailure(message: said ?? "The engine answered \(http.statusCode).")
    }

    func get<T: Decodable>(_ path: String, as type: T.Type = T.self) async throws -> T {
        let (data, response) = try await Self.session.data(for: request(path))
        try Self.check(response, data)
        return try JSONDecoder().decode(T.self, from: data)
    }

    @discardableResult
    func post(_ path: String, _ body: [String: Any]) async throws -> Data {
        let payload = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await Self.session.data(for: request(path, method: "POST", body: payload))
        try Self.check(response, data)
        return data
    }

    /// Runs one lookup through the system resolver and waits for its result.
    func lookup(name: String, type: String) async throws -> LookupResult {
        let started = try await post("api/lookup", ["name": name, "types": [type], "all": false])
        guard let id = (try? JSONSerialization.jsonObject(with: started) as? [String: Any])?["run_id"] as? String else {
            throw EngineFailure(message: "The engine did not start the lookup.")
        }
        let (bytes, response) = try await Self.session.bytes(for: request("api/runs/\(id)/events"))
        try Self.check(response, Data())
        var parser = EventParser()
        for try await line in bytes.lines {
            guard let event = parser.feed(line) else { continue }
            switch event.name {
            case "result":
                return try JSONDecoder().decode(LookupResult.self, from: Data(event.data.utf8))
            case "error":
                let said = (try? JSONSerialization.jsonObject(with: Data(event.data.utf8)) as? [String: Any])?["error"] as? String
                throw EngineFailure(message: said ?? "The lookup failed.")
            default:
                continue
            }
        }
        throw EngineFailure(message: "The lookup ended without a result.")
    }
}
