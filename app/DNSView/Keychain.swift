import Foundation
import Security

/// The secrets dnsview holds: a Porkbun API key and secret, and an optional
/// Globalping token. They live in the Keychain and are handed to the engine
/// in memory at launch; they are never written to a file or logged.
struct Credentials: Equatable, Sendable {
    var porkbunKey = ""
    var porkbunSecret = ""
    var globalpingToken = ""

    var hasProvider: Bool { !porkbunKey.isEmpty && !porkbunSecret.isEmpty }
    var hasGlobalping: Bool { !globalpingToken.isEmpty }

    /// The one JSON object the engine reads from its standard input.
    func engineJSON() -> Data {
        var out: [String: [String: String]] = [:]
        if hasProvider { out["porkbun"] = ["api_key": porkbunKey, "secret_key": porkbunSecret] }
        if hasGlobalping { out["globalping"] = ["token": globalpingToken] }
        return (try? JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])) ?? Data("{}".utf8)
    }
}

struct KeychainError: LocalizedError {
    let status: OSStatus

    var errorDescription: String? {
        let text = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
        return "The Keychain refused: \(text)."
    }
}

/// Reads and writes dnsview's items in the login Keychain.
struct KeychainStore: Sendable {
    static let porkbunKey = "porkbun-api-key"
    static let porkbunSecret = "porkbun-secret-key"
    static let globalpingToken = "globalping-token"

    let service: String

    init(service: String = Bundle.main.bundleIdentifier ?? "me.pm.guybrown.dnsview") {
        self.service = service
    }

    private func query(_ account: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account]
    }

    func read(_ account: String) throws -> String {
        var q = query(account)
        q[kSecReturnData] = true
        q[kSecMatchLimit] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { return "" }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
        return (item as? Data).flatMap { String(data: $0, encoding: .utf8) } ?? ""
    }

    /// Saves a value; an empty value removes the item.
    func write(_ account: String, _ value: String) throws {
        if value.isEmpty {
            let status = SecItemDelete(query(account) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
            return
        }
        let data = Data(value.utf8)
        let status = SecItemUpdate(query(account) as CFDictionary, [kSecValueData: data] as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw KeychainError(status: status) }
        var add = query(account)
        add[kSecValueData] = data
        add[kSecAttrLabel] = "dnsview: \(account)"
        let added = SecItemAdd(add as CFDictionary, nil)
        guard added == errSecSuccess else { throw KeychainError(status: added) }
    }

    func load() throws -> Credentials {
        Credentials(
            porkbunKey: try read(Self.porkbunKey),
            porkbunSecret: try read(Self.porkbunSecret),
            globalpingToken: try read(Self.globalpingToken))
    }

    func save(_ c: Credentials) throws {
        try write(Self.porkbunKey, c.porkbunKey)
        try write(Self.porkbunSecret, c.porkbunSecret)
        try write(Self.globalpingToken, c.globalpingToken)
    }
}
