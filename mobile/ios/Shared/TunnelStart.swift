import Foundation
import Network

// Only the link and current route set enter the provider. In particular,
// never transfer the subscription URL or paste buffer to a system process.
struct TunnelStart: Codable {
    let link: String
    let routes: [String]
    let revision: String
    let recover: Bool

    static func prefix(_ route: String) -> (String, Int)? {
        let parts = route.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let count = Int(parts[1]), String(count) == parts[1] else { return nil }
        let host = String(parts[0])
        guard !host.contains("%"),
              (IPv4Address(host) != nil && (0...32).contains(count)) ||
              (IPv6Address(host) != nil && (0...128).contains(count)) else { return nil }
        return (host, count)
    }

    #if os(macOS)
    // A Mac system extension runs outside the user's Keychain domain.
    // Use only per-start NetworkExtension IPC, never providerConfiguration.
    private static let key = "session"
    enum Invalid: Error { case request }

    private func validate() throws {
        guard !link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              link.utf8.count <= 8192, revision.utf8.count <= 128,
              (1...512).contains(routes.count), routes.allSatisfy({ Self.prefix($0) != nil }) else {
            throw Invalid.request
        }
    }

    func options() throws -> [String: NSObject] {
        try validate()
        let payload = try JSONEncoder().encode(self)
        guard payload.count <= 65536 else { throw Invalid.request }
        return [Self.key: payload as NSData]
    }

    static func read(_ options: [String: NSObject]?) throws -> Self {
        guard let payload = options?[key] as? Data, payload.count <= 65536,
              let request = try? JSONDecoder().decode(Self.self, from: payload) else { throw Invalid.request }
        try request.validate()
        return request
    }
    #endif
}
