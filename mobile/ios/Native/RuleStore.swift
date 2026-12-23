import Foundation

struct ListReport: Decodable {
    let domains, networks, duplicates, conflicts, unsupported, exceptions: Int
    let fallback: String
    let problemLines: [Int]?
}

struct RouteState: Decodable {
    let revision, routeID, source, error: String
    let ready, rules: Bool
    let hours, last, next: Int64
    let routes: [String]?
    let stats: ListReport
    let token: String?
}

struct RuleHit: Decodable {
    let action: String
    let line: Int
}

final class RuleStore: @unchecked Sendable {
    private let engine: BridgeRules
    #if os(macOS)
    static var macFolder: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent(Identity.base, isDirectory: true)
    }
    #endif
    init() throws {
        let files = FileManager.default
        #if os(macOS)
        let parent = Self.macFolder
        #elseif targetEnvironment(simulator)
        let parent = files.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        #else
        let parent = files.containerURL(forSecurityApplicationGroupIdentifier: Identity.group)
        #endif
        guard let parent else { throw ProfileIssue.access }
        var dir = parent.appendingPathComponent("RuleStorage", isDirectory: true)
        var permissions: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        #if os(iOS)
        permissions[.protectionKey] = FileProtectionType.completeUntilFirstUserAuthentication
        #endif
        try files.createDirectory(at: dir, withIntermediateDirectories: true, attributes: permissions)
        var flags = URLResourceValues()
        flags.isExcludedFromBackup = true
        try dir.setResourceValues(flags)
        guard let engine = BridgeOpenRules(dir.path) else { throw ProfileIssue.access }
        self.engine = engine
    }

    private func decode<T: Decodable>(_ raw: String?) throws -> T {
        guard let raw, let value = try? JSONDecoder().decode(T.self, from: Data(raw.utf8)) else {
            throw ProfileIssue.access
        }
        return value
    }

    func snapshot() throws -> RouteState { try decode(RBStatus(engine)) }
    func preview(text: String, url: String, hours: Int) throws -> RouteState {
        try decode(RBInspect(engine, text, url, Int64(hours)))
    }
    func query(_ name: String) throws -> RuleHit { try decode(RBQuery(engine, name)) }
    func apply(_ token: String) throws { guard RBSave(engine, token) else { throw ProfileIssue.busy } }
    func select(_ enabled: Bool) throws { guard RBSelect(engine, enabled) else { throw ProfileIssue.access } }
    func changeInterval(_ hours: Int, revision: String) throws {
        guard RBInterval(engine, Int64(hours), revision) else { throw ProfileIssue.busy }
    }
    func forget() throws { guard RBForget(engine) else { throw ProfileIssue.access } }
    func cancel() { engine.cancelPreview() }
    func refresh(force: Bool = false) -> Bool { RBRefresh(engine, force) }
}
