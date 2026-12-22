import Foundation
import NetworkExtension

@MainActor
enum VPNControl {
    enum Action { case start, stop, toggle }
    private static var changing = false

    static func profile() async throws -> NETunnelProviderManager? {
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        let owned = all.filter { manager in
            (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Identity.provider
        }
        guard owned.count <= 1 else { throw ProfileIssue.permissions }
        return owned.first
    }

    static func active(_ status: NEVPNStatus) -> Bool {
        ConnectionState.active(status)
    }

    private static func update(_ manager: NETunnelProviderManager, auto: Bool) async throws {
        if auto {
            let rule = NEOnDemandRuleConnect()
            rule.interfaceTypeMatch = .any
            manager.onDemandRules = [rule]
        } else {
            manager.onDemandRules = []
        }
        manager.isOnDemandEnabled = auto
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
    }

    static func setAutomatic(_ enabled: Bool) async throws {
        guard !changing else { throw ProfileIssue.busy }
        changing = true
        defer { changing = false; Identity.refreshControls() }
        if let manager = try await profile() {
            try await update(manager, auto: enabled && !Identity.paused)
        }
        Identity.shared.set(enabled, forKey: "automatic")
    }

    static func perform(_ action: Action) async throws {
        guard !changing else { throw ProfileIssue.busy }
        changing = true
        defer { changing = false; Identity.refreshControls() }
        let existing = try await profile()
        let status = existing?.connection.status ?? .invalid
        guard status != .disconnecting else { throw ProfileIssue.busy }
        let stop = action == .stop || (action == .toggle && active(status))
        if stop {
            // Record intent before the asynchronous operating-system change.
            Identity.shared.set(true, forKey: "paused")
            Identity.shared.removeObject(forKey: "failure")
            guard let manager = existing else { return }
            defer { manager.connection.stopVPNTunnel() }
            if manager.isOnDemandEnabled { try await update(manager, auto: false) }
            return
        }
        guard Identity.saved else { throw ProfileIssue.missing }
        if active(status) { return }
        let manager = existing ?? NETunnelProviderManager()
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = Identity.provider
        config.serverAddress = "RDP Broker"
        config.disconnectOnSleep = false
        manager.localizedDescription = "RDP Broker"
        manager.protocolConfiguration = config
        manager.isEnabled = true
        Identity.shared.set(false, forKey: "paused")
        do {
            try await update(manager, auto: Identity.automatic)
            if !active(manager.connection.status) { try manager.connection.startVPNTunnel() }
        } catch {
            Identity.shared.set(true, forKey: "paused")
            throw ProfileIssue.permissions
        }
    }

    static func remove() async throws {
        guard !changing else { throw ProfileIssue.busy }
        changing = true
        defer { changing = false; Identity.refreshControls() }
        if let manager = try await profile() {
            guard !active(manager.connection.status), manager.connection.status != .disconnecting else {
                throw ProfileIssue.busy
            }
            try await manager.removeFromPreferences()
        }
    }

    static func description(_ status: NEVPNStatus) -> String {
        switch status {
        case .connected: return "已连接"
        case .connecting: return "正在连接"
        case .reasserting: return "正在重连"
        case .disconnecting: return "正在断开"
        default: return Identity.paused && Identity.automatic && Identity.saved ? "已暂停" : "未连接"
        }
    }
}
