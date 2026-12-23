import NetworkExtension
import SwiftUI
#if os(iOS)
import AppIntents
import BackgroundTasks
import WidgetKit

@main
struct BrokerApp: App {
    @Environment(\.scenePhase) private var phase
    @StateObject private var model = Dashboard()

    var body: some Scene {
        WindowGroup {
            DashboardView(model: model)
                .task { await model.reload() }
                .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { note in
                    guard let connection = note.object as? NEVPNConnection else { return }
                    model.statusChanged(connection)
                }
        }
        .onChange(of: phase) { _, new in
            if new == .active { Task { await model.reload() } }
        }
        .backgroundTask(.appRefresh(Identity.refreshID)) {
            guard let store = try? RuleStore() else { return }
            _ = await Task.detached(priority: .utility) { store.refresh() }.value
            if let current = try? store.snapshot() { RefreshSchedule.plan(current) }
        }
    }
}

enum RefreshSchedule {
    static func plan(_ data: RouteState) {
        BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: Identity.refreshID)
        guard data.next > 0 else { return }
        let request = BGAppRefreshTaskRequest(identifier: Identity.refreshID)
        request.earliestBeginDate = max(Date(timeIntervalSince1970: TimeInterval(data.next)), Date().addingTimeInterval(60))
        do {
            try BGTaskScheduler.shared.submit(request)
            Identity.shared.removeObject(forKey: "scheduleUnavailable")
        } catch {
            Identity.shared.set(true, forKey: "scheduleUnavailable")
        }
    }
}

#endif

@MainActor
final class Dashboard: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var endpoint: String?
    @Published private(set) var automatic = Identity.automatic
    @Published private(set) var routing: RouteState?
    @Published private(set) var busy = false
    @Published var message: String?
    @Published var importHost: String?
    private var pendingImport: String?
    private var manager: NETunnelProviderManager?
    private var version: UInt = 0
    let store = try? RuleStore()

    var active: Bool { VPNControl.active(status) }
    var canEdit: Bool { !busy && !active && status != .disconnecting }
    var headline: String { VPNControl.description(status) }
    var caption: String {
        if status == .connected {
            let applied = Identity.shared.string(forKey: "activeRevision") ?? ""
            if applied != (routing?.routeID ?? "") { return "规则已更新，下次连接生效" }
            return "TCP + UDP  ·  点按断开"
        }
        if status == .connecting || status == .reasserting { return "点按取消并暂停自动恢复" }
        if status == .disconnecting { return "正在关闭系统连接" }
        if Identity.shared.string(forKey: "failure") == "old" { return "请升级到支持 UDP 的服务端" }
        if Identity.shared.string(forKey: "failure") == "unreachable" { return "检查服务端和链接后点按重试" }
        if endpoint == nil { return "扫码或粘贴链接，导入后手动连接" }
        return "点按连接"
    }

    func statusChanged(_ connection: NEVPNConnection) {
        if let manager, connection === manager.connection {
            record(connection.status)
            Identity.refreshControls()
        } else { Task { await reload() } }
    }

    private func record(_ next: NEVPNStatus) {
        #if os(macOS)
        if next == .connected {
            Identity.shared.removeObject(forKey: "failure")
        } else if next == .disconnected || next == .invalid {
            if (status == .connecting || status == .reasserting) && !Identity.paused {
                Identity.shared.set("unreachable", forKey: "failure")
            }
            Identity.shared.removeObject(forKey: "activeRevision")
            if active || status == .disconnecting { Identity.shared.set(true, forKey: "paused") }
        }
        #endif
        status = next
    }

    func reload() async {
        version &+= 1
        let id = version
        let current: NETunnelProviderManager?
        do { current = try await VPNControl.profile() }
        catch {
            guard version == id else { return }
            #if os(macOS)
            // A failed preferences read is not a disconnect notification.
            message = ProfileIssue.permissions.errorDescription
            return
            #else
            current = nil
            #endif
        }
        guard id == version else { return }
        manager = current
        record(current?.connection.status ?? .disconnected)
        automatic = Identity.automatic
        #if os(macOS)
        endpoint = MacExtension.available ? (try? ProfileKeychain.read()).flatMap { RBPreview($0) } : nil
        #else
        endpoint = (try? ProfileKeychain.read()).flatMap { RBPreview($0) }
        #endif
        if let store {
            let state = await Task.detached { try? store.snapshot() }.value
            guard version == id else { return }
            routing = state
            #if os(iOS)
            if let state { RefreshSchedule.plan(state) }
            #endif
        }
        Identity.refreshControls()
    }

    func perform(_ job: @escaping @MainActor () async throws -> Void) {
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do { try await job() }
            catch {
                #if os(macOS)
                message = (error as? MacIssue)?.errorDescription ?? (error as? ProfileIssue)?.errorDescription
                    ?? "操作未完成，请检查系统设置。"
                #else
                message = (error as? ProfileIssue)?.errorDescription ?? "操作未完成，请检查系统设置。"
                #endif
            }
            await reload()
        }
    }

    func toggle() {
        guard endpoint != nil else { message = "请先扫码或粘贴私密链接。"; return }
        let request: VPNControl.Action = active ? .stop : .start
        perform {
            Identity.shared.removeObject(forKey: "failure")
            try await VPNControl.perform(request)
        }
    }

    func changeRecovery(_ on: Bool) {
        perform { try await VPNControl.setAutomatic(on) }
    }

    func preview(_ raw: String) {
        discard()
        let link = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard canEdit, let host = RBPreview(link) else {
            message = "请使用带证书指纹的 RDP Broker 私密链接。"
            return
        }
        pendingImport = link
        importHost = host
    }

    func discard() { pendingImport = nil; importHost = nil }

    func save() {
        guard canEdit, let link = pendingImport else { discard(); return }
        discard()
        perform {
            #if os(macOS)
            guard MacExtension.available else { throw MacIssue.development }
            #endif
            if let current = try await VPNControl.profile() {
                guard !VPNControl.active(current.connection.status), current.connection.status != .disconnecting else {
                    throw ProfileIssue.busy
                }
                if current.isOnDemandEnabled { try await VPNControl.perform(.stop) }
            }
            try ProfileKeychain.save(link)
            Identity.shared.removeObject(forKey: "failure")
        }
    }

    func remove() {
        perform {
            try await VPNControl.remove()
            try ProfileKeychain.remove()
            Identity.shared.removeObject(forKey: "failure")
        }
    }

    func selectRules(_ enabled: Bool) {
        guard let store else { message = ProfileIssue.access.errorDescription; return }
        perform { try await Task.detached { try store.select(enabled) }.value }
    }

    func refresh() {
        guard let store else { return }
        perform {
            let ok = await Task.detached { store.refresh(force: true) }.value
            if !ok { self.message = "更新失败，已保留上次可用的规则。" }
        }
    }
}
