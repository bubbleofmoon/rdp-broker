import AppKit
import NetworkExtension
import ServiceManagement
import SwiftUI

@main
struct BrokerMac: App {
    @StateObject private var model = Dashboard()
    @StateObject private var desktop = DesktopState()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("RDP Broker", id: "dashboard") {
            MacDashboard(model: model, desktop: desktop)
                .task { await model.reload() }
                .onAppear { desktop.readLogin() }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    desktop.readLogin()
                    Task { await model.reload() }
                }
                #if BROKER_SMOKE
                .task { await MacSmoke.run(model: model) }
                #endif
        }
        .defaultSize(width: 720, height: 464)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button("设置…") { showWindow(settings: true) }.keyboardShortcut(",")
            }
            CommandGroup(after: .appInfo) {
                Button("检查更新…") { showWindow(); desktop.checkUpdate(model) }.disabled(model.busy)
            }
        }

        MenuBarExtra {
            Text(model.headline)
            if model.endpoint != nil {
                Button(model.active ? "断开并暂停" : "连接") {
                    // A menu action may require a system prompt or report an error.
                    if !model.active { showWindow() }
                    model.toggle()
                }.disabled(model.busy || model.status == .disconnecting)
            }
            Button(model.endpoint == nil ? "导入连接…" : "打开 RDP Broker") { showWindow() }
            Button("设置…") { showWindow(settings: true) }
            Divider()
            Button("退出 RDP Broker") { NSApp.terminate(nil) }.keyboardShortcut("q")
        } label: {
            Label("RDP Broker · \(model.headline)", systemImage: model.status == .connected
                  ? "lock.shield.fill" : model.active ? "arrow.triangle.2.circlepath" : "lock.open")
                .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { notification in
                    if let connection = notification.object as? NEVPNConnection { model.statusChanged(connection) }
                }
                .onReceive(NotificationCenter.default.publisher(for: .approvalChanged)) { note in
                    desktop.needsApproval = note.object as? Bool ?? false
                }
                .onReceive(Timer.publish(every: 60, tolerance: 10, on: .main, in: .common).autoconnect()) { _ in
                    desktop.refreshIfDue(model)
                }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)) { _ in
                    desktop.refreshIfDue(model)
                }
                .task { await model.reload(); desktop.refreshIfDue(model) }
        }
    }

    private func showWindow(settings: Bool = false) {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "dashboard")
        if settings { desktop.settings = true }
    }
}

@MainActor
final class DesktopState: ObservableObject {
    @Published var settings = false
    @Published var needsApproval = false
    @Published var login = false
    @Published var loginRequiresApproval = false
    @Published var removeApp = false
    @Published var finderRemoval = false
    @Published var update: InstallerUpdate?
    @Published var editingRules = false
    private var refreshing = false

    func readLogin() {
        let status = SMAppService.mainApp.status
        login = status == .enabled
        loginRequiresApproval = status == .requiresApproval
    }

    func changeLogin(_ on: Bool, _ model: Dashboard) {
        model.perform {
            guard MacExtension.available else { throw MacIssue.development }
            defer { self.readLogin() }
            do {
                if on { try SMAppService.mainApp.register() }
                else { try await SMAppService.mainApp.unregister() }
            } catch { throw MacIssue.login }
        }
    }

    func refreshIfDue(_ model: Dashboard) {
        guard !model.busy, !refreshing, !editingRules,
              let due = model.routing?.next, due > 0, due <= Int64(Date().timeIntervalSince1970),
              let store = model.store else { return }
        refreshing = true
        Task {
            _ = await Task.detached(priority: .utility) { store.refresh() }.value
            await model.reload()
            refreshing = false
        }
    }

    func checkUpdate(_ model: Dashboard) {
        settings = false
        model.perform {
            if let release = try await InstallerUpdate.check() {
                self.update = release
            } else { model.message = "当前已是最新版本。" }
        }
    }

    func uninstall(_ model: Dashboard, finishInFinder: Bool = false) {
        model.perform {
            guard !self.refreshing else { throw ProfileIssue.busy }
            do { try await MacRemoval.run(store: model.store, finishInFinder: finishInFinder) }
            catch MacIssue.trash { self.finderRemoval = true }
        }
    }
}
