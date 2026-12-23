import AppKit
import NetworkExtension
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

private let ink = Color(red: 0.055, green: 0.18, blue: 0.21)
private let seafoam = Color(red: 0.68, green: 0.96, blue: 0.86)

struct MacDashboard: View {
    @ObservedObject var model: Dashboard
    @ObservedObject var desktop: DesktopState
    @State private var manual = false
    @State private var pendingLink = ""
    @State private var pendingRemoval = false
    @State private var forget = false
    @State private var readingImage = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 0) {
            statusPanel.frame(width: 245)
            VStack(alignment: .leading, spacing: 20) {
                HStack {
                    Text("连接").font(.title2.weight(.semibold))
                    Spacer()
                    if model.busy || readingImage { ProgressView().controlSize(.small) }
                    Button { desktop.settings = true } label: {
                        Label("设置", systemImage: "gearshape")
                    }.disabled(model.busy).help("设置、检查更新或卸载  ⌘,")
                }
                profile
                Divider()
                routing
                Divider()
                Toggle(isOn: Binding(get: { model.automatic }, set: model.changeRecovery)) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("自动恢复").font(.body.weight(.medium))
                        Text(model.active ? "如需更改，请先断开连接。" : "连接期间，网络切换或唤醒时重连。手动断开即暂停。")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .toggleStyle(.switch).disabled(!model.canEdit)
                Spacer(minLength: 0)
                if desktop.needsApproval {
                    HStack {
                        Text("请在系统设置中允许更改网络扩展。")
                        Spacer()
                        Button("停止等待") { MacExtension.shared.stopWaiting() }
                    }
                } else if !MacExtension.available {
                    Label("无签名开发包仅供预览。保存和连接需要 Apple 授权。", systemImage: "info.circle")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 28).padding(.vertical, 24)
            .frame(maxWidth: 620, maxHeight: .infinity, alignment: .topLeading)
        }
        .frame(minWidth: 690, maxWidth: 865, minHeight: 455, maxHeight: 720)
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(isPresented: $manual, onDismiss: {
            defer { pendingLink = "" }
            if !pendingLink.isEmpty { model.preview(pendingLink) }
        }) { LinkEntry { raw in pendingLink = raw; manual = false } }
        .sheet(isPresented: $desktop.editingRules, onDismiss: { Task { await model.reload() } }) {
            if let store = model.store { RuleEditor(store: store, current: model.routing) }
        }
        .sheet(isPresented: $desktop.settings, onDismiss: {
            if pendingRemoval { pendingRemoval = false; desktop.removeApp = true }
        }) { preferences }
        .alert(MacExtension.available ? "保存这个连接？" : "连接预览",
               isPresented: Binding(get: { model.importHost != nil }, set: { if !$0 { model.importHost = nil } })) {
            if MacExtension.available {
                Button("取消", role: .cancel) { model.discard() }
                Button("保存到钥匙串") { model.save() }
            } else {
                Button("完成", role: .cancel) { model.discard() }
            }
        } message: {
            let notice = MacExtension.available ? "保存后仍需手动连接。首次连接需要系统授权。" :
                "链接格式有效。预览版未保存这条链接，也没有发起连接。"
            Text("\(model.importHost ?? "")\n\(notice)")
        }
        .alert("移除本机连接？", isPresented: $forget) {
            Button("取消", role: .cancel) {}
            Button("移除", role: .destructive) { model.remove() }
        } message: { Text("这会删除钥匙串中的连接和本应用的 VPN 配置，保留规则订阅。") }
        .alert("卸载 RDP Broker？", isPresented: $desktop.removeApp) {
            Button("取消", role: .cancel) {}
            Button("卸载", role: .destructive) { desktop.uninstall(model) }
        } message: {
            Text("将断开连接、移除系统扩展和登录项，把应用移到废纸篓后删除本应用的链接及规则。终端版和其他 VPN 保持原样。")
        }
        .alert("此 Mac 需要在访达中移除应用", isPresented: $desktop.finderRemoval) {
            Button("保留资料", role: .cancel) {}
            Button("清除资料并在访达中显示", role: .destructive) {
                desktop.uninstall(model, finishInFinder: true)
            }
        } message: {
            Text("应用无法自行移到废纸篓，连接和规则仍保留。继续会先删除个人资料并退出。请在访达中将选中的应用移到废纸篓，按提示取得管理员授权。")
        }
        .alert("有新的 Mac 版本", isPresented: Binding(get: { desktop.update != nil }, set: { if !$0 { desktop.update = nil } }),
               presenting: desktop.update) { release in
            Button("取消", role: .cancel) {}
            Button("验证并打开安装器") { model.perform { try await release.install() } }
        } message: { release in Text("下载 \(release.tag) 并验证 Apple 签名和公证。安装时可能需要重新连接。") }
        .alert("RDP Broker", isPresented: Binding(get: { model.message != nil && !desktop.settings },
                                                 set: { if !$0 { model.message = nil } })) {
            Button("好") { model.message = nil }
        } message: { Text(model.message ?? "") }
    }

    private var statusPanel: some View {
        VStack(spacing: 16) {
            HStack(spacing: 7) {
                Image(nsImage: NSApplication.shared.applicationIconImage).resizable().frame(width: 34, height: 34)
                    .accessibilityHidden(true)
                Text("RDP Broker").font(.system(size: 16, weight: .semibold))
            }.frame(maxWidth: .infinity, alignment: .leading)
            Spacer()
            Button {
                if model.endpoint == nil && !model.active { manual = true }
                else { model.toggle() }
            } label: {
                ZStack {
                    Circle().stroke(seafoam.opacity(0.25), lineWidth: 1)
                    Circle().fill(model.status == .connected ? Color.mint : seafoam).padding(9)
                    Image(systemName: model.endpoint == nil && !model.active ? "plus" : "power")
                        .font(.system(size: 42, weight: .medium)).foregroundStyle(ink)
                }.frame(width: 120, height: 120).contentShape(Circle())
            }
            .buttonStyle(.plain)
            .disabled(model.busy || model.status == .disconnecting)
            .help(controlTitle).accessibilityLabel(controlTitle)
            .keyboardShortcut(.return, modifiers: .command)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: model.status)
            VStack(spacing: 8) {
                Text(model.headline).font(.system(size: 24, weight: .semibold))
                Text(model.endpoint == nil ? (MacExtension.available ? "导入链接后，手动连接" : "导入链接，预览连接地址") : model.caption)
                    .font(.body).foregroundStyle(seafoam).multilineTextAlignment(.center)
            }
            Spacer()
            Text("⌘ ↵  \(controlTitle)").font(.callout).foregroundStyle(seafoam)
        }
        .padding(26).frame(maxWidth: .infinity, maxHeight: .infinity)
        .foregroundStyle(.white).background(ink)
    }

    private var controlTitle: String {
        if model.active { return "断开连接" }
        return model.endpoint == nil ? "导入连接" : "连接 VPN"
    }

    private var profile: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let endpoint = model.endpoint {
                Text(endpoint).font(.headline).lineLimit(1).truncationMode(.middle).privacySensitive()
            } else {
                Text("从服务端复制私密链接，或选择一张二维码图片。")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button { manual = true } label: {
                    Label(model.endpoint == nil ? "粘贴链接" : "更换链接", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(.borderedProminent).keyboardShortcut("l")
                Button { importImage() } label: { Label("读取二维码", systemImage: "qrcode") }
                if model.endpoint != nil {
                    Spacer()
                    Button("移除…", role: .destructive) { forget = true }
                }
            }.controlSize(.large).disabled(!model.canEdit || readingImage)
        }
    }

    private var routing: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text("路由").font(.headline)
                Spacer()
                Button("管理规则…") { desktop.editingRules = true }
                    .disabled(model.store == nil || model.busy)
            }
            Picker("路由模式", selection: Binding(get: { model.routing?.rules == true }, set: { requested in
                if requested && model.routing?.ready != true { desktop.editingRules = true }
                else { model.selectRules(requested) }
            })) {
                Text("全局").tag(false)
                Text("按网段").tag(true)
            }
            .pickerStyle(.segmented).labelsHidden().disabled(model.busy || model.routing == nil)
            Text(helpText).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let state = model.routing, state.next > 0 {
                HStack {
                    Text(state.error.isEmpty ? "下次检查 \(Date(timeIntervalSince1970: TimeInterval(state.next)).formatted(date: .abbreviated, time: .shortened))" : "更新失败，已保留上次可用的规则。")
                        .font(.callout).lineLimit(2)
                    Spacer()
                    Button("立即更新") { model.refresh() }.disabled(model.busy)
                }
            }
        }
    }

    private var helpText: String {
        guard let state = model.routing else { return "正在读取本机规则。如无法读取，连接将停止。" }
        if state.rules { return "按已批准的 IPv4 和 IPv6 网段连接。更改在下次连接时生效。" }
        return "连接后，IPv4、IPv6 和 DNS 经 VPN 发送。选择「按网段」可导入规则。"
    }

    private var preferences: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("设置").font(.title2.weight(.semibold))
            Toggle("登录时打开 RDP Broker", isOn: Binding(get: { desktop.login }, set: { desktop.changeLogin($0, model) }))
                .toggleStyle(.switch).disabled(model.busy)
            if desktop.loginRequiresApproval {
                HStack {
                    Button("在系统设置中允许登录项") { SMAppService.openSystemSettingsLoginItems() }
                    Button("取消登录请求") { desktop.changeLogin(false, model) }
                }
            }
            Text("登录时打开不会自动连接。关闭窗口后仍可使用菜单栏控制 VPN。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Divider()
            HStack {
                Text("RDP Broker \(InstallerUpdate.current)")
                Spacer()
                Button("检查更新…") { desktop.checkUpdate(model) }
            }
            if let message = model.message { Text(message).foregroundStyle(.orange) }
            Divider()
            HStack {
                Button("卸载应用…", role: .destructive) { pendingRemoval = true; desktop.settings = false }
                Spacer()
                Button("完成") { desktop.settings = false; model.message = nil }.keyboardShortcut(.defaultAction)
            }
        }
        .disabled(model.busy).padding(24).frame(width: 420)
    }

    private func importImage() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.png, .jpeg]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        readingImage = true
        Task {
            defer { readingImage = false }
            let raw = await Task.detached { QRImport.read(url) }.value
            guard let raw else { model.message = MacIssue.image.errorDescription; return }
            model.preview(raw)
        }
    }
}

private struct LinkEntry: View {
    let confirm: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var raw = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("粘贴私密链接").font(.title2.weight(.semibold))
            SecureField("rdpbroker://…", text: $raw).privacySensitive().focused($focused)
                .textFieldStyle(.roundedBorder).controlSize(.large)
            Text("下一步只预览地址，确认后才会保存到本机钥匙串。")
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("取消") { raw = ""; dismiss() }.keyboardShortcut(.cancelAction)
                Button("预览") { let value = raw; raw = ""; confirm(value) }
                    .keyboardShortcut(.defaultAction).disabled(raw.isEmpty)
            }
        }
        .frame(width: 396).padding(24).onAppear { focused = true }
        .onDisappear { raw = "" }
    }
}
