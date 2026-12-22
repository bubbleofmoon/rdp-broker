import SwiftUI
import NetworkExtension
import UIKit

private let brand = Color(red: 0.02, green: 0.42, blue: 0.37)
private let ink = Color(red: 0.055, green: 0.18, blue: 0.21)

struct DashboardView: View {
    @ObservedObject var model: Dashboard
    @State private var scanner = false
    @State private var editor = false
    @State private var forget = false
    @State private var manual = false
    @State private var input = ""
    @Environment(\.scenePhase) var phase

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 10) {
                        Image(systemName: "point.3.connected.trianglepath.dotted")
                            .font(.system(size: 22, weight: .bold))
                            .foregroundStyle(.mint).frame(width: 40, height: 40)
                            .background(ink, in: RoundedRectangle(cornerRadius: 12))
                        Text("RDP Broker").font(.title2.bold())
                        Spacer()
                        Menu {
                            Button("快捷控制说明", systemImage: "switch.2") {
                                model.message = "在“快捷指令”中查找 RDP Broker，可连接、断开、切换或查询状态。iOS 18 可添加控制中心开关，支持操作按钮的机型可将它分配给按钮。"
                            }
                            Button("打开设置", systemImage: "gearshape") {
                                if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                            }
                        } label: { Image(systemName: "ellipsis.circle").font(.title2) }
                        .accessibilityLabel("更多设置")
                    }
                    connection
                    profile
                    rules
                    recovery
                    Text("仅支持本项目的私密链接。个人 VPN 转发 TCP 和 UDP，部分系统流量由 iOS 管理。")
                        .font(.footnote).foregroundStyle(.secondary).padding(.horizontal, 4)
                }
                .padding(18)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .toolbar(.hidden, for: .navigationBar)
            .tint(brand)
            .sheet(isPresented: $scanner) {
                QRScan { raw in
                    scanner = false
                    if let raw {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { model.preview(raw) }
                    }
                }
            }
            .sheet(isPresented: $editor, onDismiss: { Task { await model.reload() } }) {
                if let store = model.store { RuleEditor(store: store, current: model.routing) }
                else { Text("共享存储不可用，请确认 App Group 配置。").padding() }
            }
            .sheet(isPresented: $manual, onDismiss: { input = "" }) {
                NavigationStack {
                    Form {
                        SecureField("rdpbroker://…", text: $input)
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                            .privacySensitive().accessibilityIdentifier("privateLink")
                        Text("链接包含凭据，仅在确认后存入本机钥匙串。").font(.footnote)
                    }
                    .navigationTitle("粘贴私密链接").navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) { Button("取消") { manual = false } }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("预览") {
                                let copy = input
                                input = ""
                                manual = false
                                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { model.preview(copy) }
                            }.disabled(input.isEmpty)
                        }
                    }
                }.presentationDetents([.medium, .large])
            }
            .alert("保存这个连接？", isPresented: Binding(get: { model.importHost != nil }, set: { if !$0 { model.importHost = nil } })) {
                Button("取消", role: .cancel) { model.discard() }
                Button("保存") { model.save() }
            } message: {
                Text("\(model.importHost ?? "")\n凭据保存在本机钥匙串。首次连接需要系统授权。")
            }
            .alert("移除本机连接？", isPresented: $forget) {
                Button("取消", role: .cancel) {}
                Button("移除", role: .destructive) { model.remove() }
            } message: { Text("同时移除本应用的 VPN 配置。规则订阅可在规则管理里单独清除。") }
            .alert("RDP Broker", isPresented: Binding(get: { model.message != nil }, set: { if !$0 { model.message = nil } })) {
                Button("好") { model.message = nil }
            } message: { Text(model.message ?? "") }
        }
        .overlay { if phase != .active { Color(uiColor: .systemGroupedBackground).ignoresSafeArea() } }
    }

    private var connection: some View {
        VStack(spacing: 14) {
            Text(model.headline).font(.title2.bold())
            Button(action: model.toggle) {
                ZStack {
                    Circle().fill(Color.mint.opacity(0.15))
                    Circle().fill(model.status == .connected ? Color.mint : Color(red: 0.83, green: 0.97, blue: 0.92)).padding(11)
                    if model.busy { ProgressView().tint(ink).scaleEffect(1.3) }
                    else { Image(systemName: "power").font(.system(size: 42, weight: .medium)).foregroundStyle(ink) }
                }.frame(width: 134, height: 134)
            }
            .buttonStyle(.plain).accessibilityIdentifier("power")
            .accessibilityLabel(model.active ? "断开 VPN" : "连接 VPN")
            .disabled(model.busy || model.status == .disconnecting)
            Text(model.caption).font(.subheadline).multilineTextAlignment(.center).foregroundStyle(.white.opacity(0.85))
        }
        .frame(maxWidth: .infinity).padding(22)
        .foregroundStyle(.white).background(ink, in: RoundedRectangle(cornerRadius: 24))
    }

    private var profile: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("服务器").font(.headline)
                Spacer()
                if model.endpoint != nil { Button("移除", role: .destructive) { forget = true } }
            }
            Text(model.endpoint ?? "尚未导入连接").foregroundStyle(.secondary).font(.subheadline)
                .lineLimit(2).privacySensitive()
            HStack(spacing: 10) {
                Button { scanner = true } label: { Label("扫码",systemImage:"qrcode.viewfinder").frame(maxWidth: .infinity) }
                    .buttonStyle(.borderedProminent).accessibilityIdentifier("scan")
                Button { manual = true } label: { Label("粘贴链接", systemImage:"doc.on.clipboard").frame(maxWidth: .infinity) }
                    .buttonStyle(.bordered).accessibilityIdentifier("paste")
            }.controlSize(.large)
        }.panel().disabled(!model.canEdit)
    }

    private var rules: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("流量模式").font(.headline)
            Picker("流量模式", selection: Binding<Bool>(get: { model.routing?.rules ?? false }, set: { on in
                if on && model.routing?.ready != true { editor = true } else { model.selectRules(on) }
            })) {
                Text("全局").tag(false)
                Text("规则").tag(true)
            }.pickerStyle(.segmented)
            Text(model.routing?.rules == true ? "IPv4 和 IPv6 按系统网段分流。未匹配走 \(model.routing?.stats.fallback ?? "VPN")。" :
                    "IPv4 和 IPv6 默认使用 VPN，内网访问可能受限。")
                .font(.subheadline)
            Text("DNS 通过 VPN 发送到 1.1.1.1。系统保留路由优先。更改在下次连接时生效。")
                .font(.footnote).foregroundStyle(.secondary)
            if let data = model.routing, data.ready {
                Text(data.source.isEmpty ? "本地规则" : data.source).font(.subheadline.bold())
                if data.last > 0 { Text("上次保存 \(Date(timeIntervalSince1970: TimeInterval(data.last)).formatted())").font(.caption) }
                if data.next > 0 {
                    Text("计划检查 \(Date(timeIntervalSince1970: TimeInterval(data.next)).formatted())，系统可能延后").font(.caption)
                    if Identity.shared.bool(forKey: "scheduleUnavailable") {
                        Text("系统暂未接受后台请求，连接时会检查。").font(.caption)
                    }
                }
                if !data.error.isEmpty { Text("更新失败，已保留上一版。").font(.caption).foregroundStyle(.orange) }
            }
            HStack {
                Button("管理规则") { editor = true }.accessibilityIdentifier("manageRules")
                Spacer()
                if model.routing?.next ?? 0 > 0 { Button("立即更新") { model.refresh() } }
            }.buttonStyle(.bordered)
        }.panel().disabled(model.busy)
    }

    private var recovery: some View {
        VStack(alignment: .leading,spacing: 9) {
            Toggle("自动唤醒", isOn: Binding(get: { model.automatic }, set: model.changeRecovery))
                .font(.headline).disabled(model.busy || model.endpoint == nil)
            Text(!model.automatic ? "默认手动连接。打开后，在下次主动连接时允许系统按需恢复。" :
                Identity.paused ? "已暂停，直到你手动连接。" : "网络变化后按需恢复。手动断开会暂停自动连接。")
                .font(.footnote).foregroundStyle(.secondary)
        }.panel()
    }
}

private extension View {
    func panel() -> some View {
        self.padding(18).background(Color(uiColor:.secondarySystemGroupedBackground),in:RoundedRectangle(cornerRadius:20))
    }
}
