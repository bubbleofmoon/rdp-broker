import SwiftUI

struct RuleEditor: View {
    let store: RuleStore
    let current: RouteState?
    @Environment(\.dismiss) private var dismiss
    @State private var fromURL = true
    @State private var source = ""
    @State private var input = ""
    @State private var hours = 24
    @State private var preview: RouteState?
    @State private var busy = false
    @State private var probe = ""
    @State private var outcome = ""
    @State private var error = ""
    @State private var removing = false

    var body: some View {
        NavigationStack {
            Form {
                if let view = preview {
                    Section("预览") {
                        LabeledContent("网段", value: "\(view.stats.networks)")
                        LabeledContent("域名", value: "\(view.stats.domains)")
                        LabeledContent("例外", value: "\(view.stats.exceptions)")
                        LabeledContent("冲突或重复", value: "\(view.stats.conflicts) / \(view.stats.duplicates)")
                        LabeledContent("未支持", value: "\(view.stats.unsupported)")
                        LabeledContent("未命中", value: view.stats.fallback)
                        if let lines = view.stats.problemLines {
                            Text("请检查第 \(lines.map(String.init).joined(separator: "、")) 行。")
                        }
                        Text(view.ready ? "确认后使用系统网段路由，DNS 经 VPN 发送。连接中变更的规则在下次连接时生效。" :
                                "仅供预览。含域名、冲突、未支持的条件或不可用的路由，原有配置保持不变。")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    Section("验证一条规则") {
                        TextField("域名或 IP", text: $probe)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                        Button("测试匹配") {
                            do {
                                let hit = try store.query(probe)
                                let rule = hit.line == 0 ? "默认" : "第 \(hit.line) 行"
                                outcome = "\(hit.action) · \(rule)"
                            } catch { outcome = "无法匹配，请检查输入。" }
                        }
                        if !outcome.isEmpty { Text(outcome).font(.callout.bold()) }
                    }
                    Section {
                        if let token = view.token, view.ready {
                            Button("应用规则") {
                                do { try store.apply(token); dismiss() }
                                catch { self.error = "设置已变化，请重新预览。" }
                            }
                        }
                        Button("返回编辑") { cancelPreview() }
                    }
                } else {
                    Section {
                        Picker("来源", selection: $fromURL) {
                            Text("订阅地址").tag(true)
                            Text("粘贴规则").tag(false)
                        }.pickerStyle(.segmented)
                        if fromURL {
                            SecureField("https://…", text: $source)
                                .privacySensitive().autocorrectionDisabled()
                                #if os(iOS)
                                .keyboardType(.URL).textInputAutocapitalization(.never)
                                #endif
                            Stepper("每 \(hours) 小时检查", value: $hours, in: 1...168)
                            if let current, !current.source.isEmpty, source.isEmpty {
                                Button("仅调整现有订阅间隔") {
                                    do {
                                        try store.changeInterval(hours, revision: current.revision)
                                        dismiss()
                                    } catch {
                                        self.error = "订阅已变更，请重新打开规则管理。"
                                    }
                                }.disabled(hours == Int(current.hours))
                            }
                        } else {
                            TextEditor(text: $input).font(.system(.body,design:.monospaced))
                                .frame(minHeight:135).autocorrectionDisabled().privacySensitive()
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                            Text("示例\nIP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY")
                                .font(.system(.caption, design:.monospaced)).foregroundStyle(.secondary)
                        }
                    } footer: {
                        Text("系统路由只接受完整的网段列表。域名和 GFWList 可在这里查验，不能直接启用。")
                    }
                    Section {
                        Button("检查并预览") { inspect() }.disabled(fromURL ? source.isEmpty : input.isEmpty)
                        if current?.ready == true {
                            Button("清除规则与订阅",role:.destructive) { removing = true }
                        }
                    }
                }
                if busy { ProgressView("正在检查") }
                if !error.isEmpty { Text(error).foregroundStyle(.red) }
            }
            .disabled(busy)
            .navigationTitle("规则管理")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #else
            .formStyle(.grouped)
            .frame(minWidth: 490, minHeight: 520)
            #endif
            .toolbar { ToolbarItem(placement:.cancellationAction) { Button("取消") { dismiss() } } }
            .alert("清除所有规则并恢复全局模式？", isPresented: $removing) {
                Button("取消",role:.cancel) {}
                Button("清除",role:.destructive) {
                    do { try store.forget(); dismiss() }
                    catch { self.error = "清除失败，请检查本机存储。" }
                }
            }
        }
        .onAppear { hours = min(168, max(1, Int(current?.hours ?? 24))) }
        .onDisappear { cancelPreview() }
    }

    private func cancelPreview() {
        store.cancel()
        preview = nil
        probe = ""
        outcome = ""
        error = ""
    }

    private func inspect() {
        busy = true
        error = ""
        let text = fromURL ? "" : input
        let url = fromURL ? source : ""
        let interval = hours
        let storage = store
        Task {
            let value = await Task.detached {
                try? storage.preview(text: text, url: url, hours: interval)
            }.value
            busy = false
            if let value { preview = value }
            else { error = "无法读取列表。请检查 HTTPS 地址、格式或网络。" }
        }
    }
}
