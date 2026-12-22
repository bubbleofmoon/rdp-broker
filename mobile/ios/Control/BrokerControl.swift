import AppIntents
import NetworkExtension
import SwiftUI
import WidgetKit

@main
struct BrokerControl: ControlWidget {
    struct Provider: ControlValueProvider {
        var previewValue: Bool { false }
        @MainActor func currentValue() async throws -> Bool {
            let manager = try await VPNControl.profile()
            return manager?.connection.status == .connected
        }
    }
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: Identity.base + ".connection", provider: Provider()) { isOn in
            ControlWidgetToggle("RDP Broker", isOn: isOn, action: SetBrokerConnection()) { value in
                Label(value ? "已连接" : "未连接", systemImage: "network")
            }.tint(.mint)
        }
        .displayName("RDP Broker")
        .description("连接或暂停 VPN。可在支持的机型上分配给操作按钮。")
    }
}
