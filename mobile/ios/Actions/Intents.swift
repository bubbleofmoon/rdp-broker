import AppIntents
import NetworkExtension

struct StartVPN: AppIntent {
    static var title: LocalizedStringResource = "连接 RDP Broker"
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    func perform() async throws -> some IntentResult {
        try await VPNControl.perform(.start)
        return .result()
    }
}
struct StopVPN: AppIntent {
    static var title: LocalizedStringResource = "断开 RDP Broker"
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    func perform() async throws -> some IntentResult {
        try await VPNControl.perform(.stop)
        return .result()
    }
}
struct ToggleVPN: AppIntent {
    static var title: LocalizedStringResource = "切换 RDP Broker"
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    func perform() async throws -> some IntentResult {
        try await VPNControl.perform(.toggle)
        return .result()
    }
}
struct VPNStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "查询 RDP Broker 连接状态"
    @MainActor func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let manager = try await VPNControl.profile()
        return .result(value: VPNControl.description(manager?.connection.status ?? .invalid))
    }
}

@available(iOS 18.0, *)
struct SetBrokerConnection: SetValueIntent {
    static var title: LocalizedStringResource = "设置 RDP Broker 连接"
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    @Parameter(title: "连接") var value: Bool
    func perform() async throws -> some IntentResult {
        try await VPNControl.perform(value ? .start : .stop)
        return .result()
    }
}
