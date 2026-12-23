import Foundation
import Security
#if os(iOS)
import WidgetKit
#endif

enum ProfileIssue: LocalizedError {
    case access, missing, busy, unavailable, permissions
    var errorDescription: String? {
        switch self {
        #if os(macOS)
        case .access: return "无法访问钥匙串或本机规则，请检查登录和应用权限。"
        #else
        case .access: return "无法访问共享存储，请检查设备签名和 App Group。"
        #endif
        case .missing: return "请先在 RDP Broker 中导入私密链接。"
        case .busy: return "连接状态正在变化，请稍后重试。"
        case .unavailable: return "当前无法使用 VPN，请检查网络和服务端版本。"
        case .permissions: return "请在系统设置中允许此 VPN 配置。"
        }
    }
}

enum Identity {
    static let base = Bundle.main.object(forInfoDictionaryKey: "BrokerID") as! String
    #if os(macOS)
    static let shared = UserDefaults.standard
    #else
    static let group = Bundle.main.object(forInfoDictionaryKey: "BrokerGroup") as! String
    static let shared = UserDefaults(suiteName: group)!
    #endif
    static var automatic: Bool { shared.bool(forKey: "automatic") }
    static var paused: Bool { shared.object(forKey: "paused") as? Bool ?? true }
    static var saved: Bool { shared.bool(forKey: "saved") }
    static var provider: String { base + ".tunnel" }
    static var refreshID: String { base + ".rules" }
    static var controlID: String { base + ".connection" }

    // Extension completion can end the process. Request the system refresh
    // before handing control back to NetworkExtension.
    static func refreshControls(then completion: @escaping () -> Void = {}) {
        #if os(iOS)
        if #available(iOS 18.0, *) {
            Task { @MainActor in
                ControlCenter.shared.reloadControls(ofKind: controlID)
                completion()
            }
        } else {
            completion()
        }
        #else
        completion()
        #endif
    }

    // Only iOS has the same per-user App Group on both sides. The Mac
    // provider must not read or write a system user's preferences.
    static func publishFromTunnel(_ value: Any?, forKey key: String) {
        #if os(iOS)
        shared.set(value, forKey: key)
        #endif
    }
}
