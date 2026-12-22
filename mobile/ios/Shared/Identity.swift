import Foundation
import Security
import WidgetKit

enum ProfileIssue: LocalizedError {
    case access, missing, busy, unavailable, permissions
    var errorDescription: String? {
        switch self {
        case .access: return "无法访问共享存储，请检查设备签名和 App Group。"
        case .missing: return "请先在 RDP Broker 中导入私密链接。"
        case .busy: return "连接状态正在变化，请稍后重试。"
        case .unavailable: return "当前无法使用 VPN，请检查网络和服务端版本。"
        case .permissions: return "请在系统设置中允许此 VPN 配置。"
        }
    }
}

enum Identity {
    static let base = Bundle.main.object(forInfoDictionaryKey: "BrokerID") as! String
    static let group = Bundle.main.object(forInfoDictionaryKey: "BrokerGroup") as! String
    static let shared = UserDefaults(suiteName: group)!
    static var automatic: Bool { shared.bool(forKey: "automatic") }
    static var paused: Bool { shared.object(forKey: "paused") as? Bool ?? true }
    static var saved: Bool { shared.bool(forKey: "saved") }
    static var provider: String { base + ".tunnel" }
    static var refreshID: String { base + ".rules" }
    static var controlID: String { base + ".connection" }

    // Extension completion can end the process. Request the system refresh
    // before handing control back to NetworkExtension.
    static func refreshControls(then completion: @escaping () -> Void = {}) {
        if #available(iOS 18.0, *) {
            Task { @MainActor in
                ControlCenter.shared.reloadControls(ofKind: controlID)
                completion()
            }
        } else {
            completion()
        }
    }
}
