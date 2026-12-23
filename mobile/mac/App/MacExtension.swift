import Foundation
import Security
import SystemExtensions

enum MacIssue: LocalizedError {
    case development, location, approval, restart, olderBuild, login, image, removal, update, noUpdatePackage
    case approvalPending, trash, cleanup

    var errorDescription: String? {
        switch self {
        case .development: return "开发包没有 Apple 授权。请安装已签名并公证的版本后再保存连接或启用 VPN。"
        case .location: return "请先用安装包将 RDP Broker 安装到“应用程序”文件夹。"
        case .approval: return "系统扩展未获批准。请在“系统设置”中检查网络扩展权限，然后重试。"
        case .approvalPending: return "已停止等待系统授权。请在“系统设置”中确认网络扩展状态，应用不会继续本次操作。"
        case .restart: return "系统要求重新启动 Mac。请重启后再次打开应用完成这项操作。"
        case .olderBuild: return "已安装的系统扩展版本更新，请使用新版应用。"
        case .login: return "未能更改登录设置。请在“系统设置”中检查登录项。"
        case .image: return "未找到唯一的连接二维码。请选择清晰的 PNG 或 JPEG 图片，大小不超过 8 MB。"
        case .removal: return "卸载尚未完成。请检查当前用户的权限，然后重试。"
        case .trash: return "无法将应用移到废纸篓，连接和规则仍保留。请确认有权移除应用，或联系 Mac 管理员。"
        case .cleanup: return "应用已移到废纸篓，但个人资料未完全清理。请先还原应用，再检查权限并重试。"
        case .update: return "无法验证此更新。现有应用已保留，请检查网络后重试。"
        case .noUpdatePackage: return "最新发行版还没有适用于 Mac 的原生安装包。"
        }
    }
}

// The delegate and the request live until the system accepts or rejects
// the change. A pending approval is never a successful activation.
// The Objective-C delegate predates actor isolation. Both requests below
// explicitly deliver to .main, so enforce the same boundary at runtime.
@MainActor
final class MacExtension: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    static let shared = MacExtension()
    private var pending: CheckedContinuation<Void, Error>?
    private var request: OSSystemExtensionRequest?
    private var removing = false
    private var refusedDowngrade = false
    private var timeout: Task<Void, Never>?

    static let available: Bool = {
        guard let task = SecTaskCreateFromSelf(nil),
              SecTaskCopyValueForEntitlement(task, "com.apple.developer.system-extension.install" as CFString, nil) as? Bool == true,
              let providers = SecTaskCopyValueForEntitlement(task, "com.apple.developer.networking.networkextension" as CFString, nil) as? [String]
        else { return false }
        return providers.contains("packet-tunnel-provider-systemextension")
    }()

    static func activate() async throws {
        guard available else { throw MacIssue.development }
        try await shared.change(remove: false)
    }

    static func deactivate() async throws {
        guard available else {
            if Identity.shared.bool(forKey: "extensionRequested") { throw MacIssue.development }
            return
        }
        try await shared.change(remove: true)
    }

    private func change(remove: Bool) async throws {
        guard pending == nil else { throw ProfileIssue.busy }
        guard Bundle.main.bundleURL.deletingLastPathComponent().standardizedFileURL.path == "/Applications" else {
            throw MacIssue.location
        }
        removing = remove
        refusedDowngrade = false
        let next: OSSystemExtensionRequest
        if remove {
            next = .deactivationRequest(forExtensionWithIdentifier: Identity.provider, queue: .main)
        } else {
            next = .activationRequest(forExtensionWithIdentifier: Identity.provider, queue: .main)
            Identity.shared.set(true, forKey: "extensionRequested")
        }
        try await withCheckedThrowingContinuation { completion in
            pending = completion
            request = next
            next.delegate = self
            timeout = Task { [weak self, weak next] in
                do { try await Task.sleep(for: .seconds(180)) } catch { return }
                if let next { self?.complete(next, error: .approvalPending) }
            }
            OSSystemExtensionManager.shared.submitRequest(next)
        }
    }

    // macOS owns the system prompt. Abandon only this app operation and
    // ignore late delegate callbacks, including any later approval.
    func stopWaiting() {
        if let request { complete(request, error: .approvalPending) }
    }

    private func complete(_ current: OSSystemExtensionRequest, error: MacIssue? = nil) {
        guard request === current, let result = pending else { return }
        timeout?.cancel()
        timeout = nil
        request = nil
        pending = nil
        NotificationCenter.default.post(name: .approvalChanged, object: nil)
        if let error { result.resume(throwing: error) }
        else {
            if removing { Identity.shared.removeObject(forKey: "extensionRequested") }
            result.resume()
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        guard request === self.request else { return }
        NotificationCenter.default.post(name: .approvalChanged, object: true)
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension next: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        guard self.request === request, !removing else { return .cancel }
        guard existing.bundleIdentifier == Identity.provider,
              next.bundleIdentifier == Identity.provider,
              next.bundleVersion.compare(existing.bundleVersion, options: .numeric) != .orderedAscending else {
            refusedDowngrade = true
            return .cancel
        }
        return .replace
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let failure = error as NSError
        if removing && failure.domain == OSSystemExtensionErrorDomain &&
            failure.code == OSSystemExtensionError.Code.extensionNotFound.rawValue {
            complete(request)
        } else {
            complete(request, error: refusedDowngrade ? .olderBuild : .approval)
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        complete(request, error: result == .completed ? nil : .restart)
    }
}

extension Notification.Name {
    static let approvalChanged = Notification.Name("RDPBrokerApproval")
}
