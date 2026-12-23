import Foundation
import Security

enum ProfileKeychain {
    private static var lookup: [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "active",
            kSecAttrService as String: Identity.base + ".profile"
        ]
        #if os(macOS)
        q[kSecUseDataProtectionKeychain as String] = true
        q[kSecAttrSynchronizable as String] = false
        #elseif !targetEnvironment(simulator)
        q[kSecAttrAccessGroup as String] = Bundle.main.object(forInfoDictionaryKey: "BrokerKeychain") as? String
        #endif
        return q
    }

    static func read() throws -> String {
        var q = lookup
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        let code = SecItemCopyMatching(q as CFDictionary, &item)
        if code == errSecItemNotFound { throw ProfileIssue.missing }
        guard code == errSecSuccess, let bytes = item as? Data,
              let raw = String(data: bytes, encoding: .utf8) else { throw ProfileIssue.access }
        return raw
    }

    static func save(_ raw: String) throws {
        let attrs: [String: Any] = [
            kSecValueData as String: Data(raw.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        var code = SecItemUpdate(lookup as CFDictionary, attrs as CFDictionary)
        if code == errSecItemNotFound {
            code = SecItemAdd(lookup.merging(attrs) { _, v in v } as CFDictionary, nil)
        }
        guard code == errSecSuccess else { throw ProfileIssue.access }
        Identity.shared.set(true, forKey: "paused")
        Identity.shared.set(true, forKey: "saved")
    }

    static func remove() throws {
        let code = SecItemDelete(lookup as CFDictionary)
        guard code == errSecSuccess || code == errSecItemNotFound else { throw ProfileIssue.access }
        Identity.shared.set(false, forKey: "automatic")
        Identity.shared.set(true, forKey: "paused")
        Identity.shared.set(false, forKey: "saved")
    }
}
