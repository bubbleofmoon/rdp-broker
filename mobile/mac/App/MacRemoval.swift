import AppKit
import NetworkExtension
import ServiceManagement

@MainActor
enum MacRemoval {
    static func run(store: RuleStore?) async throws {
        let app = Bundle.main.bundleURL.standardizedFileURL
        let preview = Identity.base == "io.github.bubbleofmoon.rdpbroker.mac.preview"
        let name = preview ? "RDP Broker Preview.app" : "RDP Broker.app"
        guard app.path == "/Applications/" + name, app.resolvingSymlinksInPath().path == app.path,
              Bundle.main.bundleIdentifier == Identity.base else { throw MacIssue.location }
        guard preview || MacExtension.available else { throw MacIssue.development }

        if !preview {
            // Preserve the profile, login item and credentials until the user
            // approves extension removal, including a requested reboot.
            try await VPNControl.perform(.stop)
            let end = ContinuousClock.now.advanced(by: .seconds(12))
            while let manager = try await VPNControl.profile(),
                  ![.invalid, .disconnected].contains(manager.connection.status) {
                guard ContinuousClock.now < end else { throw ProfileIssue.busy }
                try await Task.sleep(for: .milliseconds(200))
            }
            try await MacExtension.deactivate()
            try await VPNControl.remove()
            if [.enabled, .requiresApproval].contains(SMAppService.mainApp.status) {
                do { try await SMAppService.mainApp.unregister() }
                catch { throw MacIssue.login }
            }
            try ProfileKeychain.remove()
        }
        store?.cancel()
        guard let parent = RuleStore.macFolder else { throw MacIssue.removal }
        try clearRules(in: parent)
        Identity.shared.removePersistentDomain(forName: Identity.base)
        try await recycle(app)
        NSApp.terminate(nil)
    }

    static func clearRules(in parent: URL) throws {
        let directory = parent.appendingPathComponent("RuleStorage", isDirectory: true)
        guard directory.resolvingSymlinksInPath().standardizedFileURL.path == directory.standardizedFileURL.path else {
            throw MacIssue.removal
        }
        let fd = open(directory.path, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC)
        if fd < 0 && errno == ENOENT { return }
        guard fd >= 0 else { throw MacIssue.removal }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw MacIssue.removal
        }
        for file in ["routes.json", "policy.lock"] {
            if fstatat(fd, file, &info, AT_SYMLINK_NOFOLLOW) != 0 {
                if errno == ENOENT { continue }
                throw MacIssue.removal
            }
            guard info.st_uid == geteuid(), info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
                  unlinkat(fd, file, 0) == 0 else { throw MacIssue.removal }
        }
        // Ignore non-empty folders, including any unrelated files.
        _ = rmdir(directory.path)
        _ = rmdir(parent.path)
    }

    private static func recycle(_ app: URL) async throws {
        try await withCheckedThrowingContinuation { (completion: CheckedContinuation<Void, Error>) in
            NSWorkspace.shared.recycle([app]) { moved, error in
                guard error == nil, !moved.isEmpty else {
                    completion.resume(throwing: MacIssue.removal)
                    return
                }
                completion.resume()
            }
        }
    }
}
