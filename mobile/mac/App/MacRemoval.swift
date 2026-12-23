import AppKit
import NetworkExtension
import ServiceManagement

@MainActor
enum MacRemoval {
    static func run(store: RuleStore?, finishInFinder: Bool = false) async throws {
        let app = Bundle.main.bundleURL.standardizedFileURL
        let preview = Identity.base == "io.github.bubbleofmoon.rdpbroker.mac.preview"
        let name = preview ? "RDP Broker Preview.app" : "RDP Broker.app"
        let system = URL(fileURLWithPath: "/Applications", isDirectory: true)
        let personal = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications", isDirectory: true)
        let applications = preview && app.deletingLastPathComponent().path == personal.path ? personal : system
        guard app.path == applications.appendingPathComponent(name).path,
              app.resolvingSymlinksInPath().path == applications.resolvingSymlinksInPath().appendingPathComponent(name).path,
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
        }
        store?.cancel()
        guard let parent = RuleStore.macFolder else { throw MacIssue.removal }
        // Retain data if the move is refused. The alternative needs a
        // separate, explicit confirmation to erase data before quitting.
        if !finishInFinder { try await recycle(app) }
        do {
            if !preview { try ProfileKeychain.remove() }
            try clearRules(in: parent)
            Identity.shared.removePersistentDomain(forName: Identity.base)
        } catch { throw finishInFinder ? MacIssue.removal : MacIssue.cleanup }
        if finishInFinder { NSWorkspace.shared.activateFileViewerSelecting([app]) }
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
        do {
            // Use the system trash operation directly. No recursive delete,
            // administrator helper, or script runs after the application quits.
            try await Task.detached(priority: .userInitiated) {
                try FileManager.default.trashItem(at: app, resultingItemURL: nil)
            }.value
        } catch {
            let reason = error as NSError
            #if BROKER_SMOKE
            print("Trash operation refused (\(reason.domain) \(reason.code))")
            #endif
            if reason.domain == NSCocoaErrorDomain && reason.code == CocoaError.Code.userCancelled.rawValue {
                throw MacIssue.trash
            }
            // Finder can request system approval for a root-owned bundle.
            // A user cancellation always leaves the profile recoverable.
            do {
                let moved = try await NSWorkspace.shared.recycle([app])
                guard !moved.isEmpty else { throw MacIssue.trash }
            } catch { throw MacIssue.trash }
        }
        guard !FileManager.default.fileExists(atPath: app.path) else { throw MacIssue.trash }
    }
}
