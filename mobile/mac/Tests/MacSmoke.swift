#if BROKER_SMOKE
import AppKit
import CoreImage.CIFilterBuiltins
import NetworkExtension
import SwiftUI

// Compiled only into a separate smoke-test build. No unattended entry
// points or synthetic credentials are included in either shipped app.
@MainActor
enum MacSmoke {
    private static var started = false

    static func run(model: Dashboard) async {
        guard !started else { return }
        started = true
        let env = ProcessInfo.processInfo.environment
        guard env["GITHUB_ACTIONS"] == "true", env["RUNNER_ENVIRONMENT"] == "github-hosted",
              Identity.base == "io.github.bubbleofmoon.rdpbroker.mac.preview",
              Bundle.main.bundleURL.path == FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Applications/RDP Broker Preview.app").path,
              let root = env["MAC_TEST_OUTPUT"], !MacExtension.available else { exit(21) }
        do {
            let directory = URL(fileURLWithPath: root, isDirectory: true)
            await model.reload()
            try await Task.sleep(for: .seconds(1))
            guard !model.active, model.endpoint == nil, !model.automatic, Identity.paused,
                  let store = model.store else { exit(22) }
            try capture(directory, name: "mac-first-use")
            NSApp.appearance = NSAppearance(named: .darkAqua)
            try await Task.sleep(for: .milliseconds(500))
            try capture(directory, name: "mac-dark")
            let raw = "rdpbroker://mac-fixture@192.0.2.8:3389?pin=" + String(repeating: "ab", count: 32)
            try await checkImport(raw, model: model, directory: directory)
            try checkRules(store)
            try checkUpdates()
            print("PASS Mac preview, QR, canceled import, denied signing, rules and update validation")
            fflush(stdout)
            try await MacRemoval.run(store: store)
        } catch let issue as MacIssue {
            print("Mac installation check stopped at \(issue)")
            exit(23)
        } catch {
            print("Mac smoke test failed: \(type(of: error))")
            exit(23)
        }
    }

    static func capture(_ directory: URL, name: String) throws {
        guard let view = NSApp.windows.first(where: { $0.isVisible && $0.frame.width >= 680 })?.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { exit(25) }
        view.layoutSubtreeIfNeeded()
        view.cacheDisplay(in: view.bounds, to: rep)
        guard let data = rep.representation(using: .png, properties: [:]), data.count > 8000 else { exit(26) }
        try data.write(to: directory.appendingPathComponent(name + ".png"), options: .atomic)
    }

    static func checkImport(_ raw: String, model: Dashboard, directory: URL) async throws {
        let code = CIFilter.qrCodeGenerator()
        code.message = Data(raw.utf8)
        guard let qr = code.outputImage else { exit(27) }
        let backed = qr.composited(over: CIImage(color: .white).cropped(to: qr.extent.insetBy(dx: -5, dy: -5)))
        let path = directory.appendingPathComponent("qr.png")
        defer { try? FileManager.default.removeItem(at: path) }
        try CIContext().writePNGRepresentation(of: backed.transformed(by: .init(scaleX: 10, y: 10)), to: path,
                                               format: .RGBA8, colorSpace: CGColorSpaceCreateDeviceRGB())
        guard QRImport.read(path) == raw else { exit(28) }
        model.preview(raw)
        guard model.importHost == "192.0.2.8:3389" else { exit(29) }
        model.discard()
        guard model.importHost == nil, !Identity.saved else { exit(30) }
        model.preview("https://example.invalid")
        guard model.importHost == nil, !Identity.saved else { exit(31) }
        model.message = nil
        do {
            try await MacExtension.activate()
            exit(32)
        } catch MacIssue.development { }
        guard !model.active, !Identity.saved, Identity.paused else { exit(33) }
    }

    static func checkRules(_ store: RuleStore) throws {
        let preview = try store.preview(text: "IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY", url: "", hours: 24)
        guard let token = preview.token, preview.ready else { exit(34) }
        try store.apply(token)
        let active = try store.snapshot()
        guard active.rules, !(active.routes ?? []).isEmpty else { exit(35) }
        let domains = try store.preview(text: "DOMAIN-SUFFIX,example.com,DIRECT\nFINAL,PROXY", url: "", hours: 12)
        guard !domains.ready, domains.token == nil, try store.snapshot().routeID == active.routeID else { exit(36) }
        try store.forget()
        guard try !store.snapshot().rules else { exit(37) }
    }

    static func checkUpdates() throws {
        let id = "DEMO000001"
        let signer = "  1. Developer ID Installer: Example (\(id))\n  2. Apple Root"
        guard InstallerUpdate.matchesSigner(signer, team: id),
              !InstallerUpdate.matchesSigner(signer, team: "OTHER00001"),
              !InstallerUpdate.matchesSigner(signer + "\n" + signer, team: id) else { exit(38) }
        let sha = String(repeating: "ab", count: 32)
        func manifest(_ tag: String, size: Int = 123, digest: String) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "tag_name": tag, "draft": false, "prerelease": false,
                "assets": [["name": InstallerUpdate.asset, "size": size, "digest": "sha256:" + digest]]
            ])
        }
        let data = try manifest("v1.10.0", digest: sha)
        guard let candidate = try InstallerUpdate.parse(data, installed: "1.9.0"), candidate.tag == "v1.10.0",
              try InstallerUpdate.parse(data, installed: "1.11.0") == nil else { exit(39) }
        let package = #"<pkg-info identifier="io.github.bubbleofmoon.rdpbroker.mac.pkg" version="1.10.0" install-location="/Applications"/>"#
        guard candidate.matchesPackage(Data(package.utf8)),
              !candidate.matchesPackage(Data(package.replacingOccurrences(of: ".mac.pkg", with: ".other.pkg").utf8)),
              !candidate.matchesPackage(Data(package.replacingOccurrences(of: "1.10.0", with: "1.9.0").utf8))
        else { exit(41) }
        for bad in [Data("{".utf8), Data(#"{"message":"unavailable"}"#.utf8),
                    try manifest("v1.11.0/other", digest: sha), try manifest("v1.11.0", digest: "invalid"),
                    try manifest("v1.11.0", size: 1 << 28, digest: sha)] {
            do {
                _ = try InstallerUpdate.parse(bad, installed: "1.0.0")
                exit(40)
            } catch MacIssue.update { }
        }
    }
}
#endif
