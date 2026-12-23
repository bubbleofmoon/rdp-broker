import AppKit
import CryptoKit
import Security

struct InstallerUpdate: Identifiable, Sendable {
    static let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.0.0"
    static let asset = "RDP-Broker-macOS-universal.pkg"
    static let repository = "bubbleofmoon/rdp-broker"
    let tag: String
    let digest: String
    let size: Int
    var id: String { tag }

    private struct Release: Decodable {
        let tag_name: String
        let draft, prerelease: Bool
        let assets: [Asset]
        struct Asset: Decodable { let name: String; let digest: String?; let size: Int }
    }

    static func parse(_ data: Data, installed: String) throws -> Self? {
        guard let release = try? JSONDecoder().decode(Release.self, from: data) else { throw MacIssue.update }
        let tag = release.tag_name
        guard !release.draft, !release.prerelease, tag.utf8.count <= 40,
              tag.wholeMatch(of: #/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)/#) != nil else {
            throw MacIssue.update
        }
        guard String(tag.dropFirst()).compare(installed, options: .numeric) == .orderedDescending else { return nil }
        let packages = release.assets.filter { $0.name == asset }
        if packages.isEmpty { throw MacIssue.noUpdatePackage }
        guard packages.count == 1, let pkg = packages.first, (1...128 * 1024 * 1024).contains(pkg.size),
              let digest = pkg.digest, digest.wholeMatch(of: #/sha256:[a-f0-9]{64}/#) != nil else {
            throw MacIssue.update
        }
        return Self(tag: tag, digest: digest, size: pkg.size)
    }

    static func check() async throws -> Self? {
        let url = URL(string: "https://api.github.com/repos/\(repository)/releases/latest")!
        let bytes = try await PackageFetch.get(url, limit: 1 << 20)
        return try parse(bytes, installed: current)
    }

    @MainActor
    func install() async throws {
        guard MacExtension.available, let task = SecTaskCreateFromSelf(nil),
              let team = SecTaskCopyValueForEntitlement(task, "com.apple.developer.team-identifier" as CFString, nil) as? String,
              team.wholeMatch(of: #/[A-Z0-9]{10}/#) != nil else { throw MacIssue.development }
        let file = try await Task.detached { try await stage(team: team) }.value
        guard NSWorkspace.shared.open(file) else { throw MacIssue.update }
    }

    private func stage(team: String) async throws -> URL {
        let url = URL(string: "https://github.com/\(Self.repository)/releases/download/\(tag)/\(Self.asset)")!
        let bytes = try await PackageFetch.get(url, limit: size)
        guard bytes.count == size, "sha256:" + SHA256.hash(data: bytes).map({ String(format: "%02x", $0) }).joined() == digest else {
            throw MacIssue.update
        }
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let file = dir.appendingPathComponent(Self.asset)
        do {
            try bytes.write(to: file, options: .withoutOverwriting)
            let details = try Self.run("/usr/sbin/pkgutil", ["--check-signature", file.path])
            guard Self.matchesSigner(details, team: team) else { throw MacIssue.update }
            _ = try Self.run("/usr/sbin/spctl", ["--assess", "--type", "install", file.path])
            // A valid Developer ID may sign several different products.
            // The package must be this app at the version just approved.
            let metadata = dir.appendingPathComponent("inspected", isDirectory: true)
            defer { try? fm.removeItem(at: metadata) }
            _ = try Self.run("/usr/sbin/pkgutil", ["--expand", file.path, metadata.path])
            let info = metadata.appendingPathComponent("PackageInfo")
            let values = try info.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true,
                  let length = values.fileSize, (1...262144).contains(length),
                  matchesPackage(try Data(contentsOf: info)),
                  !fm.fileExists(atPath: metadata.appendingPathComponent("Scripts").path) else { throw MacIssue.update }
            return file
        } catch {
            try? fm.removeItem(at: file)
            try? fm.removeItem(at: dir)
            throw MacIssue.update
        }
    }

    func matchesPackage(_ data: Data) -> Bool {
        guard data.count <= 262144,
              let doc = try? XMLDocument(data: data, options: .nodeLoadExternalEntitiesNever),
              let root = doc.rootElement(), root.name == "pkg-info" else { return false }
        return root.attribute(forName: "identifier")?.stringValue == "io.github.bubbleofmoon.rdpbroker.mac.pkg"
            && root.attribute(forName: "version")?.stringValue == String(tag.dropFirst())
            && root.attribute(forName: "install-location")?.stringValue == "/Applications"
    }

    // Gatekeeper assesses the package. The leaf certificate must also
    // belong to the same Developer ID team as this installed application.
    static func matchesSigner(_ result: String, team: String) -> Bool {
        let leaves = result.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { $0.hasPrefix("1. ") }
        return leaves.count == 1 && leaves[0].hasPrefix("1. Developer ID Installer: ") && leaves[0].hasSuffix("(\(team))")
    }

    private static func run(_ executable: String, _ arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        try process.run()
        let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 45, execute: timeout)
        defer { timeout.cancel() }
        var output = Data()
        while let chunk = try pipe.fileHandleForReading.read(upToCount: 4096), !chunk.isEmpty {
            if output.count + chunk.count > 65536 {
                if process.isRunning { process.terminate() }
                throw MacIssue.update
            }
            output.append(chunk)
        }
        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else { throw MacIssue.update }
        return String(decoding: output, as: UTF8.self)
    }
}

// A private serial delegate queue bounds bytes even for chunked bodies.
// No credentials, cookies, cached responses or OS login prompts.
private final class PackageFetch: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let limit: Int
    private let completion: CheckedContinuation<Data, Error>
    private var bytes = Data()
    private var redirects = 0

    private init(limit: Int, completion: CheckedContinuation<Data, Error>) {
        self.limit = limit
        self.completion = completion
    }

    static func get(_ url: URL, limit: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { completion in
            let delegate = PackageFetch(limit: limit, completion: completion)
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = 20
            config.timeoutIntervalForResource = 180
            config.httpCookieStorage = nil
            config.urlCredentialStorage = nil
            config.urlCache = nil
            config.httpAdditionalHeaders = ["User-Agent": "RDP-Broker-Mac"]
            let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
            session.dataTask(with: url).resume()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        redirects += 1
        guard redirects <= 4, let next = request.url, next.scheme == "https", next.port == nil || next.port == 443,
              next.user == nil, next.password == nil, let host = next.host?.lowercased(),
              ["github.com", "api.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"].contains(host)
        else { completionHandler(nil); return }
        completionHandler(request)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              response.expectedContentLength <= Int64(limit) else { completionHandler(.cancel); return }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        if data.count > limit - bytes.count { dataTask.cancel() }
        else { bytes.append(data) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        session.finishTasksAndInvalidate()
        if error != nil || bytes.isEmpty || (task.response as? HTTPURLResponse)?.statusCode != 200 {
            completion.resume(throwing: MacIssue.update)
        } else { completion.resume(returning: bytes) }
    }
}
