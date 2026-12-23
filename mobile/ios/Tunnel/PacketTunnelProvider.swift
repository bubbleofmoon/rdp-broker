import Foundation
import Network
import NetworkExtension

// All lifecycle transitions occur on control. Blocking Go calls and packet
// reads stay off that queue, so a stop can interrupt a pending connection.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let control = DispatchQueue(label: "io.github.bubbleofmoon.connection")
    private let work = DispatchQueue(label: "io.github.bubbleofmoon.dial", qos: .userInitiated)
    private let output = DispatchQueue(label: "io.github.bubbleofmoon.output", qos: .userInitiated)
    private var generation: UInt = 0
    private var tunnel: BridgeSession?
    private var monitor: NWPathMonitor?
    private var pathID: String?
    private var recovering = false
    private var retryDelay: Double = 1
    private var startCompletion: ((Error?) -> Void)?
    #if os(macOS)
    private var automatic = false
    // Explicit stop invalidates the generation on the control queue.
    private var paused: Bool { false }
    #else
    private var automatic: Bool { Identity.automatic }
    private var paused: Bool { Identity.paused }
    #endif

    override func startTunnel(options: [String: NSObject]? = nil, completionHandler: @escaping (Error?) -> Void) {
        control.async {
            guard self.tunnel == nil, self.startCompletion == nil else {
                completionHandler(ProfileIssue.busy)
                return
            }
            #if os(macOS)
            guard let request = try? TunnelStart.read(options) else {
                completionHandler(ProfileIssue.missing)
                return
            }
            self.automatic = request.recover
            #else
            guard Identity.saved, !self.paused else {
                completionHandler(ProfileIssue.missing)
                return
            }
            #endif
            self.generation &+= 1
            let id = self.generation
            self.startCompletion = completionHandler
            Identity.refreshControls()
            self.work.async {
                do {
                    #if !os(macOS)
                    let storage = try RuleStore()
                    _ = storage.refresh()
                    let policy = try storage.snapshot()
                    let request = TunnelStart(link: try ProfileKeychain.read(), routes: policy.routes ?? [],
                                              revision: policy.routeID, recover: Identity.automatic)
                    #endif
                    let raw = request.link
                    guard let next = RBSession(raw), let endpoint = RBPreview(raw) else {
                        throw ProfileIssue.unavailable
                    }
                    self.control.async {
                        guard self.generation == id, !self.paused else {
                            next.close()
                            if self.generation == id { self.fail(.busy) }
                            return
                        }
                        self.tunnel = next
                        self.work.async {
                            let ok = RBDial(next, false)
                            self.control.async {
                                guard self.generation == id else { return }
                                let result = ConnectionState.result(paused: self.paused, authenticated: ok,
                                                                    tcpOnly: next.state() == "tcp_only")
                                switch result {
                                case .paused:
                                    Identity.publishFromTunnel(nil, forKey: "failure")
                                    self.fail(.busy)
                                case .unreachable, .updateServer:
                                    Identity.publishFromTunnel(result == .updateServer ? "old" : "unreachable", forKey: "failure")
                                    self.fail(.unavailable)
                                case .ready:
                                    self.configure(id, endpoint: endpoint, routes: request.routes, revision: request.revision, session: next)
                                }
                            }
                        }
                    }
                } catch {
                    self.control.async {
                        guard self.generation == id else { return }
                        self.fail(.access)
                    }
                }
            }
        }
    }

    private func configure(_ id: UInt, endpoint: String, routes: [String], revision: String, session: BridgeSession) {
        guard !routes.isEmpty else { fail(.access); return }
        let server = URLComponents(string: "https://" + endpoint)?.host ?? "RDP Broker"
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: server)
        let v4 = NEIPv4Settings(addresses: ["198.18.0.10"], subnetMasks: ["255.255.255.255"])
        let v6 = NEIPv6Settings(addresses: ["fd77:5244:5000::10"], networkPrefixLengths: [128])
        var ipv4: [NEIPv4Route] = []
        var ipv6: [NEIPv6Route] = []
        for route in routes {
            guard let (host, count) = TunnelStart.prefix(route) else { fail(.access); return }
            if host.contains(":"), (0...128).contains(count) {
                ipv6.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: NSNumber(value: count)))
            } else if !host.contains(":"), (0...32).contains(count) {
                let mask = count == 0 ? UInt32.zero : UInt32.max << (32 - count)
                let dotted = [24,16,8,0].map { String((mask >> $0) & 255) }.joined(separator: ".")
                ipv4.append(NEIPv4Route(destinationAddress: host, subnetMask: dotted))
            } else { fail(.access); return }
        }
        v4.includedRoutes = ipv4
        v6.includedRoutes = ipv6
        settings.ipv4Settings = v4
        settings.ipv6Settings = v6
        settings.mtu = NSNumber(value: BridgeMTU)
        let dns = NEDNSSettings(servers: ["1.1.1.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        setTunnelNetworkSettings(settings) { error in
            self.control.async {
                guard id == self.generation else { return }
                guard error == nil, !self.paused else { self.fail(.permissions); return }
                Identity.publishFromTunnel(nil, forKey: "failure")
                Identity.publishFromTunnel(revision, forKey: "activeRevision")
                self.readPackets(id, session: session)
                self.writePackets(id, session: session)
                self.monitorPath(id)
                self.check(id)
                let done = self.startCompletion
                self.startCompletion = nil
                done?(nil)
                Identity.refreshControls()
            }
        }
    }

    private func readPackets(_ id: UInt, session: BridgeSession) {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.control.async {
                guard self.generation == id else { return }
                for packet in packets { session.inject(packet) }
                self.readPackets(id, session: session)
            }
        }
    }

    private func writePackets(_ id: UInt, session: BridgeSession) {
        output.async { [weak self] in
            while true {
                let keep = autoreleasepool { () -> Bool in
                    guard let self, let packet = session.next(), let first = packet.first else { return false }
                    let family = first >> 4 == 6 ? AF_INET6 : AF_INET
                    return self.packetFlow.writePackets([packet], withProtocols: [NSNumber(value: family)])
                }
                if !keep { break }
            }
            guard let self else { return }
            self.control.async {
                if self.generation == id { self.fail(.unavailable) }
            }
        }
    }

    private func monitorPath(_ id: UInt) {
        let path = NWPathMonitor()
        self.monitor = path
        path.pathUpdateHandler = { [weak self] current in
            guard let self, self.generation == id else { return }
            let key = current.status != .satisfied ? "offline" :
                current.usesInterfaceType(.wifi) ? "wifi" :
                current.usesInterfaceType(.cellular) ? "mobile" : "other"
            let prev = self.pathID
            self.pathID = key
            if let prev, key != prev, key != "offline", self.automatic {
                self.reconnect(id, networkChanged: true)
            }
        }
        path.start(queue: control)
    }

    private func check(_ id: UInt) {
        control.asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self, self.generation == id, let session = self.tunnel else { return }
            if self.paused { self.fail(.busy); return }
            if !self.recovering && session.state() != "connected" {
                self.reconnect(id, networkChanged: false)
            }
            if self.generation == id { self.check(id) }
        }
    }

    private func reconnect(_ id: UInt, networkChanged: Bool) {
        guard !recovering, let session = tunnel else { return }
        guard automatic, !paused else { fail(.unavailable); return }
        recovering = true
        reasserting = true
        Identity.refreshControls()
        work.async {
            let ok = RBDial(session, networkChanged)
            self.control.async {
                guard self.generation == id else { return }
                if ok && !self.paused {
                    self.reasserting = false
                    Identity.refreshControls()
                    self.recovering = false
                    self.retryDelay = 1
                } else if session.state() == "tcp_only" || !self.automatic || self.paused {
                    self.fail(.unavailable)
                } else {
                    let wait = self.retryDelay
                    self.retryDelay = min(30, wait * 2)
                    self.control.asyncAfter(deadline: .now() + wait) {
                        guard self.generation == id else { return }
                        self.recovering = false
                        self.reconnect(id, networkChanged: false)
                    }
                }
            }
        }
    }

    private func releaseSession() {
        generation &+= 1
        monitor?.cancel()
        monitor = nil
        pathID = nil
        recovering = false
        reasserting = false
        retryDelay = 1
        Identity.publishFromTunnel(nil, forKey: "activeRevision")
        let current = tunnel
        tunnel = nil
        current?.close()
    }

    private func fail(_ error: ProfileIssue) {
        let done = startCompletion
        startCompletion = nil
        releaseSession()
        Identity.refreshControls {
            if let done { done(error) } else { self.cancelTunnelWithError(error) }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        control.async {
            if reason == .userInitiated || reason == .configurationRemoved {
                Identity.publishFromTunnel(true, forKey: "paused")
                Identity.publishFromTunnel(nil, forKey: "failure")
            }
            let done = self.startCompletion
            self.startCompletion = nil
            self.releaseSession()
            Identity.refreshControls {
                done?(ProfileIssue.busy)
                completionHandler()
            }
        }
    }

    override func wake() {
        control.async {
            guard self.automatic, !self.paused, let session = self.tunnel,
                  self.startCompletion == nil, session.state() != "connected" else { return }
            self.reconnect(self.generation, networkChanged: false)
        }
    }
}
