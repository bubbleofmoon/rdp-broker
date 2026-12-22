import NetworkExtension

@main
enum ControlStateChecks {
    static func main() {
        for state: NEVPNStatus in [.connected, .connecting, .reasserting] {
            precondition(ConnectionState.active(state), "must allow a manual stop")
        }
        for state: NEVPNStatus in [.invalid, .disconnected, .disconnecting] {
            precondition(!ConnectionState.active(state), "cannot claim a running VPN")
        }
        for authenticated in [true, false] {
            for legacy in [true, false] {
                precondition(ConnectionState.result(paused: true, authenticated: authenticated, tcpOnly: legacy) == .paused)
            }
        }
        precondition(ConnectionState.result(paused: false, authenticated: true, tcpOnly: false) == .ready)
        precondition(ConnectionState.result(paused: false, authenticated: false, tcpOnly: true) == .updateServer)
        precondition(ConnectionState.result(paused: false, authenticated: false, tcpOnly: false) == .unreachable)
        print("PASS iOS control states and stop during handshake")
    }
}
