import NetworkExtension

enum ConnectionState {
    // A toggle represents the owner's running connection intent. While
    // dialing or reasserting it must still offer a stop action.
    static func active(_ status: NEVPNStatus) -> Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    enum Handshake: Equatable { case ready, paused, updateServer, unreachable }

    static func result(paused: Bool, authenticated: Bool, tcpOnly: Bool) -> Handshake {
        if paused { return .paused }
        if authenticated { return .ready }
        return tcpOnly ? .updateServer : .unreachable
    }
}
