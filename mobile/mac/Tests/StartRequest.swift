import Foundation

@main
enum StartRequestChecks {
    static func main() throws {
        let raw = "private test value"
        let good = TunnelStart(link: raw, routes: ["0.0.0.0/0", "::/0"], revision: "test", recover: false)
        let sent = try good.options()
        let received = try TunnelStart.read(sent)
        precondition(received.link == raw && received.routes == good.routes && !received.recover)
        precondition((try? TunnelStart.read(nil)) == nil, "must not start unattended")
        precondition((try? TunnelStart.read(["session": NSData()])) == nil)
        precondition((try? TunnelStart.read(["session": Data(count: 65537) as NSData])) == nil)
        for route in ["invalid", "::/129", "127.0.0.1/-1", "/4", "0.0.0.0/33", "300.0.0.0/8", "1.2.3.4//24", "1.2.3.4/8/"] {
            let invalid = TunnelStart(link: raw, routes: [route], revision: "test", recover: true)
            precondition((try? invalid.options()) == nil, "failed to reject bad prefix")
        }
        for routes in [[], Array(repeating: "::/0", count: 513)] {
            let invalid = TunnelStart(link: raw, routes: routes, revision: "test", recover: true)
            precondition((try? invalid.options()) == nil)
        }
        let tooBig = TunnelStart(link: String(repeating: "x", count: 8193), routes: good.routes, revision: "", recover: false)
        precondition((try? tooBig.options()) == nil)
        print("PASS Mac start options, manual launch, route bounds and decoding")
    }
}
