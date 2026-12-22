package bridge_test

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/mobile/bridge"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type network struct {
	calls atomic.Int32
	block bool
}

func (p *network) Protect(int32) bool    { p.calls.Add(1); return !p.block }
func (p *network) Resolve(string) string { return "127.0.0.1" }

func peer(t *testing.T) string {
	t.Helper()
	srv, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", PSK: []byte("synthetic-mobile-peer"), AllowPrivate: true, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	link, err := srv.BuildConnectionLink("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func TestPreviewAndConsentBoundary(t *testing.T) {
	for _, x := range []string{"https://bad.invalid", "rdpbroker://secret@localhost:3389", "rdpbroker://secret@bad?pin=abc", strings.Repeat("b", 8193)} {
		info, err := bridge.PreviewLink(x)
		if info != "" || err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("unsafe import preview")
		}
	}
	raw := peer(t)
	info, err := bridge.PreviewLink(raw)
	if err != nil || !strings.HasPrefix(info, "127.0.0.1:") || strings.ContainsAny(info, "@?#") {
		t.Fatal("endpoint summary")
	}
	p := &network{block: true}
	session, err := bridge.NewSession(strings.Replace(raw, "127.0.0.1", "vpn.test", 1), p)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if p.calls.Load() != 0 {
		t.Fatal("dial before Connect")
	}
	if err = session.Connect(); err == nil || p.calls.Load() == 0 || session.State() == "connected" {
		t.Fatal("socket refusal should be terminal")
	}
}

func TestStopWakesReaderAndIsIdempotent(t *testing.T) {
	p := &network{}
	s, err := bridge.NewSession(peer(t), p)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Connect(); err != nil {
		t.Fatal(err)
	}
	if s.State() != "connected" || p.calls.Load() == 0 {
		t.Fatal("no protected control session")
	}
	if err = s.NetworkChanged(); err != nil || p.calls.Load() < 2 {
		t.Fatal("network change did not create a protected socket")
	}
	for _, b := range [][]byte{{}, {6}, make([]byte, 19), bytes.Repeat([]byte{0x60}, 20), bytes.Repeat([]byte{0x40}, 1666)} {
		s.Inject(b)
	}
	done := make(chan bool, 1)
	go func() { done <- len(s.Next()) == 0 }()
	go s.Close()
	s.Close()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("unexpected packet")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read stuck after close")
	}
	if s.Connect() == nil || s.State() != "stopped" {
		t.Fatal("stopped session restarted")
	}
}

// appNIC creates a second independent TCP/IP stack. The only connection to
// the VPN side is the public raw packet API used by both native apps.
func appNIC(t *testing.T, session *bridge.Session) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	link := channel.New(256, bridge.MTU, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []tcpip.ProtocolAddress{
		{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("198.18.0.10/32")},
		{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("2001:db8:5::10/128")},
	} {
		if err := s.AddProtocolAddress(1, cfg, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			b := packet.ToView()
			session.Inject(b.AsSlice())
			b.Release()
			packet.DecRef()
		}
	})
	wg.Go(func() {
		for {
			b := session.Next()
			if len(b) == 0 {
				return
			}
			num := ipv4.ProtocolNumber
			if b[0]>>4 == 6 {
				num = ipv6.ProtocolNumber
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
			link.InjectInbound(num, packet)
			packet.DecRef()
		}
	})
	t.Cleanup(func() { cancel(); session.Close(); wg.Wait(); s.Destroy(); link.Close() })
	return s
}

func TestMobileRawPacketTransfers(t *testing.T) {
	if os.Getenv("MOBILE_PACKET_LAB") != "isolated" {
		t.Skip("use scripts/packet-lab.sh for isolated TUN traffic")
	}
	s, err := bridge.NewSession(peer(t), &network{})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Connect(); err != nil {
		t.Fatal(err)
	}
	app := appNIC(t, s)
	for _, address := range []string{"198.18.0.88", "2001:db8:5::88"} {
		t.Run(address, func(t *testing.T) {
			ip := netip.MustParseAddr(address)
			num := ipv4.ProtocolNumber
			if ip.Is6() {
				num = ipv6.ProtocolNumber
			}
			dl := time.Now().Add(10 * time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), dl)
			defer cancel()
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip.AsSlice()})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_ = listener.SetDeadline(dl)
			c, err := gonet.DialContextTCP(ctx, app, tcpip.FullAddress{NIC: 1, Addr: ip, Port: listener.Addr().(*net.TCPAddr).AddrPort().Port()}, num)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(dl)
			target, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			_ = target.SetDeadline(dl)
			body := bytes.Repeat([]byte("mobile"), 1123)
			if _, err = c.Write(body); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, len(body))
			if _, err = io.ReadFull(target, b); err != nil || !bytes.Equal(body, b) {
				t.Fatalf("TCP outbound: %v", err)
			}
			if _, err = target.Write(body); err != nil {
				t.Fatal(err)
			}
			if _, err = io.ReadFull(c, b); err != nil || !bytes.Equal(body, b) {
				t.Fatalf("TCP reply: %v", err)
			}
			dns, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip.AsSlice()})
			if err != nil {
				t.Fatal(err)
			}
			defer dns.Close()
			_ = dns.SetDeadline(dl)
			u, err := gonet.DialUDP(app, nil, &tcpip.FullAddress{NIC: 1, Addr: ip, Port: dns.LocalAddr().(*net.UDPAddr).AddrPort().Port()}, num)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			_ = u.SetDeadline(dl)
			for _, payload := range [][]byte{[]byte("query"), bytes.Repeat([]byte("x"), 1232), []byte("last")} {
				if _, err = u.Write(payload); err != nil {
					t.Fatal(err)
				}
				n, addr, err := dns.ReadFromUDP(b)
				if err != nil || !bytes.Equal(b[:n], payload) {
					t.Fatalf("UDP outbound: %v", err)
				}
				if _, err = dns.WriteToUDP(payload, addr); err != nil {
					t.Fatal(err)
				}
				n, err = u.Read(b)
				if err != nil || !bytes.Equal(payload, b[:n]) {
					t.Fatalf("UDP inbound: %v", err)
				}
			}
		})
	}
}
