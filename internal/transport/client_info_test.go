package transport_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

// Drive a real multiplexed peer. Wait for each stream's FIN before sending
// another so the assertions do not depend on dispatch order.
func TestClientReportAdmission(t *testing.T) {
	var first, second bytes.Buffer
	info := proto.NewClientInfo([16]byte{1}, "v0.7.4", "OpenWrt 24.10")
	other := proto.NewClientInfo([16]byte{2}, "v0.7.4", "macOS 15.4")
	if proto.WriteClientInfo(&first, info) != nil || proto.WriteClientInfo(&second, other) != nil {
		t.Fatal("cannot prepare client reports")
	}
	for _, tc := range []struct {
		name     string
		flags    uint32
		send     []byte
		accepted int
	}{
		{"valid followed by duplicate", proto.GrantClientInfo, first.Bytes(), 1},
		{"no grant", proto.GrantUDP, first.Bytes(), 0},
		{"partial", proto.GrantClientInfo, first.Bytes()[:4], 0},
		{"oversized", proto.GrantClientInfo, append(bytes.Clone(first.Bytes()), make([]byte, 256)...), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			stop := context.AfterFunc(ctx, func() { _ = left.Close() })
			defer stop()
			received := make(chan proto.ClientInfo, 2)
			grant := proto.SessionGrant{Version: proto.GrantVersion, Flags: tc.flags}
			go func() {
				defer close(received)
				s, err := transport.OpenServerSession(right, grant, slog.New(slog.DiscardHandler))
				if err != nil {
					t.Errorf("server: %v", err)
					return
				}
				defer s.Close()
				s.ServeStreams(func(c net.Conn, target string) {
					defer c.Close()
					_ = proto.WriteProxyDialStatus(c, target == "127.0.0.1:80")
				}, nil, func(i proto.ClientInfo) { received <- i })
			}()
			if got, err := proto.ReadSessionGrant(left); err != nil || got != grant {
				t.Fatal("missing expected grant")
			}
			cfg := smux.DefaultConfig()
			cfg.Version = 2
			mux, err := smux.Client(left, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer mux.Close()
			for _, frame := range [][]byte{tc.send, second.Bytes()} {
				stream, err := mux.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				if _, err = stream.Write(frame); err != nil {
					t.Fatal(err)
				}
				_ = stream.CloseWrite()
				if n, err := io.Copy(io.Discard, stream); err != nil || n != 0 {
					t.Fatalf("optional report received a response or timed out: %d %v", n, err)
				}
				_ = stream.Close()
			}
			app, err := mux.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if err := proto.WriteProxyHeader(app, []byte{1, 127, 0, 0, 1, 0, 80}); err != nil {
				t.Fatal(err)
			}
			if err := proto.ReadProxyDialStatus(app); err != nil {
				t.Fatal(err)
			}
			_ = app.Close()
			_ = mux.Close()
			var count int
			for got := range received {
				if got != info {
					t.Fatal("the second report took over")
				}
				count++
			}
			if count != tc.accepted {
				t.Fatalf("accepted %d reports, want %d", count, tc.accepted)
			}
		})
	}
}
