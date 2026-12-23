package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/usage"
)

func awaitTraffic(t *testing.T, s *server.Server, accept func(server.ServerStatusSnapshot) bool) server.ServerStatusSnapshot {
	t.Helper()
	until := time.Now().Add(7 * time.Second)
	for {
		got := s.Status()
		if got.Traffic != nil && accept(got) {
			return got
		}
		if time.Now().After(until) {
			t.Fatalf("timed out, sessions=%d usage=%+v", got.ActiveSessions, got.Traffic)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func openMeteredClient(t *testing.T, addr, pin string, pool int) *client.Client {
	t.Helper()
	cfg := client.Config{ServerAddr: addr, SOCKSAddr: "127.0.0.1:0", PSK: testPSK, PoolSize: pool}
	if pin == "" {
		cfg.Insecure = true
	} else {
		cert, err := proto.ParseCertPin(pin)
		if err != nil {
			t.Fatal(err)
		}
		cfg.CertPins = []proto.CertPin{cert}
	}
	cl := client.New(cfg)
	t.Cleanup(func() { _ = cl.Close() })
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	waitClientState(t, cl, client.StateConnected, 5*time.Second)
	return cl
}

// Run the same client in a genuinely separate process, with the same
// loopback source and link. The pipe lifetime is controlled by the parent.
func TestInstanceProcessPeer(t *testing.T) {
	endpoint := os.Getenv("RDP_BROKER_TEST_INSTANCE_PEER")
	if endpoint == "" {
		t.Skip("subprocess only")
	}
	if err := adminapi.ValidateLoopbackAdminConfig(endpoint); err != nil {
		t.Fatal(err)
	}
	openMeteredClient(t, endpoint, os.Getenv("RDP_BROKER_TEST_INSTANCE_PIN"), 1)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestOnlineInstancesAndPayload(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	stateFile := filepath.Join(dir, "admin.json")
	file := filepath.Join(dir, "traffic.json")
	cfg := server.Config{ListenAddr: "127.0.0.1:0", PSK: testPSK, AllowPrivate: true,
		TrafficFile: file, StateFile: stateFile, AdminAddr: "127.0.0.1:0", MaxActiveSessions: 13}
	start := func() *server.Server {
		s, err := server.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	s := start()
	addr := s.Addr().String()
	cl := openMeteredClient(t, addr, s.CertPin(), 8)
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	var upload, download int
	send := func(c *client.Client, a, b int) {
		link, err := c.DialContext(ctx, "tcp", origin.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = link.Close() })
		_ = origin.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		peer, err := origin.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peer.Close() })
		_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
		_ = link.SetDeadline(time.Now().Add(5 * time.Second))
		exchange := func(to, from net.Conn, n int) {
			buf := bytes.Repeat([]byte("t"), n)
			if _, err := to.Write(buf); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, n)
			if _, err := io.ReadFull(from, got); err != nil || !bytes.Equal(got, buf) {
				t.Fatal("payload mismatch")
			}
		}
		exchange(link, peer, a)
		exchange(peer, link, b)
		upload += a
		download += b
	}
	for i := 1; i <= 8; i++ {
		send(cl, i, i+10)
	}
	snap := awaitTraffic(t, s, func(v server.ServerStatusSnapshot) bool {
		return v.ActiveSessions == 8 && len(v.Traffic.Clients) == 1 && v.Traffic.Unclassified == 0 && v.Traffic.Period.Download == uint64(download)
	})
	row := snap.Traffic.Clients[0]
	if row.Sessions != 8 || row.App == "" || row.System == "" || row.Upload != uint64(upload) || row.Download != uint64(download) || snap.SessionLimit != 13 {
		t.Fatalf("wrong client metadata or TCP totals %+v", row)
	}
	// A datagram payload and its reply have different lengths. The framing,
	// setup and status bytes must not appear in the application counters.
	app, udp := udpEndpoint(t), udpEndpoint(t)
	ctrl, relay := associate(t, cl.Addr().String(), 0)
	msg, reply := []byte("payload"), []byte("response only")
	packet := sendPacket(t, app, relay, udp, msg)
	peer := receivePacket(t, udp, msg)
	if _, err := udp.WriteToUDP(reply, peer); err != nil {
		t.Fatal(err)
	}
	receivePacket(t, app, append(packet[:len(packet)-len(msg)], reply...))
	_ = ctrl.Close()
	upload += len(msg)
	download += len(reply)
	want := usage.Bytes{Upload: uint64(upload), Download: uint64(download)}
	awaitTraffic(t, s, func(v server.ServerStatusSnapshot) bool {
		return len(v.Traffic.Clients) == 1 && v.Traffic.Period == want && v.Traffic.Clients[0].Bytes == want
	})
	// An extra panel attaches without adding a client.
	state, err := adminapi.LookupLiveRuntimeState(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	panel, err := tui.NewRemoteServerBackend(adminapi.ClientConfig{StateFile: stateFile, AdminAddr: state.AdminAddr, Token: state.Token, CertPin: state.CertPin, AllowStateReload: true})
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	if err := panel.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := panel.SetTrafficResetDay(ctx, 31); err != nil {
		t.Fatal(err)
	}
	got := panel.Snapshot()
	if len(got.Traffic.Clients) != 1 || got.Traffic.Period != want || got.Traffic.ResetDay != 31 {
		t.Fatal("attached dashboard reset traffic or changed client count")
	}
	hc := testutil.AdminTLSClient(t, stateFile)
	resp, body := adminGet(t, hc, "https://"+s.AdminAddr().String()+"/api/v1/status?privacy=1", state.Token)
	var private server.ServerStatusSnapshot
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &private) != nil || private.Traffic == nil || len(private.Traffic.Clients) != 1 ||
		private.Traffic.Clients[0].App != "" || private.Traffic.Clients[0].System != "" || strings.Contains(body, "instance_id") {
		t.Fatal("privacy exposed instance information")
	}
	if s.Status().Traffic.Clients[0].App == "" {
		t.Fatal("redaction mutated live state")
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInstanceProcessPeer$")
	child.Env = append(os.Environ(), "RDP_BROKER_TEST_INSTANCE_PEER="+addr, "RDP_BROKER_TEST_INSTANCE_PIN="+s.CertPin())
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	awaitTraffic(t, s, func(v server.ServerStatusSnapshot) bool {
		return v.ActiveSessions == 9 && len(v.Traffic.Clients) == 2 && v.Traffic.Unclassified == 0
	})
	legacy := openMeteredClient(t, addr, "", 1)
	send(legacy, 7, 13)
	want = usage.Bytes{Upload: uint64(upload), Download: uint64(download)}
	awaitTraffic(t, s, func(v server.ServerStatusSnapshot) bool {
		return v.ActiveSessions == 10 && len(v.Traffic.Clients) == 2 && v.Traffic.Unclassified == 1 && v.Traffic.Period == want
	})
	_ = input.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	_ = legacy.Close()
	_ = cl.Close()
	awaitTraffic(t, s, func(v server.ServerStatusSnapshot) bool {
		return v.ActiveSessions == 0 && len(v.Traffic.Clients) == 0 && v.Traffic.Unclassified == 0
	})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := start()
	restored := restarted.Status()
	if restored.Traffic.Period != want || restored.Traffic.ResetDay != 31 || restored.ActiveSessions != 0 || len(restored.Traffic.Clients) != 0 {
		t.Fatal("restart lost counters or kept a client row")
	}
}
