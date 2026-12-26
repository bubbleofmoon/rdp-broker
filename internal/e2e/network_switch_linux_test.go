package e2e

import (
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

// Run only inside a fresh, disposable network namespace. The dummy link
// silently discards TCP attempts while the server address is withdrawn.
func TestClientNetworkSwitch(t *testing.T) {
	parent := os.Getenv("RDP_BROKER_TEST_PARENT_NETNS")
	if parent == "" {
		t.Skip("run the isolated network switch step in .github/workflows/ci.yml")
	}
	here, err := os.Readlink("/proc/self/ns/net")
	ifaces, listErr := net.Interfaces()
	if err != nil || parent == here || listErr != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp != 0 {
		t.Fatal("expected a new, empty network namespace")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("link", "set", "lo", "up")
	ip("link", "add", "discard0", "type", "dummy")
	ip("address", "add", "192.0.2.1/24", "dev", "discard0")
	ip("link", "set", "discard0", "up")
	const address = "192.0.2.2/32"
	ip("address", "add", address, "dev", "lo")
	logger, _ := newLogger(t)
	srv, err := server.New(server.Config{ListenAddr: "192.0.2.2:0", PSK: testPSK, AllowPrivate: true, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pin, err := proto.ParseCertPin(srv.CertPin())
	if err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"initial", "backoff", "retry"} {
		t.Run(when, func(t *testing.T) {
			ip("address", "del", address, "dev", "lo")
			c := client.New(client.Config{ServerAddr: srv.Addr().String(), PSK: testPSK, CertPins: []proto.CertPin{pin}, SOCKSAddr: "127.0.0.1:0", PoolSize: 1, Logger: logger})
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if when == "initial" {
				time.Sleep(500 * time.Millisecond)
			} else {
				snap := waitClientState(t, c, client.StateError, 15*time.Second)
				if snap.LastErrorCategory != proto.ErrCatTCPDial || snap.TCPRetryAt.IsZero() || !snap.DNSRetryAt.IsZero() {
					t.Fatal("expected a TCP timeout and scheduled retry")
				}
				if when == "retry" {
					waitClientState(t, c, client.StateConnecting, 3*time.Second)
				}
			}
			start := time.Now()
			ip("address", "add", address, "dev", "lo")
			live := waitClientState(t, c, client.StateConnected, 4*time.Second)
			t.Logf("connected after address change in %s", time.Since(start))
			if !live.TCPRetryAt.IsZero() || live.PoolActive != 1 || live.LastError != "" {
				t.Fatal("stale recovery state")
			}
			// A second event and the previous retry deadline must leave
			// a healthy connection alone.
			ip("address", "add", "192.0.2.3/32", "dev", "lo")
			time.Sleep(1250 * time.Millisecond)
			ip("address", "del", "192.0.2.3/32", "dev", "lo")
			if after := c.Snapshot(); after.SessionID != live.SessionID || after.ReconnectCount != 0 {
				t.Fatal("retired a healthy session")
			}
			target := startTarget(t)
			if body := socksHTTPGet(t, c.Addr().String(), target.Listener.Addr().String(), "/ok"); body != "hello /ok" {
				t.Fatal("data did not survive recovery")
			}
		})
	}
}
