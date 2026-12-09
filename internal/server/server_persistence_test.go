package server

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

func runPersistedKnockCycle(t *testing.T, certPath, keyPath, replayPath string, psk []byte, wantPin string) string {
	t.Helper()

	srv, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		PSK:          psk,
		AutoCertFile: certPath,
		AutoKeyFile:  keyPath,
		ReplayFile:   replayPath,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(); err != nil {
		_ = srv.Close()
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
	}()

	gotPinStr := srv.CertPin()
	if wantPin != "" && gotPinStr != wantPin {
		t.Fatalf("restarted CertPin = %s, want %s", gotPinStr, wantPin)
	}
	pin, err := proto.ParseCertPin(gotPinStr)
	if err != nil {
		t.Fatalf("ParseCertPin(%q): %v", gotPinStr, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rawConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Addr().String())
	if err != nil {
		t.Fatalf("Dial(%s): %v", srv.Addr().String(), err)
	}
	defer rawConn.Close()

	ctrlConn, _, err := proto.ClientControlHandshake(ctx, rawConn, proto.ControlClientOptions{
		PSK:      psk,
		CertPins: []proto.CertPin{pin},
	})
	if err != nil {
		t.Fatalf("ClientControlHandshake: %v", err)
	}
	_ = ctrlConn.Close()
	return gotPinStr
}

func TestServerAutoPersistAndRestartPermissions(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "auto-cert.pem")
	keyPath := filepath.Join(dir, "auto-key.pem")
	replayPath := filepath.Join(dir, "replay.log")
	psk := []byte("integration-persist-psk")

	pin1 := runPersistedKnockCycle(t, certPath, keyPath, replayPath, psk, "")
	assertReadableCertFile(t, certPath)
	assertOwnerOnlyPersistedFile(t, keyPath)
	assertOwnerOnlyPersistedFile(t, replayPath)

	// Restart using the persisted cert/key and replay log.
	_ = runPersistedKnockCycle(t, certPath, keyPath, replayPath, psk, pin1)
	assertReadableCertFile(t, certPath)
	assertOwnerOnlyPersistedFile(t, keyPath)
	assertOwnerOnlyPersistedFile(t, replayPath)
}
