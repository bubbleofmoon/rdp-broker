package server_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
)

func TestHandoffKeepsOpenStreamsAndReleasesLeases(t *testing.T) {
	dir := t.TempDir()
	cfg := server.Config{
		ListenAddr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0",
		StateFile: filepath.Join(dir, "server-daemon.json"), ReplayFile: filepath.Join(dir, "replay.log"),
		AutoCertFile: filepath.Join(dir, "cert.pem"), AutoKeyFile: filepath.Join(dir, "key.pem"),
		PSK: []byte("loopback-handoff-test"), AllowPrivate: true,
	}
	start := func() *server.Server {
		t.Helper()
		s, err := server.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		return s
	}
	old := start()
	state, err := adminapi.LookupLiveRuntimeState(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	dashboard, err := tui.NewRemoteServerBackend(adminapi.ClientConfig{
		StateFile: cfg.StateFile, AdminAddr: state.AdminAddr, Token: state.Token, CertPin: state.CertPin,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dashboard.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := dashboard.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		for {
			c, err := origin.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	pin, err := proto.ParseCertPin(old.CertPin())
	if err != nil {
		t.Fatal(err)
	}
	addr := old.Addr().String()
	dial := func() (net.Conn, *client.Client) {
		t.Helper()
		c := client.New(client.Config{ServerAddr: addr, SOCKSAddr: "127.0.0.1:0", PSK: cfg.PSK, CertPins: []proto.CertPin{pin}, PoolSize: 1})
		t.Cleanup(func() { _ = c.Close() })
		conn, err := c.DialContext(ctx, "tcp", origin.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn, c
	}
	echo := func(conn net.Conn, msg string) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != msg {
			t.Fatalf("echo got %q, %v, want %q", got, err, msg)
		}
	}
	stream, first := dial()
	echo(stream, "before")
	saved, err := os.ReadFile(cfg.ReplayFile)
	if err != nil || len(saved) == 0 {
		t.Fatalf("missing persisted state: %v", err)
	}
	listener, err := old.Handoff()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, err := old.Handoff(); err == nil {
		t.Fatal("second handoff succeeded")
	}
	if _, err := adminapi.LookupLiveRuntimeState(cfg.StateFile); !errors.Is(err, adminapi.ErrNoRuntimeState) {
		t.Fatalf("expected released state, got %v", err)
	}
	echo(stream, "during")
	queued, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("listener was lost during handoff: %v", err)
	}
	defer queued.Close()
	cfg.ListenTCP = func(string, string) (net.Listener, error) { return net.FileListener(listener) }
	cfg.AdminAddr = state.AdminAddr
	next := start()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if next.Addr().String() != addr || next.CertPin() != old.CertPin() {
		t.Fatal("listener or identity changed")
	}
	if got, err := os.ReadFile(cfg.ReplayFile); err != nil || string(got) != string(saved) {
		t.Fatalf("replay log changed during handoff: %v", err)
	}
	if err := dashboard.Sync(ctx); err != nil {
		t.Fatalf("dashboard did not reattach: %v", err)
	}
	if !dashboard.Snapshot().StartedAt.Equal(next.Status().StartedAt) {
		t.Fatal("dashboard is still attached to previous process")
	}
	_ = queued.Close()
	fresh, _ := dial()
	echo(fresh, "new")
	echo(stream, "after")
	if next.Status().ActiveSessions != 1 || old.Status().ActiveSessions != 1 {
		t.Fatal("new connections did not move to the new server")
	}
	_ = stream.Close()
	_ = first.Close()
	select {
	case <-old.Done():
	case <-ctx.Done():
		t.Fatal("previous server did not exit when drained")
	}
	echo(fresh, "still connected")
	if _, err := adminapi.LookupLiveRuntimeState(cfg.StateFile); err != nil {
		t.Fatalf("previous server removed successor state: %v", err)
	}
}
