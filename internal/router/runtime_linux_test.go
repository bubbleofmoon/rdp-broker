package router_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/router"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func TestRouterRunAndStatus(t *testing.T) {
	root := t.TempDir()
	key := []byte("router-local-test-only")
	srv, err := server.New(server.Config{ListenAddr: "127.0.0.1:0", PSK: key, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pins, err := proto.ParseCertPins(srv.CertPin())
	if err != nil {
		t.Fatal(err)
	}
	link, err := proto.FormatConnectionLink(proto.ConnectionLink{PSK: key, ServerAddr: srv.Addr().String(), CertPins: pins})
	if err != nil {
		t.Fatal(err)
	}
	store := router.Store{Dir: filepath.Join(root, "private")}
	cfg := router.Profile{Link: link, Port: testPort(t), Boot: true}
	if err = store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	saved, err := store.Load()
	if err != nil || saved != cfg {
		t.Fatalf("saved connection did not survive: %v", err)
	}
	statusPath := filepath.Join(root, "run", "client.json")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- router.Run(ctx, saved, statusPath) }()
	deadline := time.Now().Add(6 * time.Second)
	for {
		snap, err := router.ReadStatus(ctx, statusPath)
		if err == nil && snap.State == "connected" {
			safe, _ := json.Marshal(snap)
			if strings.Contains(string(safe), string(key)) || strings.Contains(string(safe), srv.Addr().String()) || snap.Port != cfg.Port || snap.UDP != "available" || snap.PID != os.Getpid() {
				t.Fatal("unsafe, incomplete or stale router status")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("router did not connect: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Verify the advertised endpoint actually negotiates a local connection.
	conn, err := net.DialTimeout("tcp", cfg.Address(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte{5, 1, 0})
	var rep [2]byte
	if _, err = io.ReadFull(conn, rep[:]); err != nil || rep != [2]byte{5, 0} {
		t.Fatalf("local greeting %v: %v", rep, err)
	}
	conn.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown blocked")
	}
	if snap, err := router.ReadStatus(t.Context(), statusPath); err != nil || snap.State != "stopped" {
		t.Fatalf("stale status %s: %v", snap.State, err)
	}
}

func testPort(t *testing.T) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestRouterRecoversAfterLateNetwork(t *testing.T) {
	p := testPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", p)
	key := []byte("late-start-test-fixture")
	srv, err := server.New(server.Config{ListenAddr: addr, PSK: key})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pins, err := proto.ParseCertPins(srv.CertPin())
	if err != nil {
		t.Fatal(err)
	}
	link, err := proto.FormatConnectionLink(proto.ConnectionLink{PSK: key, ServerAddr: addr, CertPins: pins})
	if err != nil {
		t.Fatal(err)
	}
	cfg := router.Profile{Link: link, Port: testPort(t)}
	for cfg.Port == p {
		cfg.Port = testPort(t)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- router.Run(ctx, cfg, path) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	await := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			st, err := router.ReadStatus(ctx, path)
			if err == nil && st.State == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("want %s, last state %s, error %v", want, st.State, err)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	await("error")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	await("connected")
}

func TestProfileRejectsUnsafeStorageAndInvalidReplacements(t *testing.T) {
	dir := t.TempDir()
	store := router.Store{Dir: dir}
	cfg := router.Profile{Link: "rdpbroker://private-fixture@127.0.0.1:3389?pin=" + strings.Repeat("a", 64), Port: 1080}
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []router.Profile{
		{Link: "rdpbroker://private-fixture@localhost:3389", Port: 1080},
		{Link: cfg.Link, Port: 80},
		{Link: cfg.Link, Port: 65536},
		{Link: strings.Repeat("a", 9000), Port: 1080},
	} {
		if err := store.Save(bad); err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Fatal("bad profile accepted or exposed")
		}
		if got, err := store.Load(); err != nil || got != cfg {
			t.Fatal("working configuration was lost")
		}
	}
	path := filepath.Join(dir, "connection.json")
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("profile permissions")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("accepted a shared link")
	}
	if err := os.Rename(path, path+".personal"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".personal", path); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("read redirected settings")
	}
	if err := store.Save(cfg); err == nil {
		t.Fatal("overwrote a redirected profile")
	}
}
