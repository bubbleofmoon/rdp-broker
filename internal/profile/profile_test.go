package profile_test

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestProfilePreservesIdentityAndSeparatesSecrets(t *testing.T) {
	store := profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "profile")}
	server := profile.Settings{Mode: profile.Server, Port: 3389, Host: "example.test"}
	if err := store.Save(server, ""); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(store.ServerDir(), "psk")
	key, err := securefile.ReadOwnerOnlyFile(keyPath, 4096)
	if err != nil || len(key) < 32 {
		t.Fatal("invalid saved identity")
	}
	const link = "rdpbroker://private-save-value@localhost:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	client := profile.Settings{Mode: profile.Client, Port: 1080}
	if err := store.Save(client, link); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(client, "rdpbroker://invalid"); err == nil {
		t.Fatal("invalid link saved")
	}
	got, err := store.Load()
	if err != nil || got != client {
		t.Fatalf("read settings %v %v", got, err)
	}
	raw, err := securefile.ReadOwnerOnlyFile(filepath.Join(store.Dir, "settings.json"), 4096)
	if err != nil || bytes.Contains(raw, bytes.TrimSpace(key)) || bytes.Contains(raw, []byte("private-save-value")) {
		t.Fatal("settings must not include credentials")
	}
	if raw, err := securefile.ReadOwnerOnlyFile(store.LinkPath(), 4096); err != nil || strings.TrimSpace(string(raw)) != link {
		t.Fatal("saved link changed")
	}
	server.Port = 23456
	if err := store.Save(server, ""); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(data, key) {
		t.Fatal("swapping profiles rotated the server secret")
	}
	args, err := store.ServerArgs(server, filepath.Join(store.Dir, "server.json"))
	if err != nil || strings.Contains(strings.Join(args, " "), strings.TrimSpace(string(key))) {
		t.Fatal("server args included its secret")
	}
}

func TestProfileEndpointValidation(t *testing.T) {
	for _, bad := range []string{"", ":4443", "127.0.0.1:3389", "a\nb", "rdpbroker://foo@host", "-flag", "invalid$host", "::", "0.0.0.0", "[::]", "host/path"} {
		if (profile.Settings{Mode: profile.Server, Port: 3344, Host: bad}).Validate() == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]", "::1"} {
		s := profile.Settings{Mode: profile.Server, Port: 8080, Host: host}
		addr, _, err := net.SplitHostPort(s.Address())
		if s.Validate() != nil || err != nil || !net.ParseIP(addr).IsLoopback() {
			t.Errorf("unsafe local bind %q", s.Address())
		}
	}
}

func TestAdoptClientAddress(t *testing.T) {
	for _, addr := range []string{"192.0.2.4:1111", "127.0.0.1:65536", "127.0.0.1:0", "bad", "127.0.0.1:3091"} {
		cfg := profile.Settings{Mode: profile.Client, Port: 1080}
		cfg.AdoptClientAddress(addr)
		expected := 1080
		if addr == "127.0.0.1:3091" {
			expected = 3091
		}
		if cfg.Port != expected {
			t.Errorf("%q: port %d", addr, cfg.Port)
		}
	}
	srv := profile.Settings{Mode: profile.Server, Port: 3389}
	srv.AdoptClientAddress("127.0.0.1:3091")
	if srv.Port != 3389 {
		t.Fatal("changed server address")
	}
}
