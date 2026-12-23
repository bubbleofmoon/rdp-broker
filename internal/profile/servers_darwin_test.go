package profile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestSavedServersRecognizeOlderMacLink(t *testing.T) {
	home := testutil.ExecutableDir(t)
	t.Setenv("HOME", home)
	legacy := filepath.Join(home, "Library", "Application Support", "rdp-broker", "client.link")
	if err := securefile.WriteOwnerOnlyFile(legacy, []byte(firstLink+"\n")); err != nil {
		t.Fatal(err)
	}
	store, err := profile.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	list, err := store.Servers()
	if err != nil || len(list) != 1 || profile.CurrentServer(list).Address != "first.example:3389" {
		t.Fatalf("legacy Mac link was not available: %v", err)
	}
	if _, err := os.Stat(store.LinkPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reading created the canonical link")
	}
	if err := store.AddServer("Office", secondLink); err != nil {
		t.Fatal(err)
	}
	list, err = store.Servers()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected both links: %v", err)
	}
	rejected := errors.New("refused")
	local := profile.Settings{Mode: profile.Client, Port: 1080}
	err = store.SwitchServer(list[1], local, func(string) error { return rejected })
	if !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	if _, err := os.Stat(store.LinkPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed switch shadowed the legacy link")
	}
	if err := store.SwitchServer(list[1], local, nil); err != nil {
		t.Fatal(err)
	}
	prior, err := securefile.ReadOwnerOnlyFile(legacy, 8192)
	if err != nil || string(prior) != firstLink+"\n" {
		t.Fatal("modified the previous file")
	}
	list, err = store.Servers()
	if err != nil || len(list) != 2 || profile.CurrentServer(list).Address != "second.example:443" {
		t.Fatal("canonical choice lost")
	}
}
