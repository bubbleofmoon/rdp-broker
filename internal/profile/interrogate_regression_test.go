package profile_test

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestCrossServerPSKRejectedAsServerName(t *testing.T) {
	store := profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "client")}
	local := profile.Settings{Mode: profile.Client, Port: 1080}
	const (
		pin   = "?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		pskA  = "alpha-secret-psk-11111"
		pskB  = "bravo-secret-psk-22222"
		linkA = "rdpbroker://" + pskA + "@alpha.example:3389" + pin
		linkB = "rdpbroker://" + pskB + "@bravo.example:443" + pin
	)
	if err := store.Save(local, linkA); err != nil {
		t.Fatal(err)
	}
	if err := store.AddServer(pskA, linkB); err != profile.ErrServerName {
		t.Fatalf("AddServer with cross-server PSK name: got %v, want ErrServerName", err)
	}
	if err := store.AddServer("Backup", linkB); err != nil {
		t.Fatal(err)
	}
	list, err := store.Servers()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RenameServer(list[0], pskB); err != profile.ErrServerName {
		t.Fatalf("RenameServer with cross-server PSK name: got %v, want ErrServerName", err)
	}
}

func TestFullServerBookWithExternalLinkAllowsSwitchRenameAndSettings(t *testing.T) {
	store := profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "client")}
	local := profile.Settings{Mode: profile.Client, Port: 1080}
	const pin = "?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	first := "rdpbroker://secret-000@srv0.example:3389" + pin
	if err := store.Save(local, first); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 64; i++ {
		link := fmt.Sprintf("rdpbroker://secret-%03d@srv%d.example:3389%s", i, i, pin)
		if err := store.AddServer(fmt.Sprintf("srv-%02d", i), link); err != nil {
			t.Fatalf("AddServer(%d): %v", i, err)
		}
	}
	extLink := "rdpbroker://secret-ext@ext.example:3389" + pin
	if err := securefile.WriteOwnerOnlyFile(store.LinkPath(), []byte(extLink+"\n")); err != nil {
		t.Fatal(err)
	}
	list, err := store.Servers()
	if err != nil {
		t.Fatalf("Servers(): %v", err)
	}
	if err := store.RenameServer(list[0], "Primary"); err != nil {
		t.Fatalf("RenameServer(list[0]): %v", err)
	}
	list, err = store.Servers()
	if err != nil {
		t.Fatalf("Servers() after rename: %v", err)
	}
	updatedPort := local
	updatedPort.Port = 2080
	if err := store.ApplyClient(updatedPort, extLink, nil); err != nil {
		t.Fatalf("ApplyClient(port=2080, extLink): %v", err)
	}
	list, err = store.Servers()
	if err != nil {
		t.Fatalf("Servers() after ApplyClient: %v", err)
	}
	if err := store.SwitchServer(list[0], local, nil); err != profile.ErrServerLimit {
		t.Fatalf("SwitchServer(list[0]) with full book and external link: got %v, want ErrServerLimit", err)
	}
	newLink := "rdpbroker://secret-new@new.example:3389" + pin
	if err := store.ApplyClient(local, newLink, nil); err != profile.ErrServerLimit {
		t.Fatalf("ApplyClient(newLink) with full book: got %v, want ErrServerLimit", err)
	}
}

func TestApplyClientRejectsCrossServerPSKName(t *testing.T) {
	store := profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "client")}
	local := profile.Settings{Mode: profile.Client, Port: 1080}
	const (
		pin   = "?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		pskA  = "alpha-secret-psk-11111"
		pskB  = "bravo-secret-psk-22222"
		linkA = "rdpbroker://" + pskA + "@alpha.example:3389" + pin
		linkB = "rdpbroker://" + pskB + "@bravo.example:443" + pin
	)
	if err := store.Save(local, linkA); err != nil {
		t.Fatal(err)
	}
	if err := store.AddServer(pskB, linkA+"#other"); err == nil {
		t.Fatal("expected duplicate link error")
	}
	if err := store.AddServer("label-"+pskB, "rdpbroker://charlie-secret-99999@charlie.example:443"+pin); err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyClient(local, linkB, nil); err != profile.ErrServerName {
		t.Fatalf("ApplyClient introducing PSK matching existing display name: got %v, want ErrServerName", err)
	}
}
