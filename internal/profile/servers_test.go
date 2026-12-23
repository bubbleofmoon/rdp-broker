package profile_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	serverPin  = "?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	firstLink  = "rdpbroker://first-secret@first.example:3389" + serverPin
	secondLink = "rdpbroker://second-secret@second.example:443" + serverPin
)

func serverStore(t *testing.T) profile.Store {
	t.Helper()
	return profile.Store{Dir: filepath.Join(testutil.ExecutableDir(t), "client")}
}

func TestFailedLinkReplacementLeavesNoNewSavedCredential(t *testing.T) {
	for _, withStandby := range []bool{false, true} {
		store := serverStore(t)
		local := profile.Settings{Mode: profile.Client, Port: 2080, PoolSize: 12, StreamIdle: "1h"}
		if err := store.Save(local, firstLink); err != nil {
			t.Fatal(err)
		}
		if withStandby {
			if err := store.AddServer("spare", "rdpbroker://spare-key@spare.example:3389"+serverPin); err != nil {
				t.Fatal(err)
			}
		}
		book := filepath.Join(store.Dir, "servers.json")
		before, readErr := os.ReadFile(book)
		refused := errors.New("refused")
		if err := store.ApplyClient(local, secondLink, func(string) error { return refused }); !errors.Is(err, refused) {
			t.Fatal("missing activation error")
		}
		after, err := os.ReadFile(book)
		if !bytes.Equal(before, after) || errors.Is(err, os.ErrNotExist) != errors.Is(readErr, os.ErrNotExist) {
			t.Fatal("failed activation persisted the rejected credential")
		}
		saved, err := securefile.ReadOwnerOnlyFile(store.LinkPath(), 8192)
		if err != nil || string(saved) != firstLink+"\n" {
			t.Fatal("failed activation lost the current server")
		}
	}
}

func TestSavedServerBookRefusesBadDataAndRedirects(t *testing.T) {
	for _, tc := range []string{"truncated", "bad-link", "duplicate", "redirect", "oversize"} {
		t.Run(tc, func(t *testing.T) {
			s := serverStore(t)
			local := profile.Settings{Mode: profile.Client, Port: 1080}
			if err := s.Save(local, firstLink); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(s.Dir, "servers.json")
			body := []byte("truncated-second-secret")
			switch tc {
			case "bad-link":
				body = []byte(`[{"name":"site","link":"rdpbroker://second-secret@bad"}]`)
			case "duplicate":
				body = []byte(`[{"link":"` + secondLink + `"},{"link":"` + secondLink + `#other"}]`)
			case "oversize":
				body = bytes.Repeat([]byte(" "), 1<<20+1)
			case "redirect":
				other := filepath.Join(filepath.Dir(s.Dir), "other.json")
				body = []byte("[]")
				if err := securefile.WriteOwnerOnlyFile(other, body); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, path); err != nil {
					t.Skip("no symlink support")
				}
			}
			if tc != "redirect" {
				if err := securefile.WriteOwnerOnlyFile(path, body); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Servers(); !errors.Is(err, profile.ErrServerFile) || strings.Contains(err.Error(), "secret") {
				t.Fatal("unsafe catalog read")
			}
			if err := s.AddServer("", secondLink); err == nil {
				t.Fatal("wrote an unreadable server list")
			}
			if err := s.Save(local, secondLink); err == nil {
				t.Fatal("silently replaced a link without preserving its previous value")
			}
			saved, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(saved, body) {
				t.Fatal("damaged saved servers")
			}
			old, err := os.ReadFile(s.LinkPath())
			if err != nil || string(old) != firstLink+"\n" {
				t.Fatal("damaged existing active link")
			}
		})
	}
}

func TestManageSavedServersRejectsStaleSelectionsAndKeepsActive(t *testing.T) {
	s := serverStore(t)
	local := profile.Settings{Mode: profile.Client, Port: 1080}
	if err := s.Save(local, firstLink); err != nil {
		t.Fatal(err)
	}
	if err := s.AddServer("home", secondLink); err != nil {
		t.Fatal(err)
	}
	list, err := s.Servers()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveServer(list[0]); !errors.Is(err, profile.ErrCurrentServer) {
		t.Fatal("removed current server")
	}
	for _, name := range []string{"bad\nname", "a\u202ename", firstLink, "rdpbroker:", "second-secret", strings.Repeat("名", 41)} {
		if err := s.RenameServer(list[1], name); !errors.Is(err, profile.ErrServerName) {
			t.Fatalf("invalid name accepted: %v", err)
		}
	}
	if err := s.RenameServer(list[0], "工作"); err != nil {
		t.Fatal(err)
	}
	if err := s.SwitchServer(list[1], local, nil); !errors.Is(err, profile.ErrServersChanged) {
		t.Fatal("accepted stale switch")
	}
	if err := s.RemoveServer(list[1]); !errors.Is(err, profile.ErrServersChanged) {
		t.Fatal("accepted stale deletion")
	}
	list, err = s.Servers()
	if err != nil || !list[0].Current || list[0].Name != "工作" {
		t.Fatal("current alias lost")
	}
	if err := s.RemoveServer(list[1]); err != nil {
		t.Fatal(err)
	}
	raw, err := securefile.ReadOwnerOnlyFile(filepath.Join(s.Dir, "servers.json"), 1<<20)
	if err != nil || bytes.Contains(raw, []byte("second-secret")) {
		t.Fatal("removed link survived deletion")
	}
	list, err = s.Servers()
	if err != nil || len(list) != 1 || list[0].Name != "工作" || !list[0].Current {
		t.Fatal("removed the wrong entry")
	}
}

func TestSavingAnotherLinkRetainsExistingServers(t *testing.T) {
	store := serverStore(t)
	local := profile.Settings{Mode: profile.Client, Port: 1080}
	for _, link := range []string{firstLink, secondLink, secondLink + "#other-label", firstLink} {
		if err := store.Save(local, link); err != nil {
			t.Fatal(err)
		}
	}
	list, err := store.Servers()
	if err != nil || len(list) != 2 || !list[0].Current || list[1].Current {
		t.Fatalf("saved links were replaced or duplicated: %v", err)
	}
	if err := store.AddServer("duplicate", secondLink+"#anything"); !errors.Is(err, profile.ErrDuplicateServer) {
		t.Fatalf("duplicate link: %v", err)
	}
	summary, err := json.Marshal(list)
	if err != nil || bytes.Contains(summary, []byte("secret")) || bytes.Contains(summary, []byte(serverPin)) {
		t.Fatal("display data leaked link material")
	}
	for _, link := range []string{"rdpbroker://private-secret@bad", firstLink + "#" + strings.Repeat("x", 8192)} {
		if err := store.AddServer("", link); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("invalid input escaped validation or redaction")
		}
	}
}

func TestServerSelectionFailureRestoresPriorFiles(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		store := serverStore(t)
		local := profile.Settings{Mode: profile.Client, Port: 3091, PoolSize: 7, StreamIdle: "1h"}
		if !legacy {
			if err := store.Save(local, firstLink); err != nil {
				t.Fatal(err)
			}
		}
		if err := store.AddServer("backup", secondLink); err != nil {
			t.Fatal(err)
		}
		known, err := store.Servers()
		if err != nil {
			t.Fatal(err)
		}
		rejected := errors.New("background refused the new connection")
		current := local
		current.Port = 4021
		err = store.SwitchServer(known[len(known)-1], current, func(string) error { return rejected })
		if !errors.Is(err, rejected) {
			t.Fatalf("did not return startup error: %v", err)
		}
		got, err := store.Load()
		if legacy {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed initial selection left settings")
			}
			if _, err := os.Stat(store.LinkPath()); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed initial selection left a link")
			}
		} else if err != nil || got != local {
			t.Fatal("prior settings changed on failed selection")
		}
		after, err := store.Servers()
		if err != nil || len(after) != len(known) || after[len(after)-1].Current || !legacy && !after[0].Current {
			t.Fatalf("failed selection changed default: %v", err)
		}
	}
}

func TestManualServerSelectionPersistsAndPreservesLocalOptions(t *testing.T) {
	store := serverStore(t)
	local := profile.Settings{Mode: profile.Client, Port: 2081, PoolSize: 13, StreamIdle: "2h"}
	if err := store.Save(local, firstLink); err != nil {
		t.Fatal(err)
	}
	if err := store.AddServer("Second", secondLink); err != nil {
		t.Fatal(err)
	}
	before, err := store.Servers()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SwitchServer(before[1], local, func(raw string) error {
		if raw != secondLink {
			t.Fatal("wrong server handed to background client")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reopened := profile.Store{Dir: store.Dir}
	got, err := reopened.Load()
	if err != nil || got != local {
		t.Fatalf("changed local settings: %+v %v", got, err)
	}
	now, err := reopened.Servers()
	if err != nil || len(now) != 2 || !now[1].Current || now[0].Current || now[1].Name != "Second" {
		t.Fatalf("selection lost: %v", err)
	}
	active, err := securefile.ReadOwnerOnlyFile(reopened.LinkPath(), 8192)
	if err != nil || string(active) != secondLink+"\n" {
		t.Fatal("the daemon's active link did not change")
	}
	if err := reopened.SwitchServer(now[0], local, nil); err != nil {
		t.Fatal(err)
	}
	active, err = securefile.ReadOwnerOnlyFile(reopened.LinkPath(), 8192)
	if err != nil || string(active) != firstLink+"\n" {
		t.Fatal("could not switch back")
	}
}

func TestSavedServersKeepOldClientLink(t *testing.T) {
	store := serverStore(t)
	if err := securefile.WriteOwnerOnlyFile(store.LinkPath(), []byte(firstLink+"\n")); err != nil {
		t.Fatal(err)
	}
	servers, err := store.Servers()
	if err != nil || len(servers) != 1 || !servers[0].Current || servers[0].Address != "first.example:3389" {
		t.Fatalf("old link not visible: %v", err)
	}
	path := filepath.Join(store.Dir, "servers.json")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reading a legacy link must not migrate or copy it")
	}
	if err := store.AddServer("备用", secondLink); err != nil {
		t.Fatal(err)
	}
	servers, err = (profile.Store{Dir: store.Dir}).Servers()
	if err != nil || len(servers) != 2 || !servers[0].Current || servers[1].Current || servers[1].Name != "备用" || servers[1].Address != "second.example:443" {
		t.Fatalf("saved server list did not survive reopening: %v", err)
	}
	if _, err := securefile.ReadOwnerOnlyFile(path, 1<<20); err != nil {
		t.Fatal(err)
	}
	active, err := securefile.ReadOwnerOnlyFile(store.LinkPath(), 8192)
	if err != nil || string(active) != firstLink+"\n" {
		t.Fatal("adding a server changed the active link")
	}
	if _, err := os.Stat(filepath.Join(store.Dir, "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("adding a server enrolled or changed the local profile")
	}
}
