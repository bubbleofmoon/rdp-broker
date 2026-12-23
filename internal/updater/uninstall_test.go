package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// Keep every known user path in the fixture. The uninstaller receives an
// empty installation directory so it cannot dispatch to an actual daemon.
func uninstallFixture(t *testing.T) (string, string) {
	t.Helper()
	// The secure-file module returns physical paths. Match its view of
	// macOS /var → /private/var and Windows short aliases before checking
	// that the cache is local to the isolated test home.
	root, err := filepath.EvalSymlinks(testutil.ExecutableDir(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, leaf := range map[string]string{
		"HOME": "home", "USERPROFILE": "home", "APPDATA": "roaming", "LOCALAPPDATA": "local",
		"XDG_CACHE_HOME": "xdg cache", "XDG_CONFIG_HOME": "config",
	} {
		dir, err := securefile.EnsurePrivateDir(filepath.Join(root, leaf))
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, dir)
	}
	t.Setenv("RDP_BROKER_LINK", "")
	t.Setenv("RDP_BROKER_PSK", "")
	t.Setenv("SHELL", "/bin/sh")
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(base, "rdp-broker", "update-check.json")
	if rel, err := filepath.Rel(root, cache); err != nil || !filepath.IsLocal(rel) {
		t.Fatal("cache escaped the fixture")
	}
	return root, cache
}

func runInstallerUninstall(t *testing.T, root string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	dir := filepath.Join(root, "empty-install")
	installer := filepath.Join("..", "..", "contrib", "install", "install-client")
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", installer+".ps1", "-Uninstall", "-Purge", "-InstallDir", dir)
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", installer+".sh", "--uninstall", "--purge", "--install-dir", dir)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("uninstall: %w, %s", err, out)
	}
	return nil
}

func TestUninstallAfterUpdateCheck(t *testing.T) {
	for _, siblings := range []bool{false, true} {
		t.Run(fmt.Sprintf("siblings=%t", siblings), func(t *testing.T) {
			root, cache := uninstallFixture(t)
			srv, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", "release-test")
				_, _ = io.WriteString(w, "{\"tag_name\":\"v0.6.1\"}")
			}))
			options := Options{
				Role: RoleBroker, CurrentVersion: "v0.6.1",
				apiBaseURL: srv.URL, webBaseURL: srv.URL, tlsConfig: tlsCfg,
				allowedHosts: []string{"127.0.0.1"},
			}
			if _, err := New(options).Check(t.Context(), "", true); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(cache); err != nil {
				t.Fatalf("real update check did not populate %s: %v", cache, err)
			}
			dir := filepath.Dir(cache)
			keep := filepath.Join(dir, "personal.txt")
			if siblings {
				if err := os.WriteFile(keep, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			options.CachePath = filepath.Join(root, "external", "update-check.json")
			if _, err := New(options).Check(t.Context(), "", true); err != nil {
				t.Fatal(err)
			}
			if err := runInstallerUninstall(t, root); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(cache); !errors.Is(err, os.ErrNotExist) {
				t.Error("owned release cache survived uninstall")
			}
			if _, err := os.Stat(options.CachePath); err != nil {
				t.Error("custom cache was removed")
			}
			if siblings {
				if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
					t.Error("sibling removed or changed")
				}
			} else if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Error("empty cache directory survived uninstall")
			}
		})
	}
}

func TestUninstallPreservesExternalCacheEntries(t *testing.T) {
	for _, kind := range []string{"parent-link", "file-link", "directory", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			root, cache := uninstallFixture(t)
			dir := filepath.Dir(cache)
			external := filepath.Join(root, "external", "update-check.json")
			if err := securefile.WriteOwnerOnlyFile(external, []byte("preserve")); err != nil {
				t.Fatal(err)
			}
			if _, err := securefile.EnsurePrivateDir(filepath.Dir(dir)); err != nil {
				t.Fatal(err)
			}
			var err error
			if kind == "parent-link" {
				err = os.Symlink(filepath.Dir(external), dir)
			} else {
				if _, err = securefile.EnsurePrivateDir(dir); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "file-link":
					err = os.Symlink(external, cache)
				case "hardlink":
					err = os.Link(external, cache)
				case "directory":
					err = os.Mkdir(cache, 0700)
				}
			}
			if err != nil && runtime.GOOS == "windows" && (kind == "parent-link" || kind == "file-link") {
				// Standard Windows users may lack SeCreateSymbolicLinkPrivilege.
				// A junction exercises reparse handling without elevation.
				entry := dir
				if kind == "file-link" {
					entry = cache
				}
				cmd := exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
					"$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:TEST_CACHE_ENTRY -Target $env:TEST_CACHE_TARGET | Out-Null")
				cmd.Env = append(os.Environ(), "TEST_CACHE_ENTRY="+entry, "TEST_CACHE_TARGET="+filepath.Dir(external))
				if out, junctionErr := cmd.CombinedOutput(); junctionErr != nil {
					t.Fatalf("creating junction: %v %s", junctionErr, out)
				}
				t.Log("exercised an NTFS junction")
				err = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := runInstallerUninstall(t, root); err != nil {
				if kind != "parent-link" {
					t.Fatal(err)
				}
				t.Logf("rejected a linked cache directory: %v", err)
			}
			if got, err := os.ReadFile(external); err != nil || string(got) != "preserve" {
				t.Error("uninstaller touched an external file")
			}
			if _, err := os.Lstat(cache); err != nil {
				t.Error("uninstaller removed an unrelated entry")
			}
		})
	}
}

func TestUninstallRemovesPrivateHistoryAndAbandonedLock(t *testing.T) {
	root, _ := uninstallFixture(t)
	home, err := profile.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(root, home.Dir)
	if err != nil || !filepath.IsLocal(rel) {
		t.Fatal("expected private test home")
	}
	path := filepath.Join(home.Dir, history.FileName)
	if err := home.AddServer("backup", "rdpbroker://test-only@secondary.example:443?pin="+strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	servers := filepath.Join(home.Dir, "servers.json")
	if _, err := securefile.ReadOwnerOnlyFile(servers, 1<<20); err != nil {
		t.Fatal(err)
	}
	rec := history.New(history.File(path), history.Foreground)
	if _, err := rec.Manage(history.Enable); err != nil {
		t.Fatal(err)
	}
	rec.Close()
	if _, err := securefile.ReadOwnerOnlyFile(path, history.MaxBytes); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(path+".lock", nil); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(root, "separate-exports", history.FileName)
	if err := securefile.WriteOwnerOnlyFile(saved, []byte("keep")); err != nil {
		t.Fatal(err)
	}
	if err := runInstallerUninstall(t, root); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + ".lock", servers, home.Dir} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("personal data residue %q: %v", p, err)
		}
	}
	if data, err := os.ReadFile(saved); err != nil || string(data) != "keep" {
		t.Fatal("uninstall touched external files")
	}
}
