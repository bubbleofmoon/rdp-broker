package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

// A real signed historical release is served over loopback. The main image
// contains its launcher. No request to fetch the launcher separately is valid.
func TestWindowsSignedPairUpdate(t *testing.T) {
	fixture := os.Getenv("RDP_BROKER_PAIR_FIXTURE")
	if fixture == "" || runtime.GOARCH != "amd64" {
		t.Skip("requires the signed Windows release fixture in scripts/test_windows_service.ps1")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const asset = "rdp-broker-windows-amd64.exe"
	app := read(asset)
	manifest, proof := read(manifestName), read(bundleName)
	const appDigest = "06f6580f60bec989ddff2d6de95f8677b62bc801ed30943ed8e99f8984ab45ce"
	const launcherDigest = "aab9c90d7deed9b0228c63833b3cf743985a65467ace0e84f4f7d5dc80ae2a8e"
	if fmt.Sprintf("%x", sha256.Sum256(app)) != appDigest {
		t.Fatal("unexpected Windows release fixture")
	}
	older := compileTestVersionBinary(t, filepath.Join(testutil.ExecutableDir(t), "older.exe"), "rdp-broker v0.7.4 (commit test, built 2026-12-23)", 0)
	oldLauncher := []byte("old launcher, must never run")
	changed := []byte("concurrent installation")
	t.Setenv("PATH", t.TempDir())
	for _, scenario := range []string{"upgrade", "missing", "stale", "already-on-disk", "rollback", "rollback-missing",
		"bad-app", "bad-proof", "portable", "unsafe-launcher", "same-bad-proof", "wrong-current", "activation-retry", "locked", "oversized", "app-changed", "launcher-changed"} {
		t.Run(scenario, func(t *testing.T) {
			dir := testutil.ExecutableDir(t)
			target := filepath.Join(dir, "rdp-broker.exe")
			background := filepath.Join(dir, "rdp-broker-background.exe")
			installed := older
			current := "v0.7.4"
			switch scenario {
			case "missing", "stale", "same-bad-proof", "oversized":
				installed, current = app, "v0.7.5"
			case "wrong-current":
				current = "v0.7.5"
			case "already-on-disk":
				installed = app
			}
			writeTestTargetBinary(t, target, installed)
			if scenario != "portable" {
				if err := securefile.WriteOwnerOnlyFile(filepath.Join(dir, ".rdp-broker.install"), []byte("rdp-broker-v1")); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "unsafe-launcher":
				if err := os.Mkdir(background, 0700); err != nil {
					t.Fatal(err)
				}
			case "missing", "rollback-missing":
			case "oversized":
				writeTestTargetBinary(t, background, make([]byte, maxLauncherBytes+1))
			default:
				writeTestTargetBinary(t, background, oldLauncher)
			}
			var downloads atomic.Int32
			ts, cfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch filepath.Base(r.URL.Path) {
				case "latest":
					fmt.Fprint(w, "{\"tag_name\":\"v0.7.5\"}")
				case manifestName:
					_, _ = w.Write(manifest)
				case bundleName:
					if scenario == "bad-proof" || scenario == "same-bad-proof" {
						fmt.Fprint(w, "{}")
					} else {
						_, _ = w.Write(proof)
					}
				case asset:
					downloads.Add(1)
					if scenario == "app-changed" || scenario == "launcher-changed" {
						path := target
						if scenario == "launcher-changed" {
							path = background
						}
						if err := securefile.WriteOwnerOnlyFile(path, changed); err != nil {
							t.Error(err)
							http.Error(w, "fixture error", http.StatusInternalServerError)
							return
						}
					}
					if scenario == "bad-app" {
						fmt.Fprint(w, "wrong image")
					} else {
						_, _ = w.Write(app)
					}
				default:
					t.Error("unexpected extra download")
					http.NotFound(w, r)
				}
			}))
			options := Options{Role: RoleBroker, TargetPath: target, CurrentVersion: current,
				CachePath: filepath.Join(dir, "cache"), apiBaseURL: ts.URL, webBaseURL: ts.URL,
				tlsConfig: cfg, allowedHosts: []string{"127.0.0.1"}}
			u := New(options)
			before, err := u.Check(t.Context(), "", true)
			if scenario == "same-bad-proof" || scenario == "wrong-current" {
				if data, readErr := os.ReadFile(background); err == nil || before.UpdateAvailable || downloads.Load() != 0 ||
					readErr != nil || !bytes.Equal(data, oldLauncher) {
					t.Fatal("offered repair without a verified installed image")
				}
				return
			}
			if err != nil || downloads.Load() != 0 {
				t.Fatalf("check failed or downloaded an image: %v", err)
			}
			if !before.UpdateAvailable {
				t.Fatal("manual check incorrectly reported current while the launcher needed repair")
			}
			if before.LauncherRepair != (current == "v0.7.5") {
				t.Fatal("wrong confirmation for same-version repair")
			}
			if scenario == "rollback" || scenario == "rollback-missing" {
				// Deny delete sharing on the main executable. The updater can
				// stage and verify both files but cannot rename this image.
				name, err := windows.UTF16PtrFromString(target)
				if err != nil {
					t.Fatal(err)
				}
				h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
					nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(h)
			}
			if scenario == "locked" {
				lock, err := securefile.AcquireFileLock(target + ".update.lock")
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Release()
				if _, err := u.Update(t.Context(), "", "v0.7.5"); !errors.Is(err, ErrUpdateInProgress) || downloads.Load() != 0 {
					t.Fatalf("overlapping update not rejected: %v", err)
				}
				return
			}
			var got UpdateResult
			if scenario == "activation-retry" {
				var calls int
				declined := errors.New("approval declined")
				activate := func(res *UpdateResult) error {
					calls++
					a, e1 := os.ReadFile(target)
					b, e2 := os.ReadFile(background)
					if e1 != nil || e2 != nil || !bytes.Equal(a, app) || fmt.Sprintf("%x", sha256.Sum256(b)) != launcherDigest {
						t.Fatal("background activation preceded verification of the pair")
					}
					if lock, err := securefile.AcquireFileLock(target + ".update.lock"); !errors.Is(err, securefile.ErrLockContention) {
						if lock != nil {
							_ = lock.Release()
						}
						t.Fatal("lost update lock during activation")
					}
					if calls == 1 {
						return declined
					}
					res.Updated = true
					return nil
				}
				if _, err := u.UpdateWindows(t.Context(), "", "v0.7.5", activate); !errors.Is(err, declined) {
					t.Fatalf("activation failure hidden: %v", err)
				}
				// A reopened dashboard now reports the current version,
				// even though the old background client still needs repair.
				options.CurrentVersion = "v0.7.5"
				got, err = New(options).UpdateWindows(t.Context(), "", "v0.7.5", activate)
				if calls != 2 || downloads.Load() != 1 {
					t.Fatal("retry must activate the pair already on disk")
				}
			} else {
				got, err = u.Update(t.Context(), "", "v0.7.5")
			}
			onDisk, rerr := os.ReadFile(target)
			if rerr != nil {
				t.Fatal(rerr)
			}
			helper, herr := os.ReadFile(background)
			switch scenario {
			case "rollback-missing":
				if err == nil || got.Updated || !bytes.Equal(installed, onDisk) || !errors.Is(herr, os.ErrNotExist) {
					t.Fatal("failed swap left a new launcher behind")
				}
				return
			case "app-changed", "launcher-changed":
				wantApp, wantHelper := installed, oldLauncher
				if scenario == "app-changed" {
					wantApp = changed
				} else {
					wantHelper = changed
				}
				if err == nil || got.Updated || !bytes.Equal(onDisk, wantApp) || !bytes.Equal(helper, wantHelper) {
					t.Fatal("overwrote a concurrent installation")
				}
				return
			case "rollback", "bad-app", "bad-proof", "unsafe-launcher":
				if err == nil || got.Updated || !bytes.Equal(installed, onDisk) || scenario != "unsafe-launcher" && !bytes.Equal(helper, oldLauncher) {
					t.Fatalf("unsafe update or partial pair: updated=%t err=%v", got.Updated, err)
				}
				if scenario == "bad-app" && !errors.Is(err, ErrChecksumMismatch) {
					t.Fatal(err)
				}
				if scenario == "bad-proof" && downloads.Load() != 0 {
					t.Fatal("downloaded before verification")
				}
				return
			case "portable":
				if err != nil || !got.Updated || !bytes.Equal(app, onDisk) || !bytes.Equal(helper, oldLauncher) {
					t.Fatalf("portable update changed another program: %v", err)
				}
				options.CurrentVersion = "v0.7.5"
				if _, err := New(options).UpdateWindows(t.Context(), "", "v0.7.5", func(*UpdateResult) error {
					t.Fatal("activated a portable app")
					return nil
				}); err == nil {
					t.Fatal("unmarked activation was reported as successful")
				}
				return
			}
			if err != nil || !got.Updated || !bytes.Equal(app, onDisk) || herr != nil || fmt.Sprintf("%x", sha256.Sum256(helper)) != launcherDigest {
				t.Fatalf("update did not install the two matching signed files: updated=%t error=%v launcher=%v", got.Updated, err, herr)
			}
			if bytes.Equal(app, installed) && downloads.Load() != 0 {
				t.Fatal("re-downloaded already installed application")
			}
			if got.LauncherOnly != bytes.Equal(app, installed) {
				t.Fatal("wrong repair outcome")
			}
			options.CurrentVersion = "v0.7.5"
			repeat, err := New(options).Check(t.Context(), "", true)
			if err != nil || repeat.UpdateAvailable {
				t.Fatalf("matching pair still needs repair: %v", err)
			}
		})
	}
}

func TestWindowsLocalServicePair(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	app, helper := filepath.Join(dir, "rdp-broker.exe"), filepath.Join(dir, backgroundName)
	original := compileTestVersionBinary(t, filepath.Join(dir, "app.exe"), "rdp-broker v2.0.0 (commit local, built test)", 0)
	correct := compileTestVersionBinary(t, filepath.Join(dir, "background.exe"), "rdp-broker-background v2.0.0 (commit local, built test)", 0)
	stale := compileTestVersionBinary(t, filepath.Join(dir, "stale.exe"), "rdp-broker-background v1.0.0 (commit old, built test)", 0)
	writeTestTargetBinary(t, app, original)
	writeTestTargetBinary(t, helper, stale)
	u := New(Options{Role: RoleBroker, CurrentVersion: "v2.0.0", TargetPath: app})
	var activated bool
	apply := func() error {
		b, err := os.ReadFile(helper)
		if err != nil || !bytes.Equal(b, correct) {
			t.Fatal("activated a mismatched launcher")
		}
		activated = true
		return nil
	}
	if err := u.SyncWindowsPair(t.Context(), "v2.0.0", correct, apply); err == nil {
		t.Fatal("unmarked application accepted")
	}
	if err := securefile.WriteOwnerOnlyFile(filepath.Join(dir, ".rdp-broker.install"), []byte("rdp-broker-v1")); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range [][]byte{nil, stale, original, []byte("not executable")} {
		if err := u.SyncWindowsPair(t.Context(), "v2.0.0", wrong, apply); err == nil {
			t.Fatal("wrong launcher accepted")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := u.SyncWindowsPair(cancelled, "v2.0.0", correct, apply); err == nil {
		t.Fatal("canceled activation succeeded")
	}
	if b, err := os.ReadFile(helper); err != nil || !bytes.Equal(b, stale) || activated {
		t.Fatal("failed check changed installation")
	}
	if err := u.SyncWindowsPair(t.Context(), "v2.0.0", correct, apply); err != nil || !activated {
		t.Fatalf("offline pair repair: %v", err)
	}
	old := helper + ".1234.old"
	writeTestTargetBinary(t, old, stale)
	CleanupOldBinary(app)
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("matching launcher backup was not removed")
	}
}
