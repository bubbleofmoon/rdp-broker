package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestManagedUpdateActivationUnderLockAndRollback(t *testing.T) {
	testutil.InstallTestCLI(t)
	name := "rdp-broker-linux-" + runtime.GOARCH
	dir := t.TempDir()
	previous := compileTestVersionBinary(t, filepath.Join(dir, "one"), "rdp-broker v1.0.0 (commit old, built 2026-12-01)", 0)
	release := compileTestVersionBinary(t, filepath.Join(dir, "two"), "rdp-broker v2.0.0 (commit new, built 2026-12-02)", 0)
	manifest := fmt.Sprintf("%s  %s\n", sha256Hex(release), name)
	t.Setenv("TEST_GH_MANIFEST", manifest)
	ts, tlsConfig := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case "latest":
			_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": "v2.0.0"})
		case bundleName:
			testutil.ServeTestBundle(w, r)
		case manifestName:
			fmt.Fprint(w, manifest)
		case name:
			_, _ = w.Write(release)
		default:
			http.NotFound(w, r)
		}
	}))
	for _, tc := range []struct {
		name      string
		confirmed string
		reject    bool
		wantCalls int
	}{
		{"declined_by_service", "v2.0.0", true, 1}, {"different_release", "v1.5.0", false, 0}, {"success", "v2.0.0", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "rdp-broker")
			writeTestTargetBinary(t, target, previous)
			calls := 0
			opts := Options{Role: RoleBroker, CurrentVersion: "v1.0.0", TargetPath: target, CachePath: filepath.Join(t.TempDir(), "cache"),
				apiBaseURL: ts.URL, webBaseURL: ts.URL, tlsConfig: tlsConfig, allowedHosts: []string{"127.0.0.1"},
				Activate: func() error {
					calls++
					if b, err := os.ReadFile(target); err != nil || sha256Hex(b) != sha256Hex(release) {
						t.Fatal("activation preceded the verified swap")
					}
					if _, err := securefile.AcquireFileLock(target + ".update.lock"); !errors.Is(err, securefile.ErrLockContention) {
						t.Fatalf("activation lost update lock: %v", err)
					}
					if tc.reject {
						return errors.New("service refused reload")
					}
					return nil
				},
			}
			res, err := New(opts).Update(context.Background(), "", tc.confirmed)
			ok := tc.name == "success"
			if res.Updated != ok || (err == nil) != ok || calls != tc.wantCalls {
				t.Fatalf("update %+v, err %v, calls %d", res, err, calls)
			}
			want := previous
			if ok {
				want = release
			}
			if b, err := os.ReadFile(target); err != nil || sha256Hex(b) != sha256Hex(want) {
				t.Fatalf("wrong installed version after %s", tc.name)
			}
			if entries, err := os.ReadDir(filepath.Dir(target)); err != nil || len(entries) != 1 {
				t.Fatalf("leftover update files: %v, %v", entries, err)
			}
		})
	}
}
