//go:build windows || darwin

package updater

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
)

// Reproduce a desktop launched after the system GitHub CLI disappeared.
// Use an actual signed release and stop at a deliberately mismatched asset,
// so no fixture can bypass verification or execute downloaded bytes.
func TestBrokerUpdateWithoutGitHubCLI(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	asset := "rdp-broker-" + runtime.GOOS + "-amd64" + suffix
	old := compileTestVersionBinary(t, filepath.Join(dir, "source"+suffix), "rdp-broker v0.6.1 (commit test, built 2026-12-19)", 0)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "releaseverify", "testdata", "v0.6.2", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	manifest, bundle := read(manifestName), read(bundleName)
	t.Setenv("PATH", t.TempDir())
	for _, scenario := range []string{"signed", "changed", "missing", "invalid", "wrong-tag", "wrong-repository"} {
		t.Run(scenario, func(t *testing.T) {
			target := filepath.Join(testutil.ExecutableDir(t), "rdp-broker"+suffix)
			writeTestTargetBinary(t, target, old)
			var downloads, proofs atomic.Int32
			tag := "v0.6.2"
			if scenario == "wrong-tag" {
				tag = "v0.6.3"
			}
			ts, cfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch filepath.Base(r.URL.Path) {
				case "latest":
					_ = json.NewEncoder(w).Encode(map[string]string{"tag_name": tag})
				case manifestName:
					_, _ = w.Write(manifest)
					if scenario == "changed" {
						_, _ = w.Write([]byte("\n# changed\n"))
					}
				case bundleName:
					proofs.Add(1)
					switch scenario {
					case "missing":
						http.NotFound(w, r)
					case "invalid":
						_, _ = w.Write([]byte("{}"))
					default:
						_, _ = w.Write(bundle)
					}
				case asset:
					downloads.Add(1)
					_, _ = w.Write([]byte("not the signed executable"))
				default:
					http.NotFound(w, r)
				}
			}))
			opts := Options{Role: RoleBroker, CurrentVersion: "v0.6.1", GOARCH: "amd64", TargetPath: target,
				CachePath: filepath.Join(t.TempDir(), "release-cache"), apiBaseURL: ts.URL,
				webBaseURL: ts.URL, tlsConfig: cfg, allowedHosts: []string{"127.0.0.1"}}
			if scenario == "wrong-repository" {
				opts.RepoName = "different"
			}
			res, err := New(opts).Update(t.Context(), "", tag)
			if proofs.Load() != 1 {
				t.Fatalf("did not reach release evidence: %v", err)
			}
			if scenario == "signed" {
				if !errors.Is(err, ErrChecksumMismatch) || downloads.Load() != 1 {
					t.Fatalf("no-gh update stopped before checking the application digest: %v", err)
				}
			} else if err == nil || downloads.Load() != 0 {
				t.Fatalf("untrusted metadata reached binary download, count=%d err=%v", downloads.Load(), err)
			}
			current, readErr := os.ReadFile(target)
			if res.Updated || readErr != nil || !bytes.Equal(current, old) {
				t.Fatal("failed validation changed the installed application")
			}
		})
	}
}
