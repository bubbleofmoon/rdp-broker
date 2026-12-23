package updater

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
)

// The hosted terminal job supplies an unmodified historical release fetched
// by test_mac_terminal.sh. Local unit tests never download or update anything.
func TestMacAuthenticatedUpgrade(t *testing.T) {
	dir := os.Getenv("RDP_BROKER_MAC_RELEASE_FIXTURE")
	if dir == "" {
		t.Skip("requires the Mac release fixture")
	}
	const tag = "v0.7.1"
	asset := "rdp-broker-darwin-" + runtime.GOARCH
	files := make(map[string][]byte)
	for _, name := range []string{manifestName, bundleName, asset} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = b
	}
	targetDir := testutil.ExecutableDir(t)
	target := filepath.Join(targetDir, "rdp-broker")
	from := compileTestVersionBinary(t, filepath.Join(targetDir, "before"), "rdp-broker v0.7.0 (commit test, built 2026-12-20)", 0)
	writeTestTargetBinary(t, target, from)
	t.Setenv("PATH", t.TempDir())
	ts, tlsConfig := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		if name == "latest" {
			_, _ = w.Write([]byte(`{"tag_name":"v0.7.1"}`))
			return
		}
		b, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	u := New(Options{Role: RoleBroker, CurrentVersion: "v0.7.0", TargetPath: target,
		CachePath: filepath.Join(t.TempDir(), "release-cache"), apiBaseURL: ts.URL,
		webBaseURL: ts.URL, tlsConfig: tlsConfig, allowedHosts: []string{"127.0.0.1"}})
	res, err := u.Update(t.Context(), "", tag)
	if err != nil || !res.Updated {
		t.Fatalf("upgrade: %+v, %v", res, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, files[asset]) {
		t.Fatal("signed binary was not installed")
	}
	again, err := u.Update(t.Context(), "", tag)
	if err != nil || again.Updated {
		t.Fatalf("reinstalled the current release: %+v %v", again, err)
	}
}
