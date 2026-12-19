package testutil

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// RunWithTestCLI lets a private copy of the test binary stand in for gh.
// Cross-compiled test binaries can also use it without a local Go SDK.
func RunWithTestCLI(m *testing.M) {
	if name := filepath.Base(os.Args[0]); name != "gh" && name != "gh.exe" {
		os.Exit(m.Run())
	}
	const repo = "bubbleofmoon/rdp-broker"
	want := []string{"attestation", "verify", "SHA256SUMS.txt",
		"--bundle", "SHA256SUMS.txt.sigstore.json", "--repo", repo,
		"--signer-workflow", repo + "/.github/workflows/release.yml",
		"--source-ref", "refs/tags/v2.0.0", "--deny-self-hosted-runners"}
	if !slices.Equal(os.Args[1:], want) || os.Getenv("RDP_BROKER_VERIFIER_TEST") != "" {
		os.Exit(2)
	}
	if proxy := os.Getenv("TEST_GH_EXPECT_PROXY"); proxy != "" {
		for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
			if os.Getenv(name) != proxy {
				os.Exit(3)
			}
		}
		if os.Getenv("NO_PROXY") != "" || os.Getenv("no_proxy") != "" {
			os.Exit(3)
		}
	}
	manifest, err := os.ReadFile("SHA256SUMS.txt")
	if err != nil || !strings.Contains(string(manifest), "  rdp-broker-") {
		os.Exit(4)
	}
	if expected := os.Getenv("TEST_GH_MANIFEST"); expected != "" && string(manifest) != expected {
		os.Exit(4)
	}
	bundle, err := os.ReadFile("SHA256SUMS.txt.sigstore.json")
	if err != nil || string(bundle) != "test-bundle" {
		os.Exit(5)
	}
	os.Exit(0)
}

// InstallTestCLI places the verifier fixture first on this test's PATH.
func InstallTestCLI(t testing.TB) {
	t.Helper()
	dir := ExecutableDir(t)
	path := filepath.Join(dir, "gh")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(path, b); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("RDP_BROKER_VERIFIER_TEST", "must be stripped")
}

// ServeTestBundle provides the fixture accepted by the test CLI.
func ServeTestBundle(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprint(w, "test-bundle")
}
