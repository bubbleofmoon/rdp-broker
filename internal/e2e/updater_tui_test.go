package e2e

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/clientcmd"
	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

func TestMain(m *testing.M) {
	testutil.RunWithTestCLI(m)
}

func newE2EUpdater(t *testing.T, role updater.BinaryRole, currentVersion, targetPath, ghURL string, tlsCfg *tls.Config) *updater.Updater {
	t.Helper()
	tlsCopy := tlsCfg.Clone()
	tlsCopy.ServerName = "127.0.0.1"
	mockServerAddr := strings.TrimPrefix(ghURL, "https://")
	return updater.New(updater.Options{
		Role:           role,
		CurrentVersion: currentVersion,
		TargetPath:     targetPath,
		CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
		TransportFunc: func(socksAddr string) http.RoundTripper {
			tr := &http.Transport{
				DisableKeepAlives:   true,
				TLSClientConfig:     tlsCopy,
				TLSHandshakeTimeout: 10 * time.Second,
			}
			if strings.TrimSpace(socksAddr) != "" {
				tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					switch addr {
					case "api.github.com:443", "github.com:443", "objects.githubusercontent.com:443":
					default:
						return nil, fmt.Errorf("unexpected updater dial target %q", addr)
					}
					return proto.DialSOCKS5Context(ctx, socksAddr, "tcp", mockServerAddr)
				}
			} else {
				dialer := &net.Dialer{Timeout: 5 * time.Second}
				tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					switch addr {
					case "api.github.com:443", "github.com:443", "objects.githubusercontent.com:443":
					default:
						return nil, fmt.Errorf("unexpected updater dial target %q", addr)
					}
					return dialer.DialContext(ctx, "tcp", mockServerAddr)
				}
			}
			return tr
		},
	})
}

func buildVersionTestBinary(t *testing.T, outPath, binaryName, ver string) []byte {
	t.Helper()
	srcDir := t.TempDir()
	src := fmt.Sprintf(`package main

import (
	"flag"
	"fmt"
)

func main() {
	v := flag.Bool("version", false, "print version")
	flag.Parse()
	if *v {
		fmt.Println("%s %s (commit e2e, built 2026-12-02)")
	}
}
`, binaryName, ver)
	mainGo := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(mainGo, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", outPath, mainGo).CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", outPath, err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func startMockGitHubReleaseTLSServer(t *testing.T, tag, assetName string, assetBytes []byte) (*httptest.Server, *tls.Config) {
	t.Helper()
	sum := sha256.Sum256(assetBytes)
	sumHex := hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"e2e-`+tag+`"`)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name":   tag,
			"draft":      false,
			"prerelease": false,
			"html_url":   "https://github.com/bubbleofmoon/rdp-broker/releases/tag/" + tag,
			"assets": []map[string]any{
				{"name": "SHA256SUMS.txt", "browser_download_url": "https://objects.githubusercontent.com/download/SHA256SUMS.txt"},
				{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": "https://objects.githubusercontent.com/download/SHA256SUMS.txt.sigstore.json"},
				{"name": assetName, "browser_download_url": "https://objects.githubusercontent.com/download/" + assetName},
			},
		})
	})
	mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
	mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", sumHex, assetName)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(assetBytes)
	})

	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)

	tr, ok := ts.Client().Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatal("expected TLSClientConfig on httptest TLS server")
	}
	return ts, tr.TLSClientConfig.Clone()
}

func waitClientConnected(t *testing.T, cl *client.Client, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cl.Snapshot().State == client.StateConnected {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for client StateConnected; snap=%+v", cl.Snapshot())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func writeE2ETargetBinary(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := securefile.EnsureOwnerOnlyFile(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestE2ETUISelfUpdateOverSOCKS5AndConservativeRestart(t *testing.T) {
	testutil.InstallTestCLI(t)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	clientAsset := fmt.Sprintf("rdp-broker-client-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	serverAsset := fmt.Sprintf("rdp-broker-server-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)

	stagingDir := t.TempDir()
	v1ClientBytes := buildVersionTestBinary(t, filepath.Join(stagingDir, "client-v1"+ext), "rdp-broker-client", "v1.0.0")
	v2ClientBytes := buildVersionTestBinary(t, filepath.Join(stagingDir, "client-v2"+ext), "rdp-broker-client", "v2.0.0")
	v1ServerBytes := buildVersionTestBinary(t, filepath.Join(stagingDir, "server-v1"+ext), "rdp-broker-server", "v1.0.0")
	v2ServerBytes := buildVersionTestBinary(t, filepath.Join(stagingDir, "server-v2"+ext), "rdp-broker-server", "v2.0.0")

	t.Run("saved_link_opens_one_temporary_route_for_all_update_steps", func(t *testing.T) {
		home := testutil.ExecutableDir(t)
		for _, name := range []string{"APPDATA", "XDG_CONFIG_HOME", "HOME"} {
			t.Setenv(name, home)
		}
		logger, _ := newLogger(t)
		srv := startServer(t, logger, "")
		link, err := srv.BuildConnectionLink("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		store, err := profile.DefaultStore()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Save(profile.Settings{Mode: profile.Client, Port: 1080}, link); err != nil {
			t.Fatal(err)
		}
		gh, tlsCfg := startMockGitHubReleaseTLSServer(t, "v2.0.0", clientAsset, v2ClientBytes)
		target := filepath.Join(testutil.ExecutableDir(t), "rdp-broker-client"+ext)
		writeE2ETargetBinary(t, target, v1ClientBytes)
		u := newE2EUpdater(t, updater.RoleClient, "v1.0.0", target, gh.URL, tlsCfg)
		var proxy string
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		// This scenario models a saved link on a machine with no registration.
		// A redirected home does not isolate the Windows service registry.
		noService := func() (adminapi.RuntimeState, error) {
			return adminapi.RuntimeState{}, adminapi.ErrNoRuntimeState
		}
		err = clientcmd.WithUpdateRoute(ctx, "", noService, func(addr string) error {
			if addr == "" {
				t.Fatal("saved client bypassed the built-in connection")
			}
			proxy = addr
			t.Setenv("TEST_GH_EXPECT_PROXY", "socks5h://"+addr)
			t.Setenv("NO_PROXY", "*")
			t.Setenv("https_proxy", "http://127.0.0.1:1")
			check, err := u.Check(ctx, addr, true)
			if err != nil {
				return err
			}
			res, err := u.Update(ctx, addr, check.LatestVersion)
			if err != nil {
				return err
			}
			if !res.Updated || srv.Status().ActiveSessions != 1 {
				t.Fatal("expected a single temporary client session for the verified update")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if conn, err := net.DialTimeout("tcp", proxy, time.Second); err == nil {
			conn.Close()
			t.Fatal("temporary listener still open")
		}
		if _, err := os.Stat(filepath.Join(store.Dir, adminapi.ClientStateFile)); !os.IsNotExist(err) {
			t.Fatal("temporary client published daemon state")
		}
		got, err := os.ReadFile(target)
		if err != nil || sha256.Sum256(got) != sha256.Sum256(v2ClientBytes) {
			t.Fatal("update did not install the verified binary")
		}
	})

	t.Run("foreground_client_tui_routes_via_socks5_and_swaps_binary", func(t *testing.T) {
		logger, _ := newLogger(t)
		srv := startServer(t, logger, "")
		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatalf("ParseCertPin: %v", err)
		}

		cl := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
			LogLevel:   "info",
			LogStore:   obs.NewLogStore(obs.LogStoreOptions{}),
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		defer cl.Close()
		waitClientConnected(t, cl, 5*time.Second)

		ghServer, tlsCfg := startMockGitHubReleaseTLSServer(t, "v2.0.0", clientAsset, v2ClientBytes)

		targetPath := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
		writeE2ETargetBinary(t, targetPath, v1ClientBytes)

		beforeStreams := cl.Snapshot().TotalStreams
		beforeRX := cl.Snapshot().BytesRX

		inR, inW := io.Pipe()
		out := &syncOutputBuffer{}
		t.Cleanup(func() {
			_ = inW.Close()
			_ = inR.Close()
		})

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			done <- tui.Run(ctx, tui.NewLocalClient(cl), tui.Options{
				Input:        inR,
				Output:       out,
				NoAltScreen:  true,
				TickInterval: 40 * time.Millisecond,
				Version:      "v1.0.0",
				Updater:      newE2EUpdater(t, updater.RoleClient, "v1.0.0", targetPath, ghServer.URL, tlsCfg),
			})
		}()

		waitForOutputContains(t, out, "update v2.0.0 [u]", 8*time.Second)
		_, _ = io.WriteString(inW, "u")
		waitForOutputContains(t, out, "Update to v2.0.0? [y/N]", 5*time.Second)
		_, _ = io.WriteString(inW, "y")
		waitForOutputContains(t, out, "Updated to v2.0.0 — quit & restart rdp-broker-client to run new version", 10*time.Second)
		_, _ = io.WriteString(inW, "q")
		_ = inW.Close()

		if err := <-done; err != nil {
			t.Fatalf("tui.Run failed: %v", err)
		}

		afterSnap := cl.Snapshot()
		if afterSnap.TotalStreams < beforeStreams+3 {
			t.Fatalf("expected >=3 SOCKS5 tunnel streams for check+sums+download, before=%d after=%d", beforeStreams, afterSnap.TotalStreams)
		}
		if afterSnap.BytesRX < beforeRX+uint64(len(v2ClientBytes)) {
			t.Fatalf("expected tunnel BytesRX to grow by at least binary size %d, before=%d after=%d",
				len(v2ClientBytes), beforeRX, afterSnap.BytesRX)
		}

		verOut, err := exec.Command(targetPath, "-version").CombinedOutput()
		if err != nil {
			t.Fatalf("exec swapped binary -version: %v\n%s", err, verOut)
		}
		if !strings.Contains(string(verOut), "rdp-broker-client v2.0.0") {
			t.Fatalf("swapped binary -version = %q, want v2.0.0", string(verOut))
		}
		updater.CleanupOldBinary(targetPath)
	})

	t.Run("attach_client_tui_routes_via_socks5_and_R_stops_daemon", func(t *testing.T) {
		logger, _ := newLogger(t)
		srv := startServer(t, logger, "")
		pin, err := proto.ParseCertPin(srv.CertPin())
		if err != nil {
			t.Fatalf("ParseCertPin: %v", err)
		}

		statePath := filepath.Join(t.TempDir(), "client-daemon.json")
		cl := client.New(client.Config{
			ServerAddr: srv.Addr().String(),
			SOCKSAddr:  "127.0.0.1:0",
			PSK:        testPSK,
			CertPins:   []proto.CertPin{pin},
			AdminAddr:  "127.0.0.1:0",
			StateFile:  statePath,
			LogLevel:   "info",
			LogStore:   obs.NewLogStore(obs.LogStoreOptions{}),
		})
		if err := cl.Start(); err != nil {
			t.Fatalf("client.Start: %v", err)
		}
		defer cl.Close()
		waitClientConnected(t, cl, 5*time.Second)

		rc, err := tui.NewRemoteClient(adminapi.ClientConfig{StateFile: statePath})
		if err != nil {
			t.Fatalf("NewRemoteClient: %v", err)
		}
		defer rc.Close()
		if err := rc.Sync(context.Background()); err != nil {
			t.Fatalf("rc.Sync: %v", err)
		}

		ghServer, tlsCfg := startMockGitHubReleaseTLSServer(t, "v2.0.0", clientAsset, v2ClientBytes)

		targetPath := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
		writeE2ETargetBinary(t, targetPath, v1ClientBytes)

		beforeStreams := cl.Snapshot().TotalStreams

		inR, inW := io.Pipe()
		out := &syncOutputBuffer{}
		t.Cleanup(func() {
			_ = inW.Close()
			_ = inR.Close()
		})

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			done <- tui.Run(ctx, rc, tui.Options{
				Input:        inR,
				Output:       out,
				NoAltScreen:  true,
				TickInterval: 40 * time.Millisecond,
				Version:      "v1.0.0",
				Updater:      newE2EUpdater(t, updater.RoleClient, "v1.0.0", targetPath, ghServer.URL, tlsCfg),
			})
		}()

		waitForOutputContains(t, out, "update v2.0.0 [u]", 8*time.Second)
		_, _ = io.WriteString(inW, "u")
		waitForOutputContains(t, out, "Update to v2.0.0? [y/N]", 5*time.Second)
		_, _ = io.WriteString(inW, "y")
		waitForOutputContains(t, out, "Updated to v2.0.0 — press [R] to stop daemon for supervisor restart", 10*time.Second)

		select {
		case <-cl.Done():
			t.Fatal("daemon stopped unexpectedly before user pressed R")
		default:
		}

		_, _ = io.WriteString(inW, "R")
		_ = inW.Close()

		if err := <-done; err != nil {
			t.Fatalf("attach tui.Run failed: %v", err)
		}
		select {
		case <-cl.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("daemon did not shut down after pressing R in attach TUI")
		}
		if !cl.RestartRequested() {
			t.Fatal("expected daemon RestartRequested() = true after pressing R in attach TUI")
		}

		if cl.Snapshot().TotalStreams < beforeStreams+3 {
			t.Fatalf("expected attach update to route through daemon SOCKS5 tunnel (before=%d after=%d)",
				beforeStreams, cl.Snapshot().TotalStreams)
		}
		verOut, err := exec.Command(targetPath, "-version").CombinedOutput()
		if err != nil || !strings.Contains(string(verOut), "rdp-broker-client v2.0.0") {
			t.Fatalf("swapped attach binary -version = %q (err=%v)", string(verOut), err)
		}
		updater.CleanupOldBinary(targetPath)
	})

	t.Run("server_tui_swaps_binary_and_prints_systemctl_restart_guidance", func(t *testing.T) {
		srv, err := server.New(server.Config{
			ListenAddr: "127.0.0.1:0",
			PublicHost: "vpn.example.test",
			PSK:        testPSK,
			LogStore:   obs.NewLogStore(obs.LogStoreOptions{}),
		})
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("server.Start: %v", err)
		}
		defer srv.Close()

		ghServer, tlsCfg := startMockGitHubReleaseTLSServer(t, "v2.0.0", serverAsset, v2ServerBytes)

		targetPath := filepath.Join(t.TempDir(), "rdp-broker-server"+ext)
		writeE2ETargetBinary(t, targetPath, v1ServerBytes)

		inR, inW := io.Pipe()
		out := &syncOutputBuffer{}
		t.Cleanup(func() {
			_ = inW.Close()
			_ = inR.Close()
		})

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			done <- tui.RunServer(ctx, tui.NewLocalServerBackend(srv), tui.Options{
				Input:        inR,
				Output:       out,
				NoAltScreen:  true,
				TickInterval: 40 * time.Millisecond,
				Version:      "v1.0.0",
				Updater:      newE2EUpdater(t, updater.RoleServer, "v1.0.0", targetPath, ghServer.URL, tlsCfg),
			})
		}()

		waitForOutputContains(t, out, "update v2.0.0 [u]", 8*time.Second)
		_, _ = io.WriteString(inW, "u")
		waitForOutputContains(t, out, "Update to v2.0.0? [y/N]", 5*time.Second)
		_, _ = io.WriteString(inW, "y")
		waitForOutputContains(t, out, "Updated to v2.0.0 — restart service: sudo systemctl restart rdp-broker-server", 10*time.Second)
		_, _ = io.WriteString(inW, "q")
		_ = inW.Close()

		if err := <-done; err != nil {
			t.Fatalf("tui.RunServer failed: %v", err)
		}

		verOut, err := exec.Command(targetPath, "-version").CombinedOutput()
		if err != nil || !strings.Contains(string(verOut), "rdp-broker-server v2.0.0") {
			t.Fatalf("swapped server binary -version = %q (err=%v)", string(verOut), err)
		}
		updater.CleanupOldBinary(targetPath)
	})
}
