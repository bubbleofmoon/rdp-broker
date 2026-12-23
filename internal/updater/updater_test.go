package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/e2e/testutil"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestMain(m *testing.M) {
	testutil.RunWithTestCLI(m)
}

func TestInstalledAppVersionBeforeServiceSync(t *testing.T) {
	dir := testutil.ExecutableDir(t)
	target := filepath.Join(dir, "rdp-broker")
	if runtime.GOOS == "windows" {
		target += ".exe"
	}
	u := New(Options{Role: RoleBroker, TargetPath: target})
	if u.CheckInstalledVersion(t.Context(), "v0.7.2") == nil {
		t.Fatal("missing installation accepted")
	}
	bin := compileTestVersionBinary(t, target+".source", "rdp-broker v0.7.2 (commit test, built 2026-12-23)", 0)
	writeTestTargetBinary(t, target, bin)
	if err := u.CheckInstalledVersion(t.Context(), "v0.7.2"); err != nil {
		t.Fatal(err)
	}
	if u.CheckInstalledVersion(t.Context(), "v0.6.4") == nil {
		t.Fatal("a different installed version was accepted")
	}
}

func TestStableUpgrade(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"v0.6.4", "v0.7.2", true},
		{"0.7.2", "v0.7.10", true},
		{"v0.7.10", "v0.7.2", false},
		{"0.7.2", "v0.7.2", false},
		{"dev", "v0.7.2", false},
		{"", "v0.7.2", false},
		{"v0.6.4", "v0.7.2-rc1", false},
	} {
		if got := StableUpgrade(tc.from, tc.to); got != tc.want {
			t.Errorf("StableUpgrade(%q, %q)=%v", tc.from, tc.to, got)
		}
	}
}

func writeTestTargetBinary(t *testing.T, path string, data []byte) {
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

func newMockTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *tls.Config) {
	t.Helper()
	ts := httptest.NewTLSServer(handler)
	t.Cleanup(ts.Close)
	tr, ok := ts.Client().Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatal("expected *http.Transport with TLSClientConfig from httptest.NewTLSServer")
	}
	return ts, tr.TLSClientConfig.Clone()
}

func TestCheckGitHubReleaseAndSemver(t *testing.T) {
	t.Run("newer_stable_release_detected", func(t *testing.T) {
		ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/bubbleofmoon/rdp-broker/releases/latest" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"etag-v1.2.0"`)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v1.2.0",
				"draft":      false,
				"prerelease": false,
				"html_url":   "https://github.com/bubbleofmoon/rdp-broker/releases/tag/v1.2.0",
			})
		}))

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.1.0",
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})

		res, err := u.Check(context.Background(), "", false)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if !res.UpdateAvailable || res.LatestVersion != "v1.2.0" || res.IsDev {
			t.Fatalf("unexpected CheckResult: %+v", res)
		}
	})

	t.Run("same_or_older_version_not_update_available", func(t *testing.T) {
		ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v1.2.0",
				"draft":      false,
				"prerelease": false,
			})
		}))

		for _, cur := range []string{"v1.2.0", "v1.3.0", "1.2.1"} {
			u := New(Options{
				Role:           RoleServer,
				CurrentVersion: cur,
				CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
				apiBaseURL:     ts.URL,
				webBaseURL:     ts.URL,
				tlsConfig:      tlsCfg,
				allowedHosts:   []string{"127.0.0.1"},
			})
			res, err := u.Check(context.Background(), "", false)
			if err != nil {
				t.Fatalf("Check(%s): %v", cur, err)
			}
			if res.UpdateAvailable {
				t.Fatalf("Check(%s) UpdateAvailable = true, want false (%+v)", cur, res)
			}
		}
	})

	t.Run("ignores_draft_and_prerelease", func(t *testing.T) {
		cases := []struct {
			name string
			body map[string]any
		}{
			{
				name: "draft",
				body: map[string]any{"tag_name": "v2.0.0", "draft": true, "prerelease": false},
			},
			{
				name: "prerelease_flag",
				body: map[string]any{"tag_name": "v2.0.0", "draft": false, "prerelease": true},
			},
			{
				name: "prerelease_tag_suffix",
				body: map[string]any{"tag_name": "v2.0.0-rc.1", "draft": false, "prerelease": false},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(tc.body)
				}))
				u := New(Options{
					Role:           RoleClient,
					CurrentVersion: "v1.0.0",
					CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
					apiBaseURL:     ts.URL,
					webBaseURL:     ts.URL,
					tlsConfig:      tlsCfg,
					allowedHosts:   []string{"127.0.0.1"},
				})
				res, err := u.Check(context.Background(), "", false)
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				if res.UpdateAvailable {
					t.Fatalf("expected UpdateAvailable=false for %s, got %+v", tc.name, res)
				}
			})
		}
	})
}

func TestCheckETagCacheAnd304(t *testing.T) {
	var hits atomic.Int32
	var lastIfNoneMatch atomic.Value
	lastIfNoneMatch.Store("")

	ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		inm := r.Header.Get("If-None-Match")
		lastIfNoneMatch.Store(inm)
		if n == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"etag-v1.5.0"`)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v1.5.0",
				"draft":      false,
				"prerelease": false,
				"html_url":   "https://github.com/bubbleofmoon/rdp-broker/releases/tag/v1.5.0",
			})
			return
		}
		if inm == `"etag-v1.5.0"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		http.Error(w, "unexpected request without matching ETag", http.StatusBadRequest)
	}))

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cachePath := filepath.Join(t.TempDir(), "rdp-broker", "update-check.json")
	u := New(Options{
		Role:           RoleClient,
		CurrentVersion: "v1.4.0",
		CachePath:      cachePath,
		Now:            func() time.Time { return now },
		apiBaseURL:     ts.URL,
		webBaseURL:     ts.URL,
		tlsConfig:      tlsCfg,
		allowedHosts:   []string{"127.0.0.1"},
	})

	// 1. Initial check populates cache.
	res, err := u.Check(context.Background(), "", false)
	if err != nil {
		t.Fatalf("first Check: %v", err)
	}
	if !res.UpdateAvailable || res.LatestVersion != "v1.5.0" || res.FromCache {
		t.Fatalf("first Check = %+v", res)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}

	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("ReadFile cache: %v", err)
	}
	assertOwnerOnlyCacheFile(t, cachePath)
	var cached cacheEntry
	if err := json.Unmarshal(raw, &cached); err != nil {
		t.Fatalf("Unmarshal cache: %v", err)
	}
	if cached.ETag != `"etag-v1.5.0"` || cached.LatestVersion != "v1.5.0" || !cached.CheckedAt.Equal(now) {
		t.Fatalf("unexpected cache entry: %+v", cached)
	}

	// 2. Within 1h TTL (30m later), Check(false) serves from cache without hitting server.
	now = now.Add(30 * time.Minute)
	res, err = u.Check(context.Background(), "", false)
	if err != nil {
		t.Fatalf("cached Check: %v", err)
	}
	if !res.UpdateAvailable || res.LatestVersion != "v1.5.0" || !res.FromCache {
		t.Fatalf("cached Check = %+v, want FromCache=true", res)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits after TTL cache hit = %d, want 1", hits.Load())
	}

	// 3. After 1h TTL expires, Check(false) sends If-None-Match and refreshes CheckedAt on 304.
	now = now.Add(31 * time.Minute)
	res, err = u.Check(context.Background(), "", false)
	if err != nil {
		t.Fatalf("304 Check: %v", err)
	}
	if !res.UpdateAvailable || res.LatestVersion != "v1.5.0" || !res.FromCache {
		t.Fatalf("304 Check = %+v", res)
	}
	if hits.Load() != 2 || lastIfNoneMatch.Load().(string) != `"etag-v1.5.0"` {
		t.Fatalf("hits=%d inm=%q", hits.Load(), lastIfNoneMatch.Load())
	}
	raw, _ = os.ReadFile(cachePath)
	_ = json.Unmarshal(raw, &cached)
	if !cached.CheckedAt.Equal(now) {
		t.Fatalf("CheckedAt not refreshed on 304: got %v, want %v", cached.CheckedAt, now)
	}

	// 4. Force check bypasses 1h TTL skip and still hits the network.
	now = now.Add(5 * time.Minute)
	res, err = u.Check(context.Background(), "", true)
	if err != nil {
		t.Fatalf("force Check: %v", err)
	}
	if hits.Load() != 3 || res.LatestVersion != "v1.5.0" {
		t.Fatalf("force Check hits=%d res=%+v", hits.Load(), res)
	}
}

func TestCheckRateLimitRedirectFallback(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			combinedMux := http.NewServeMux()
			combinedMux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			})
			combinedMux.HandleFunc("/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/bubbleofmoon/rdp-broker/releases/tag/v2.1.3")
				w.WriteHeader(http.StatusFound)
			})
			srv, tlsCfg := newMockTLSServer(t, combinedMux)

			u := New(Options{
				Role:           RoleClient,
				CurrentVersion: "v2.0.0",
				CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
				apiBaseURL:     srv.URL,
				webBaseURL:     srv.URL,
				tlsConfig:      tlsCfg,
				allowedHosts:   []string{"127.0.0.1"},
			})
			res, err := u.Check(context.Background(), "", false)
			if err != nil {
				t.Fatalf("Check fallback (%d): %v", status, err)
			}
			if !res.UsedFallback || !res.UpdateAvailable || res.LatestVersion != "v2.1.3" {
				t.Fatalf("unexpected fallback result: %+v", res)
			}
		})
	}

	t.Run("rejects_prerelease_tag_in_fallback_redirect", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		})
		mux.HandleFunc("/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/bubbleofmoon/rdp-broker/releases/tag/v3.0.0-beta.1")
			w.WriteHeader(http.StatusFound)
		})
		srv, tlsCfg := newMockTLSServer(t, mux)
		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v2.0.0",
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     srv.URL,
			webBaseURL:     srv.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		res, err := u.Check(context.Background(), "", false)
		if err != nil {
			t.Fatalf("Check prerelease fallback: %v", err)
		}
		if res.UpdateAvailable {
			t.Fatalf("expected UpdateAvailable=false for prerelease redirect tag, got %+v", res)
		}
	})
}

func TestHostAndHTTPSEnforcement(t *testing.T) {
	t.Run("production_default_rejects_http_and_non_github_hosts", func(t *testing.T) {
		u := New(Options{Role: RoleClient, CurrentVersion: "v1.0.0"})
		for _, bad := range []string{
			"http://api.github.com/repos/bubbleofmoon/rdp-broker/releases/latest",
			"http://github.com/bubbleofmoon/rdp-broker/releases/latest",
			"https://evil.example.com/repos/bubbleofmoon/rdp-broker/releases/latest",
			"https://127.0.0.1/releases/latest",
		} {
			if err := u.validateURLString(bad); err == nil {
				t.Fatalf("validateURLString(%q) succeeded, want rejection", bad)
			}
		}
		for _, good := range []string{
			"https://api.github.com/repos/bubbleofmoon/rdp-broker/releases/latest",
			"https://github.com/bubbleofmoon/rdp-broker/releases/latest",
			"https://objects.githubusercontent.com/some/asset",
			"https://release-assets.githubusercontent.com/some/asset",
			"https://github-releases.githubusercontent.com/some/asset",
		} {
			if err := u.validateURLString(good); err != nil {
				t.Fatalf("validateURLString(%q) failed: %v", good, err)
			}
		}
	})

	t.Run("rejects_redirect_to_disallowed_host_or_http", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.com/release.json", http.StatusFound)
		})
		srv, tlsCfg := newMockTLSServer(t, mux)
		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     srv.URL,
			webBaseURL:     srv.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := u.Check(context.Background(), "", false); err == nil {
			t.Fatal("expected error when API redirects to disallowed host")
		}
	})

	t.Run("fallback_redirect_rejects_disallowed_location", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})
		mux.HandleFunc("/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://evil.example.com/bubbleofmoon/rdp-broker/releases/tag/v9.9.9")
			w.WriteHeader(http.StatusFound)
		})
		srv, tlsCfg := newMockTLSServer(t, mux)
		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     srv.URL,
			webBaseURL:     srv.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := u.Check(context.Background(), "", false); err == nil {
			t.Fatal("expected error when fallback redirect Location targets disallowed host")
		}
	})
}

func startLoopbackSOCKS5Proxy(t *testing.T, onConnect func(target string)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen SOCKS5: %v", err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(clientConn net.Conn) {
				defer wg.Done()
				defer clientConn.Close()
				parsed, err := proto.AcceptSOCKS5(clientConn)
				rawAddr, peer := parsed.Address, parsed.Peer
				if err != nil || parsed.Associate {
					return
				}
				target, err := proto.FormatSOCKS5Addr(rawAddr)
				if err != nil {
					_ = proto.SendSOCKS5Reply(peer, 0x01)
					return
				}
				if onConnect != nil {
					onConnect(target)
				}
				upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					_ = proto.SendSOCKS5Reply(peer, 0x05)
					return
				}
				defer upstream.Close()
				if err := proto.SendSOCKS5Reply(peer, 0x00); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, peer); done <- struct{}{} }()
				go func() { _, _ = io.Copy(peer, upstream); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSOCKS5TransportAndFallback(t *testing.T) {
	t.Run("routes_through_live_socks5_proxy", func(t *testing.T) {
		ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v1.8.0",
				"draft":      false,
				"prerelease": false,
			})
		}))

		var socksConnects atomic.Int32
		socksAddr := startLoopbackSOCKS5Proxy(t, func(target string) {
			socksConnects.Add(1)
		})

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			SOCKSAddr:      socksAddr,
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})

		res, err := u.Check(context.Background(), "", false)
		if err != nil {
			t.Fatalf("Check via SOCKS5: %v", err)
		}
		if !res.UpdateAvailable || res.LatestVersion != "v1.8.0" {
			t.Fatalf("unexpected CheckResult: %+v", res)
		}
		if socksConnects.Load() == 0 {
			t.Fatal("expected HTTP request to route through SOCKS5 proxy, got 0 CONNECTs")
		}
	})

	t.Run("fails_closed_by_default_when_socks5_unreachable_and_allows_explicit_fallback", func(t *testing.T) {
		// Reserve and close a loopback port so dialing SOCKSAddr fails immediately.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedSOCKS := ln.Addr().String()
		_ = ln.Close()

		var directHits atomic.Int32
		ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			directHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v1.8.1",
				"draft":      false,
				"prerelease": false,
			})
		}))

		// Default AllowDirectFallback=false must NOT leak traffic over direct network.
		uStrict := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			SOCKSAddr:      closedSOCKS,
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := uStrict.Check(context.Background(), "", false); err == nil {
			t.Fatal("expected Check with unreachable SOCKSAddr and AllowDirectFallback=false to fail closed")
		}
		if directHits.Load() != 0 {
			t.Fatalf("expected 0 direct requests when AllowDirectFallback=false, got %d", directHits.Load())
		}

		// Explicit AllowDirectFallback=true permits fallback to direct transport.
		uFallback := New(Options{
			Role:                RoleClient,
			CurrentVersion:      "v1.0.0",
			CachePath:           filepath.Join(t.TempDir(), "update-check-fallback.json"),
			SOCKSAddr:           closedSOCKS,
			AllowDirectFallback: true,
			apiBaseURL:          ts.URL,
			webBaseURL:          ts.URL,
			tlsConfig:           tlsCfg,
			allowedHosts:        []string{"127.0.0.1"},
		})
		res, err := uFallback.Check(context.Background(), "", false)
		if err != nil {
			t.Fatalf("Check with AllowDirectFallback=true: %v", err)
		}
		if !res.UpdateAvailable || res.LatestVersion != "v1.8.1" {
			t.Fatalf("unexpected CheckResult: %+v", res)
		}
	})
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func writeUnixScriptIfNoGo(t *testing.T, outPath, script string) ([]byte, bool) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return nil, false
	}
	if _, err := exec.LookPath("go"); err == nil {
		return nil, false
	}
	if err := os.WriteFile(outPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return []byte(script), true
}

func compileTestVersionBinary(t *testing.T, outPath, versionLine string, exitCode int) []byte {
	t.Helper()
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  printf '%%s\\n' %s\n  exit %d\nfi\n", shellSingleQuote(versionLine), exitCode)
	if data, ok := writeUnixScriptIfNoGo(t, outPath, script); ok {
		return data
	}
	srcDir := t.TempDir()
	src := fmt.Sprintf(`package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	v := flag.Bool("version", false, "version")
	flag.Parse()
	if *v {
		fmt.Println(%q)
		os.Exit(%d)
	}
}
`, versionLine, exitCode)
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, srcFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build test binary: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestUpdateVerificationAndSwap(t *testing.T) {
	testutil.InstallTestCLI(t)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	assetName := fmt.Sprintf("rdp-broker-client-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)

	// Build two real compiled -version binaries once for this test.
	binDir := t.TempDir()
	oldBinBytes := compileTestVersionBinary(t, filepath.Join(binDir, "old"+ext), "rdp-broker-client v1.0.0 (commit old, built 2026-12-01)", 0)
	newBinBytes := compileTestVersionBinary(t, filepath.Join(binDir, "new"+ext), "rdp-broker-client v2.0.0 (commit new, built 2026-12-02)", 0)
	badExitBinBytes := compileTestVersionBinary(t, filepath.Join(binDir, "badexit"+ext), "rdp-broker-client v2.0.0 (commit bad, built 2026-12-02)", 2)

	t.Run("provenance_failure_prevents_binary_download", func(t *testing.T) {
		manifest := sha256Hex(newBinBytes) + "  " + assetName + "\n"
		for _, tc := range []struct {
			name string
			want string
		}{
			{"unlisted", "missing asset SHA256SUMS.txt.sigstore.json"},
			{"unsafe_url", "unsafe SHA256SUMS.txt.sigstore.json URL"},
			{"empty", "is empty"},
			{"oversized", "exceeds size limit"},
			{"invalid", "could not verify"},
			{"changed_manifest", "could not verify"},
			{"wrong_tag", "could not verify"},
			{"no_cli", "install GitHub CLI"},
			{"fallback_unsigned", "returned HTTP 404"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				target := filepath.Join(dir, "rdp-broker-client"+ext)
				writeTestTargetBinary(t, target, oldBinBytes)
				t.Setenv("TEST_GH_MANIFEST", manifest)
				if tc.name == "no_cli" {
					t.Setenv("PATH", t.TempDir())
				}
				var binaryDownloads atomic.Int32
				ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch filepath.Base(r.URL.Path) {
					case "latest":
						if tc.name == "fallback_unsigned" {
							if strings.HasPrefix(r.URL.Path, "/repos/") {
								w.WriteHeader(http.StatusTooManyRequests)
							} else {
								http.Redirect(w, r, "/bubbleofmoon/rdp-broker/releases/tag/v2.0.0", http.StatusFound)
							}
							return
						}
						tag := "v2.0.0"
						if tc.name == "wrong_tag" {
							tag = "v2.0.1"
						}
						base := "https://" + r.Host + "/download/"
						assets := []map[string]string{
							{"name": manifestName, "browser_download_url": base + manifestName},
							{"name": assetName, "browser_download_url": base + assetName},
						}
						if tc.name != "unlisted" {
							bundleURL := base + bundleName
							if tc.name == "unsafe_url" {
								bundleURL = "http://example.invalid/" + bundleName
							}
							assets = append(assets, map[string]string{"name": bundleName, "browser_download_url": bundleURL})
						}
						_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "assets": assets})
					case manifestName:
						io.WriteString(w, manifest)
						if tc.name == "changed_manifest" {
							io.WriteString(w, "# changed\n")
						}
					case bundleName:
						switch tc.name {
						case "empty":
							return
						case "oversized":
							io.WriteString(w, strings.Repeat("x", int(maxChecksumFileBytes)+1))
						case "invalid":
							io.WriteString(w, "invalid-bundle")
						case "fallback_unsigned":
							http.NotFound(w, r)
						default:
							testutil.ServeTestBundle(w, r)
						}
					case assetName:
						binaryDownloads.Add(1)
						w.Write(newBinBytes)
					default:
						http.NotFound(w, r)
					}
				}))
				u := New(Options{
					Role: RoleClient, CurrentVersion: "v1.0.0", TargetPath: target,
					CachePath: filepath.Join(t.TempDir(), "cache.json"), apiBaseURL: ts.URL,
					webBaseURL: ts.URL, tlsConfig: tlsCfg, allowedHosts: []string{"127.0.0.1"},
				})
				res, err := u.Update(context.Background(), "", "")
				if err == nil || !strings.Contains(err.Error(), tc.want) || res.Updated {
					t.Fatalf("Update = (%+v, %v), want error containing %q", res, err, tc.want)
				}
				if binaryDownloads.Load() != 0 {
					t.Fatal("requested the binary before verifying release provenance")
				}
				if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, oldBinBytes) {
					t.Fatalf("installed binary changed (read error %v)", err)
				}
				if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
					t.Fatalf("expected only the original target, got %v, %v", entries, err)
				}
			})
		}
	})

	t.Run("checksum_mismatch_aborts_without_touching_target", func(t *testing.T) {
		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "rdp-broker-client"+ext)
		writeTestTargetBinary(t, targetPath, oldBinBytes)

		mux := http.NewServeMux()
		var baseURL string
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.0",
				"assets": []map[string]any{
					{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
					{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
					{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
				},
			})
		})
		mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
		mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", strings.Repeat("0", 64), assetName)
		})
		mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(newBinBytes)
		})
		ts, tlsCfg := newMockTLSServer(t, mux)
		baseURL = ts.URL

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		_, err := u.Update(context.Background(), "", "")
		if !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("Update err = %v, want ErrChecksumMismatch", err)
		}

		got, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatal(err)
		}
		if sha256Hex(got) != sha256Hex(oldBinBytes) {
			t.Fatal("target binary was modified despite checksum mismatch")
		}
		entries, _ := os.ReadDir(targetDir)
		if len(entries) != 1 {
			t.Fatalf("leftover temp files in targetDir: %v", entries)
		}
	})

	t.Run("sanity_check_failure_aborts_without_touching_target", func(t *testing.T) {
		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "rdp-broker-client"+ext)
		writeTestTargetBinary(t, targetPath, oldBinBytes)

		mux := http.NewServeMux()
		var baseURL string
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.0",
				"assets": []map[string]any{
					{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
					{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
					{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
				},
			})
		})
		mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
		mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", sha256Hex(badExitBinBytes), assetName)
		})
		mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(badExitBinBytes)
		})
		ts, tlsCfg := newMockTLSServer(t, mux)
		baseURL = ts.URL

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		_, err := u.Update(context.Background(), "", "")
		if !errors.Is(err, ErrSanityCheckFailed) {
			t.Fatalf("Update err = %v, want ErrSanityCheckFailed", err)
		}
		got, _ := os.ReadFile(targetPath)
		if sha256Hex(got) != sha256Hex(oldBinBytes) {
			t.Fatal("target binary was modified despite sanity check failure")
		}
	})

	t.Run("read_only_target_dir_reports_clear_permission_error", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX directory chmod 0555 does not deny writes on Windows NTFS")
		}
		roDir := filepath.Join(t.TempDir(), "ro")
		if err := os.MkdirAll(roDir, 0o755); err != nil {
			t.Fatal(err)
		}
		targetPath := filepath.Join(roDir, "rdp-broker-client"+ext)
		if err := os.WriteFile(targetPath, oldBinBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

		ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v2.0.0"})
		}))

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		_, err := u.Update(context.Background(), "", "")
		if err == nil || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Update err = %v, want wrapped os.ErrPermission", err)
		}
	})

	t.Run("successful_verified_swap_via_socks5_and_cleanup_old", func(t *testing.T) {
		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "rdp-broker-client"+ext)
		writeTestTargetBinary(t, targetPath, oldBinBytes)

		mux := http.NewServeMux()
		var baseURL string
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.0",
				"assets": []map[string]any{
					{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
					{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
					{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
				},
			})
		})
		mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
		mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", sha256Hex(newBinBytes), assetName)
		})
		mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(newBinBytes)
		})
		ts, tlsCfg := newMockTLSServer(t, mux)
		baseURL = ts.URL

		var socksHits atomic.Int32
		socksAddr := startLoopbackSOCKS5Proxy(t, func(target string) {
			socksHits.Add(1)
		})

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			SOCKSAddr:      socksAddr,
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})

		t.Setenv("NO_PROXY", "*")
		t.Setenv("TEST_GH_EXPECT_PROXY", "socks5h://"+socksAddr)
		res, err := u.Update(context.Background(), "", "")
		if err != nil {
			t.Fatalf("Update: %v", err)
		}
		sameTarget := res.TargetPath == targetPath
		if !sameTarget {
			if rGot, err1 := filepath.EvalSymlinks(res.TargetPath); err1 == nil {
				if rWant, err2 := filepath.EvalSymlinks(targetPath); err2 == nil && rGot == rWant {
					sameTarget = true
				}
			}
		}
		if !res.Updated || res.LatestVersion != "v2.0.0" || !sameTarget {
			t.Fatalf("unexpected UpdateResult: %+v", res)
		}
		if socksHits.Load() == 0 {
			t.Fatal("expected download to route through SOCKS5 proxy")
		}

		// Execute swapped binary -version to verify real on-disk replacement.
		out, err := exec.Command(targetPath, "-version").CombinedOutput()
		if err != nil {
			t.Fatalf("exec swapped binary -version: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "rdp-broker-client v2.0.0") {
			t.Fatalf("swapped binary -version = %q, want v2.0.0", string(out))
		}

		if runtime.GOOS == "windows" {
			wantPrefix := fmt.Sprintf("%s.%d.", res.TargetPath, os.Getpid())
			if !strings.HasPrefix(res.BackupPath, wantPrefix) || !strings.HasSuffix(res.BackupPath, ".old") {
				t.Fatalf("BackupPath = %q, want %s*.old", res.BackupPath, wantPrefix)
			}
			if _, err := os.Stat(res.BackupPath); err != nil {
				t.Fatalf("expected %s on Windows swap: %v", res.BackupPath, err)
			}
			CleanupOldBinary(targetPath)
			if _, err := os.Stat(res.BackupPath); !os.IsNotExist(err) {
				t.Fatalf("CleanupOldBinary did not remove %s", res.BackupPath)
			}
		} else {
			info, err := os.Stat(targetPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o755 != 0o755 {
				t.Fatalf("Unix swapped binary mode = %#o, want 0755", info.Mode().Perm())
			}
		}
	})

	t.Run("cleanup_old_binary_removes_stale_old_files", func(t *testing.T) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "rdp-broker-server.exe")
		oldLegacy := exe + ".old"
		oldPID := exe + ".1234.old"
		oldAttempt := exe + ".1234.999.old"
		unrelated := filepath.Join(dir, "other.exe.old")
		if err := os.WriteFile(exe, []byte("new"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{oldLegacy, oldPID, oldAttempt, unrelated} {
			if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if runtime.GOOS == "windows" {
			CleanupOldBinary(exe)
		} else {
			cleanupOldBinaryForOS(exe, "windows")
		}
		for _, p := range []string{oldLegacy, oldPID, oldAttempt} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("expected %s to be swept", p)
			}
		}
		if _, err := os.Stat(exe); err != nil {
			t.Fatalf("expected %s to remain intact: %v", exe, err)
		}
		if _, err := os.Stat(unrelated); err != nil {
			t.Fatalf("expected unrelated %s to remain intact: %v", unrelated, err)
		}
	})

	t.Run("update_via_429_fallback_and_already_up_to_date", func(t *testing.T) {
		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "rdp-broker-client"+ext)
		writeTestTargetBinary(t, targetPath, oldBinBytes)

		mux := http.NewServeMux()
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		})
		mux.HandleFunc("/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/bubbleofmoon/rdp-broker/releases/tag/v2.0.0")
			w.WriteHeader(http.StatusFound)
		})
		mux.HandleFunc("/bubbleofmoon/rdp-broker/releases/download/v2.0.0/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
		mux.HandleFunc("/bubbleofmoon/rdp-broker/releases/download/v2.0.0/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", sha256Hex(newBinBytes), assetName)
		})
		mux.HandleFunc("/bubbleofmoon/rdp-broker/releases/download/v2.0.0/"+assetName, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/cdn/"+assetName, http.StatusFound)
		})
		mux.HandleFunc("/cdn/"+assetName, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(newBinBytes)
		})
		ts, tlsCfg := newMockTLSServer(t, mux)

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})

		res, err := u.Update(context.Background(), "", "")
		if err != nil {
			t.Fatalf("Update via fallback: %v", err)
		}
		if !res.Updated || !res.UsedFallback || res.LatestVersion != "v2.0.0" {
			t.Fatalf("unexpected UpdateResult: %+v", res)
		}

		// Re-run as v2.0.0 -> already up to date.
		u2 := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v2.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		res2, err := u2.Update(context.Background(), "", "")
		if err != nil {
			t.Fatalf("Update up-to-date: %v", err)
		}
		if res2.Updated || res2.LatestVersion != "v2.0.0" {
			t.Fatalf("expected Updated=false when already at latest, got %+v", res2)
		}
	})

	t.Run("swaps_while_target_binary_is_running", func(t *testing.T) {
		holdSrcDir := t.TempDir()
		holdSrc := `package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	v := flag.Bool("version", false, "version")
	flag.Parse()
	if *v {
		fmt.Println("rdp-broker-client v1.0.0 (commit hold, built 2026-12-01)")
		return
	}
	fmt.Println("READY")
	_, _ = io.ReadAll(os.Stdin)
}
`
		holdMain := filepath.Join(holdSrcDir, "main.go")
		if err := os.WriteFile(holdMain, []byte(holdSrc), 0o600); err != nil {
			t.Fatal(err)
		}
		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "rdp-broker-client"+ext)
		holdScript := "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  printf '%s\\n' 'rdp-broker-client v1.0.0 (commit hold, built 2026-12-01)'\n  exit 0\nfi\nprintf '%s\\n' 'READY'\ncat >/dev/null\n"
		if _, ok := writeUnixScriptIfNoGo(t, targetPath, holdScript); !ok {
			if out, err := exec.Command("go", "build", "-o", targetPath, holdMain).CombinedOutput(); err != nil {
				t.Fatalf("build hold binary: %v\n%s", err, out)
			}
		}
		if runtime.GOOS == "windows" {
			if err := securefile.EnsureOwnerOnlyFile(targetPath); err != nil {
				t.Fatal(err)
			}
		}

		cmd := exec.Command(targetPath)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start running binary: %v", err)
		}
		defer func() {
			_ = stdin.Close()
			_ = cmd.Wait()
		}()
		readyBuf := make([]byte, 5)
		if _, err := io.ReadFull(stdout, readyBuf); err != nil {
			t.Fatalf("wait for running binary READY: %v", err)
		}

		mux := http.NewServeMux()
		var baseURL string
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.0",
				"assets": []map[string]any{
					{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
					{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
					{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
				},
			})
		})
		mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
		mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s  %s\n", sha256Hex(newBinBytes), assetName)
		})
		mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(newBinBytes)
		})
		ts, tlsCfg := newMockTLSServer(t, mux)
		baseURL = ts.URL

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		res, err := u.Update(context.Background(), "", "")
		if err != nil {
			t.Fatalf("Update while target running: %v", err)
		}
		if !res.Updated {
			t.Fatalf("expected Updated=true, got %+v", res)
		}

		// Close stdin so old process exits, then sweep .old.
		_ = stdin.Close()
		_ = cmd.Wait()
		CleanupOldBinary(targetPath)
		if runtime.GOOS == "windows" {
			if res.BackupPath == "" {
				t.Fatal("expected non-empty BackupPath on Windows")
			}
			if _, err := os.Stat(res.BackupPath); !os.IsNotExist(err) {
				t.Fatalf("expected %s to be swept after process exit", res.BackupPath)
			}
		}
		out, err := exec.Command(targetPath, "-version").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "v2.0.0") {
			t.Fatalf("new binary -version = %q (err=%v)", out, err)
		}
	})
}

func TestVerifyBinaryVersion(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		output    string
		wantBin   string
		wantVer   string
		wantError bool
	}{
		{
			name:    "canonical_single_line",
			output:  "rdp-broker-client v1.2.3 (commit abc123, built 2026-12-02T00:00:00Z)\n",
			wantBin: "rdp-broker-client",
			wantVer: "v1.2.3",
		},
		{
			name:      "rejects_prefix_substring_v1_2_30",
			output:    "rdp-broker-client v1.2.30 (commit abc123, built 2026-12-02)\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_version_buried_in_unrelated_text",
			output:    "prefix rdp-broker-client v1.2.3\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_non_canonical_version_without_v",
			output:    "rdp-broker-client 1.2.3 (commit abc123)\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_multiline_output",
			output:    "rdp-broker-client v1.2.3\nextra output\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_empty_output",
			output:    "   \n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_wrong_binary_role",
			output:    "rdp-broker-server v1.2.3 (commit abc123, built 2026-12-02)\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_missing_commit_built_suffix",
			output:    "rdp-broker-client v1.2.3\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_missing_built_field",
			output:    "rdp-broker-client v1.2.3 (commit abc123)\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_trailing_malformed_suffix",
			output:    "rdp-broker-client v1.2.3 (commit abc123, built 2026-12-02) extra\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_empty_commit_field",
			output:    "rdp-broker-client v1.2.3 (commit , built 2026-12-02)\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_leading_tab_and_extra_blank_lines",
			output:    "\trdp-broker-client v1.2.3 (commit abc123, built 2026-12-02)\n\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
		{
			name:      "rejects_leading_space",
			output:    " rdp-broker-client v1.2.3 (commit abc123, built 2026-12-02)\n",
			wantBin:   "rdp-broker-client",
			wantVer:   "v1.2.3",
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyBinaryVersion(tc.output, tc.wantBin, tc.wantVer)
			if tc.wantError {
				if !errors.Is(err, ErrSanityCheckFailed) {
					t.Fatalf("verifyBinaryVersion(%q) = %v, want ErrSanityCheckFailed", tc.output, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("verifyBinaryVersion(%q) = %v, want nil", tc.output, err)
			}
		})
	}
}

func TestUpdatePerTargetLockAndWindowsSwapRecovery(t *testing.T) {
	t.Run("per_target_lock_contention_fails_fast", func(t *testing.T) {
		targetDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "rdp-broker-client.exe")
		if err := os.WriteFile(targetPath, []byte("original"), 0o755); err != nil {
			t.Fatal(err)
		}
		lock, err := securefile.AcquireFileLock(targetPath + ".update.lock")
		if err != nil {
			t.Fatalf("AcquireFileLock: %v", err)
		}
		defer func() { _ = lock.Release() }()

		ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v2.0.0",
			})
		}))

		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		_, err = u.Update(context.Background(), "", "")
		if !errors.Is(err, ErrUpdateInProgress) || !errors.Is(err, securefile.ErrLockContention) {
			t.Fatalf("Update err = %v, want ErrUpdateInProgress + securefile.ErrLockContention", err)
		}
		got, _ := os.ReadFile(targetPath)
		if string(got) != "original" {
			t.Fatalf("target binary modified despite lock contention: %q", got)
		}
	})

	t.Run("windows_swap_restores_backup_when_second_rename_fails", func(t *testing.T) {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "rdp-broker-client.exe")
		tmpPath := filepath.Join(dir, "staged.exe")
		if err := os.WriteFile(targetPath, []byte("v1-binary"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tmpPath, []byte("v2-binary"), 0o755); err != nil {
			t.Fatal(err)
		}

		installErr := errors.New("simulated access denied on staged rename")
		renameFn := func(oldPath, newPath string) error {
			if oldPath == tmpPath && newPath == targetPath {
				return installErr
			}
			return os.Rename(oldPath, newPath)
		}

		_, err := swapBinaryWithRename(tmpPath, targetPath, true, renameFn)
		if err == nil || !errors.Is(err, installErr) {
			t.Fatalf("swapBinaryWithRename err = %v, want wrapped installErr", err)
		}
		if !strings.Contains(err.Error(), "restored") {
			t.Fatalf("expected error to mention restored backup, got: %v", err)
		}
		got, rerr := os.ReadFile(targetPath)
		if rerr != nil || string(got) != "v1-binary" {
			t.Fatalf("expected targetPath restored to v1-binary, got %q (err=%v)", got, rerr)
		}
	})

	t.Run("windows_swap_reports_both_failures_and_backup_path_when_restore_fails", func(t *testing.T) {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "rdp-broker-client.exe")
		tmpPath := filepath.Join(dir, "staged.exe")
		if err := os.WriteFile(targetPath, []byte("v1-binary"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tmpPath, []byte("v2-binary"), 0o755); err != nil {
			t.Fatal(err)
		}

		installErr := errors.New("simulated install failure")
		restoreErr := errors.New("simulated restore failure")
		var capturedBackup string
		renameFn := func(oldPath, newPath string) error {
			if oldPath == targetPath {
				capturedBackup = newPath
				return os.Rename(oldPath, newPath)
			}
			if oldPath == tmpPath && newPath == targetPath {
				return installErr
			}
			if oldPath == capturedBackup && newPath == targetPath {
				return restoreErr
			}
			return os.Rename(oldPath, newPath)
		}

		_, err := swapBinaryWithRename(tmpPath, targetPath, true, renameFn)
		if err == nil {
			t.Fatal("expected error when both install and restore fail")
		}
		msg := err.Error()
		if !errors.Is(err, installErr) || !strings.Contains(msg, installErr.Error()) {
			t.Fatalf("error missing install failure %q: %v", installErr, err)
		}
		if !strings.Contains(msg, restoreErr.Error()) {
			t.Fatalf("error missing restore failure %q: %v", restoreErr, err)
		}
		if capturedBackup == "" || !strings.Contains(msg, capturedBackup) {
			t.Fatalf("error missing exact backupPath %q: %v", capturedBackup, err)
		}
		got, rerr := os.ReadFile(capturedBackup)
		if rerr != nil || string(got) != "v1-binary" {
			t.Fatalf("expected backup file %s intact with v1-binary, got %q (err=%v)", capturedBackup, got, rerr)
		}
	})
}

func TestTransportFuncEnforcesProductionAllowlist(t *testing.T) {
	t.Run("routes_production_github_urls_and_enforces_redirect_allowlist", func(t *testing.T) {
		var redirectEvil atomic.Bool
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			if redirectEvil.Load() {
				http.Redirect(w, r, "https://evil.example.com/release.json", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":   "v2.4.0",
				"draft":      false,
				"prerelease": false,
				"html_url":   "https://github.com/bubbleofmoon/rdp-broker/releases/tag/v2.4.0",
			})
		})
		ts, tlsCfg := newMockTLSServer(t, mux)
		tlsCfg.ServerName = "127.0.0.1"
		mockAddr := strings.TrimPrefix(ts.URL, "https://")

		var gotSOCKS []string
		var dialedHosts []string
		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      filepath.Join(t.TempDir(), "update-check.json"),
			TransportFunc: func(socksAddr string) http.RoundTripper {
				gotSOCKS = append(gotSOCKS, socksAddr)
				return &http.Transport{
					TLSClientConfig: tlsCfg,
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						dialedHosts = append(dialedHosts, addr)
						return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, mockAddr)
					},
				}
			},
		})

		res, err := u.Check(context.Background(), "127.0.0.1:1080", true)
		if err != nil {
			t.Fatalf("Check via TransportFunc: %v", err)
		}
		if !res.UpdateAvailable || res.LatestVersion != "v2.4.0" {
			t.Fatalf("unexpected CheckResult: %+v", res)
		}
		if len(gotSOCKS) != 1 || gotSOCKS[0] != "127.0.0.1:1080" {
			t.Fatalf("TransportFunc socksAddr calls = %v, want [127.0.0.1:1080]", gotSOCKS)
		}
		if len(dialedHosts) == 0 || dialedHosts[0] != "api.github.com:443" {
			t.Fatalf("expected dial to api.github.com:443, got %v", dialedHosts)
		}

		// Even with custom TransportFunc, redirects to non-GitHub hosts must be blocked.
		redirectEvil.Store(true)
		if _, err := u.Check(context.Background(), "", true); err == nil {
			t.Fatal("expected redirect to evil.example.com to be rejected")
		}
	})
}

func TestUpdateVersionBindingAndNoDowngradeUnderLock(t *testing.T) {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	assetName := fmt.Sprintf("rdp-broker-client-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	binDir := t.TempDir()
	installedNewerBytes := compileTestVersionBinary(t, filepath.Join(binDir, "installed-v250"+ext), "rdp-broker-client v2.5.0 (commit newer, built 2026-12-02)", 0)
	releaseV200Bytes := compileTestVersionBinary(t, filepath.Join(binDir, "rel-v200"+ext), "rdp-broker-client v2.0.0 (commit rel, built 2026-12-02)", 0)

	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v2.0.0",
			"assets": []map[string]any{
				{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
				{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
				{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
			},
		})
	})
	mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
	mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", sha256Hex(releaseV200Bytes), assetName)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(releaseV200Bytes)
	})
	ts, tlsCfg := newMockTLSServer(t, mux)
	baseURL = ts.URL

	// 1. Mismatched expectedVersion fails without modifying target.
	targetPath := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
	writeTestTargetBinary(t, targetPath, installedNewerBytes)
	uMismatch := New(Options{
		Role:           RoleClient,
		CurrentVersion: "v1.0.0",
		TargetPath:     targetPath,
		CachePath:      filepath.Join(t.TempDir(), "cache1.json"),
		apiBaseURL:     ts.URL,
		webBaseURL:     ts.URL,
		tlsConfig:      tlsCfg,
		allowedHosts:   []string{"127.0.0.1"},
	})
	if _, err := uMismatch.Update(context.Background(), "", "v1.9.0"); err == nil {
		t.Fatal("expected error when latest release v2.0.0 != confirmed expectedVersion v1.9.0")
	}

	// 2. Stale process (CurrentVersion=v1.0.0) must NOT downgrade target already at v2.5.0 on disk under lock.
	uStale := New(Options{
		Role:           RoleClient,
		CurrentVersion: "v1.0.0",
		TargetPath:     targetPath,
		CachePath:      filepath.Join(t.TempDir(), "cache2.json"),
		apiBaseURL:     ts.URL,
		webBaseURL:     ts.URL,
		tlsConfig:      tlsCfg,
		allowedHosts:   []string{"127.0.0.1"},
	})
	res, err := uStale.Update(context.Background(), "", "v2.0.0")
	if err != nil {
		t.Fatalf("Update stale process on newer disk target: %v", err)
	}
	if res.Updated {
		t.Fatalf("expected Updated=false to avoid downgrading on-disk v2.5.0 to v2.0.0, got %+v", res)
	}
	got, _ := os.ReadFile(targetPath)
	if sha256Hex(got) != sha256Hex(installedNewerBytes) {
		t.Fatal("on-disk newer v2.5.0 binary was overwritten by stale process")
	}
}

func TestUpdateFailsClosedOnUnreadableInstalledVersion(t *testing.T) {
	testutil.InstallTestCLI(t)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	assetName := fmt.Sprintf("rdp-broker-client-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	binDir := t.TempDir()
	releaseV200Bytes := compileTestVersionBinary(t, filepath.Join(binDir, "rel-v200"+ext), "rdp-broker-client v2.0.0 (commit rel, built 2026-12-02)", 0)

	var downloadHits atomic.Int32
	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v2.0.0",
			"assets": []map[string]any{
				{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
				{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
				{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
			},
		})
	})
	mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
	mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
		downloadHits.Add(1)
		fmt.Fprintf(w, "%s  %s\n", sha256Hex(releaseV200Bytes), assetName)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		downloadHits.Add(1)
		_, _ = w.Write(releaseV200Bytes)
	})
	ts, tlsCfg := newMockTLSServer(t, mux)
	baseURL = ts.URL

	t.Run("corrupt_existing_target_fails_closed_before_download", func(t *testing.T) {
		downloadHits.Store(0)
		targetPath := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
		writeTestTargetBinary(t, targetPath, []byte("not-an-executable-binary"))
		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "cache.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := u.Update(context.Background(), "", "v2.0.0"); err == nil {
			t.Fatal("expected Update to fail closed when existing target -version cannot be probed")
		}
		if downloadHits.Load() != 0 {
			t.Fatalf("downloadHits = %d, want 0 (must fail before downloading)", downloadHits.Load())
		}
		got, _ := os.ReadFile(targetPath)
		if string(got) != "not-an-executable-binary" {
			t.Fatalf("target was modified: %q", string(got))
		}
	})

	t.Run("missing_target_allows_fresh_install", func(t *testing.T) {
		targetPath := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     targetPath,
			CachePath:      filepath.Join(t.TempDir(), "cache.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		res, err := u.Update(context.Background(), "", "v2.0.0")
		if err != nil {
			t.Fatalf("fresh install Update failed: %v", err)
		}
		if !res.Updated {
			t.Fatalf("expected Updated=true on fresh install, got %+v", res)
		}
	})

	t.Run("allow_unknown_installed_version_opt_in", func(t *testing.T) {
		targetPath := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
		writeTestTargetBinary(t, targetPath, []byte("not-an-executable-binary"))
		u := New(Options{
			Role:                         RoleClient,
			CurrentVersion:               "v1.0.0",
			TargetPath:                   targetPath,
			CachePath:                    filepath.Join(t.TempDir(), "cache.json"),
			AllowUnknownInstalledVersion: true,
			apiBaseURL:                   ts.URL,
			webBaseURL:                   ts.URL,
			tlsConfig:                    tlsCfg,
			allowedHosts:                 []string{"127.0.0.1"},
		})
		res, err := u.Update(context.Background(), "", "v2.0.0")
		if err != nil {
			t.Fatalf("Update with AllowUnknownInstalledVersion failed: %v", err)
		}
		if !res.Updated {
			t.Fatalf("expected Updated=true with AllowUnknownInstalledVersion, got %+v", res)
		}
	})
}

func compileTestVersionBinaryWithStderr(t *testing.T, outPath, stdoutLine, stderrNoise string) []byte {
	t.Helper()
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then\n  printf '%%s\\n' %s >&2\n  printf '%%s\\n' %s\n  exit 0\nfi\n", shellSingleQuote(stderrNoise), shellSingleQuote(stdoutLine))
	if data, ok := writeUnixScriptIfNoGo(t, outPath, script); ok {
		return data
	}
	srcDir := t.TempDir()
	src := fmt.Sprintf(`package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	v := flag.Bool("version", false, "version")
	flag.Parse()
	if *v {
		fmt.Fprintln(os.Stderr, %q)
		fmt.Println(%q)
		os.Exit(0)
	}
}
`, stderrNoise, stdoutLine)
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, srcFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build test binary: %v\n%s", err, out)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestUpdateVersionProbesIgnoreStderrDiagnostics(t *testing.T) {
	testutil.InstallTestCLI(t)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	assetName := fmt.Sprintf("rdp-broker-client-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	binDir := t.TempDir()
	installedBytes := compileTestVersionBinaryWithStderr(
		t,
		filepath.Join(binDir, "installed-v100"+ext),
		"rdp-broker-client v1.0.0 (commit old, built 2026-12-01)",
		"diagnostic warning on stderr for installed binary",
	)
	releaseBytes := compileTestVersionBinaryWithStderr(
		t,
		filepath.Join(binDir, "release-v200"+ext),
		"rdp-broker-client v2.0.0 (commit new, built 2026-12-02)",
		"diagnostic warning on stderr for staged binary",
	)

	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v2.0.0",
			"assets": []map[string]any{
				{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
				{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
				{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
			},
		})
	})
	mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
	mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", sha256Hex(releaseBytes), assetName)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(releaseBytes)
	})
	ts, tlsCfg := newMockTLSServer(t, mux)
	baseURL = ts.URL

	targetPath := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
	writeTestTargetBinary(t, targetPath, installedBytes)
	u := New(Options{
		Role:           RoleClient,
		CurrentVersion: "v1.0.0",
		TargetPath:     targetPath,
		CachePath:      filepath.Join(t.TempDir(), "cache.json"),
		apiBaseURL:     ts.URL,
		webBaseURL:     ts.URL,
		tlsConfig:      tlsCfg,
		allowedHosts:   []string{"127.0.0.1"},
	})
	res, err := u.Update(context.Background(), "", "v2.0.0")
	if err != nil {
		t.Fatalf("Update failed when binaries emitted stderr diagnostics: %v", err)
	}
	if !res.Updated || res.LatestVersion != "v2.0.0" {
		t.Fatalf("unexpected Update result: %+v", res)
	}
}

// Observe reads at the client body boundary. Server writes can fill TCP
// buffers even when the downloader rejects the Content-Length immediately.
type assetReadTransport struct {
	*http.Transport
	assetPath string
	read      bytes.Buffer
}

func (tr *assetReadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := tr.Transport.RoundTrip(req)
	if err == nil && req.URL.Path == tr.assetPath {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.TeeReader(resp.Body, &tr.read), resp.Body}
	}
	return resp, err
}

func TestUpdateRejectsOversizedAsset(t *testing.T) {
	testutil.InstallTestCLI(t)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	assetName := fmt.Sprintf("rdp-broker-client-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	oversized := bytes.Repeat([]byte("A"), 256)
	sumHex := sha256Hex(oversized)

	var chunked atomic.Bool
	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v2.0.0",
			"assets": []map[string]any{
				{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
				{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
				{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
			},
		})
	})
	mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
	mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", sumHex, assetName)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		if chunked.Load() {
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write(oversized[:64])
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = w.Write(oversized[64:])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(oversized)))
		_, _ = w.Write(oversized)
	})
	ts, tlsCfg := newMockTLSServer(t, mux)
	baseURL = ts.URL

	for _, tc := range []struct {
		name     string
		chunked  bool
		wantRead int
	}{
		{name: "content_length_exceeds_limit", wantRead: 0},
		{name: "streaming_body_exceeds_limit", chunked: true, wantRead: 65},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunked.Store(tc.chunked)
			tr := &assetReadTransport{Transport: &http.Transport{TLSClientConfig: tlsCfg}, assetPath: "/download/" + assetName}
			targetDir := t.TempDir()
			targetPath := filepath.Join(targetDir, "rdp-broker-client"+ext)
			writeTestTargetBinary(t, targetPath, []byte("original-binary"))
			u := New(Options{
				Role:                         RoleClient,
				CurrentVersion:               "v1.0.0",
				TargetPath:                   targetPath,
				CachePath:                    filepath.Join(t.TempDir(), "cache.json"),
				AllowUnknownInstalledVersion: true,
				apiBaseURL:                   ts.URL,
				webBaseURL:                   ts.URL,
				TransportFunc:                func(string) http.RoundTripper { return tr },
				allowedHosts:                 []string{"127.0.0.1"},
				maxAssetBytes:                64,
			})
			_, err := u.Update(context.Background(), "", "v2.0.0")
			if !errors.Is(err, errAssetTooLarge) {
				t.Fatalf("Update err = %v, want errors.Is(errAssetTooLarge)", err)
			}
			if got := tr.read.Len(); got != tc.wantRead {
				t.Fatalf("asset body bytes read = %d, want %d", got, tc.wantRead)
			}
			got, rerr := os.ReadFile(targetPath)
			if rerr != nil || string(got) != "original-binary" {
				t.Fatalf("target binary mutated on oversized download: data=%q err=%v", got, rerr)
			}
		})
	}
}

func TestValidateURLRejectsNilWithoutPanic(t *testing.T) {
	u := New(Options{Role: RoleClient, CurrentVersion: "v1.0.0"})
	err := u.validateURL(nil)
	if err == nil {
		t.Fatal("validateURL(nil) = nil, want error")
	}
}

func TestCleanupOldBinaryResolvesSymlink(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	linkDir := filepath.Join(root, "link")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realDir, "rdp-broker-client.exe")
	oldBackup := target + ".old"
	if err := os.WriteFile(target, []byte("current"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldBackup, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(linkDir, "rdp-broker-client.exe")
	if err := os.Symlink(target, symlinkPath); err != nil {
		if errors.Is(err, os.ErrPermission) || runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatalf("os.Symlink: %v", err)
	}

	cleanupOldBinaryForOS(symlinkPath, "windows")
	if _, err := os.Stat(oldBackup); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected resolved backup %q to be removed, stat err = %v", oldBackup, err)
	}
}

func TestCleanupOldBinarySkipsWhenUpdateLockHeld(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "rdp-broker-client.exe")
	oldLegacy := target + ".old"
	oldPID := target + ".123.old"
	if err := os.WriteFile(target, []byte("current"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{oldLegacy, oldPID} {
		if err := os.WriteFile(p, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	lock, err := securefile.AcquireFileLock(target + ".update.lock")
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	released := false
	defer func() {
		if !released {
			_ = lock.Release()
		}
	}()

	cleanupOldBinaryForOS(target, "windows")
	for _, p := range []string{oldLegacy, oldPID} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %q to remain intact while update lock held: %v", p, err)
		}
	}

	if err := lock.Release(); err != nil {
		t.Fatalf("lock.Release: %v", err)
	}
	released = true

	cleanupOldBinaryForOS(target, "windows")
	for _, p := range []string{oldLegacy, oldPID} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %q to be removed after lock release, stat err = %v", p, err)
		}
	}
}

func TestUpdaterCachePersistenceAndSymlinkRejection(t *testing.T) {
	var versionTag atomic.Value
	versionTag.Store("v1.5.0")

	ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := versionTag.Load().(string)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", fmt.Sprintf(`"etag-%s"`, tag))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name":   tag,
			"draft":      false,
			"prerelease": false,
			"html_url":   "https://github.com/bubbleofmoon/rdp-broker/releases/tag/" + tag,
		})
	}))

	cacheDir := filepath.Join(t.TempDir(), "cache-root", "rdp-broker")
	cachePath := filepath.Join(cacheDir, "update-check.json")
	u := New(Options{
		Role:           RoleClient,
		CurrentVersion: "v1.0.0",
		CachePath:      cachePath,
		apiBaseURL:     ts.URL,
		webBaseURL:     ts.URL,
		tlsConfig:      tlsCfg,
		allowedHosts:   []string{"127.0.0.1"},
	})

	res1, err := u.Check(context.Background(), "", false)
	if err != nil {
		t.Fatalf("first Check: %v", err)
	}
	if res1.LatestVersion != "v1.5.0" {
		t.Fatalf("first LatestVersion = %q, want v1.5.0", res1.LatestVersion)
	}
	assertOwnerOnlyCacheFile(t, cachePath)
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(cacheDir)
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("cache dir mode = %#o, want 0700", dirInfo.Mode().Perm())
		}
	}

	// Force a second write to overwrite existing cache file atomically.
	versionTag.Store("v1.6.0")
	res2, err := u.Check(context.Background(), "", true)
	if err != nil {
		t.Fatalf("second Check: %v", err)
	}
	if res2.LatestVersion != "v1.6.0" {
		t.Fatalf("second LatestVersion = %q, want v1.6.0", res2.LatestVersion)
	}
	assertOwnerOnlyCacheFile(t, cachePath)

	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	var entry cacheEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.LatestVersion != "v1.6.0" {
		t.Fatalf("replaced cache LatestVersion = %q, want v1.6.0", entry.LatestVersion)
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "update-check.json" {
		t.Fatalf("unexpected files in cacheDir after replacement: %v", entries)
	}

	// Symlink target at CachePath must not be followed or overwrite victim.
	symDir := t.TempDir()
	victim := filepath.Join(symDir, "victim.json")
	if err := os.WriteFile(victim, []byte("keep-victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	symCache := filepath.Join(symDir, "sym-cache.json")
	if err := os.Symlink(victim, symCache); err == nil {
		uSym := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      symCache,
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := uSym.Check(context.Background(), "", true); err != nil {
			t.Fatalf("Check with symlink CachePath: %v", err)
		}
		gotVictim, err := os.ReadFile(victim)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotVictim) != "keep-victim" {
			t.Fatalf("victim modified through cache symlink: %q", gotVictim)
		}
	}
	danglingTarget := filepath.Join(symDir, "dangling-target.json")
	danglingSym := filepath.Join(symDir, "dangling-cache.json")
	if err := os.Symlink(danglingTarget, danglingSym); err == nil {
		uDangling := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      danglingSym,
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := uDangling.Check(context.Background(), "", true); err != nil {
			t.Fatalf("Check with dangling symlink CachePath: %v", err)
		}
		if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dangling cache symlink target unexpectedly created: err=%v", err)
		}
	}
}

func TestUpdaterReadCacheRejectsSymlinkOversizedAndInsecureFile(t *testing.T) {
	dir := t.TempDir()

	// 1. Oversized cache file (> 64 KiB) must be rejected by readCache without parsing.
	oversizedPath := filepath.Join(dir, "oversized.json")
	padding := strings.Repeat("a", maxUpdateCacheBytes+1024)
	payload, err := json.Marshal(cacheEntry{
		ETag:          `"` + padding + `"`,
		LatestVersion: "v9.9.9",
		CheckedAt:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(oversizedPath, payload); err != nil {
		t.Fatalf("WriteOwnerOnlyFile(oversized): %v", err)
	}
	if _, ok := readCache(oversizedPath); ok {
		t.Fatalf("readCache(oversized %d bytes) = ok, want false", len(payload))
	}

	// 2. Valid owner-only cache file succeeds, whereas a symlink pointing to it is rejected.
	validPath := filepath.Join(dir, "valid.json")
	wantEntry := cacheEntry{
		ETag:          `"etag-v1.5.0"`,
		LatestVersion: "v1.5.0",
		CheckedAt:     time.Now().UTC().Truncate(time.Second),
	}
	writeCache(validPath, wantEntry)
	gotEntry, ok := readCache(validPath)
	if !ok || gotEntry.LatestVersion != "v1.5.0" {
		t.Fatalf("readCache(valid) = (%+v, %v), want v1.5.0, true", gotEntry, ok)
	}

	symPath := filepath.Join(dir, "sym-cache.json")
	if err := os.Symlink(validPath, symPath); err == nil {
		if _, ok := readCache(symPath); ok {
			t.Fatal("readCache(symlink) = ok, want false")
		}
	}

	// 3. Plain world-readable / inherited-ACL file must be rejected.
	insecurePath := filepath.Join(dir, "insecure.json")
	validBytes, err := json.Marshal(wantEntry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(insecurePath, validBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		// A restrictive umask can make the negative fixture owner-only.
		if err := os.Chmod(insecurePath, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := readCache(insecurePath); ok {
		t.Fatal("readCache(insecure file) = ok, want false")
	}
}

func TestUpdaterRejectsFutureCacheAndMalformedChecksumLines(t *testing.T) {
	t.Parallel()

	ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"tag_name":"v1.2.3","html_url":"https://github.com/bubbleofmoon/rdp-broker/releases/tag/v1.2.3"}`)
	}))
	defer ts.Close()

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "future-cache.json")
	writeCache(cachePath, cacheEntry{
		LatestVersion: "v9.9.9",
		CheckedAt:     time.Now().Add(2 * time.Hour).UTC(),
	})
	u := New(Options{
		Role:           RoleClient,
		CurrentVersion: "v1.0.0",
		CachePath:      cachePath,
		apiBaseURL:     ts.URL,
		webBaseURL:     ts.URL,
		tlsConfig:      tlsCfg,
		allowedHosts:   []string{"127.0.0.1"},
	})
	res, err := u.Check(context.Background(), "", false)
	if err != nil {
		t.Fatalf("Check with future cache: %v", err)
	}
	if res.FromCache || res.LatestVersion != "v1.2.3" {
		t.Fatalf("Check did not reject future cache: got %+v, want FromCache=false LatestVersion=v1.2.3", res)
	}
	if got := u.sanitizeReleaseURL("javascript:alert(1)"); got != "" {
		t.Fatalf("sanitizeReleaseURL(javascript) = %q, want empty", got)
	}
	if _, err := parseSHA256SUMS(strings.NewReader(strings.Repeat("a", 64) + "  bin extra\n")); err == nil {
		t.Fatal("parseSHA256SUMS accepted line with >2 fields, want error")
	}
	duplicate := strings.Repeat("a", 64) + "  bin\n" + strings.Repeat("b", 64) + "  *./bin\n"
	if _, err := parseSHA256SUMS(strings.NewReader(duplicate)); err == nil {
		t.Fatal("accepted duplicate checksum names")
	}
}

func TestUpdaterRejectsNonLoopbackAndInvalidSOCKSAddr(t *testing.T) {
	t.Parallel()

	ts, tlsCfg := newMockTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unexpected request reached mock server", http.StatusInternalServerError)
	}))
	defer ts.Close()

	for _, badSOCKS := range []string{"0.0.0.0:1080", "127.0.0.1:0", "198.51.100.5:1080", "proxy.example:1080", "not-a-host-port", "127.0.0.1:99999"} {
		u := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			CachePath:      filepath.Join(t.TempDir(), "cache.json"),
			SOCKSAddr:      badSOCKS,
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := u.Check(context.Background(), "", true); err == nil {
			t.Fatalf("Check(%q) succeeded, want error rejecting non-loopback/invalid SOCKS", badSOCKS)
		}
		if _, err := u.Check(context.Background(), badSOCKS, true); err == nil {
			t.Fatalf("Check override %q succeeded, want error rejecting non-loopback/invalid SOCKS", badSOCKS)
		}
	}
}

func TestUpdaterRejectsSymlinkAndWorldWritableTargetDir(t *testing.T) {
	t.Parallel()

	binBytes := []byte("fake-binary-payload")
	assetName, err := New(Options{Role: RoleClient}).assetName()
	if err != nil {
		t.Fatal(err)
	}
	sumLine := fmt.Sprintf("%s  %s\n", sha256Hex(binBytes), assetName)
	var hits atomic.Int32
	mux := http.NewServeMux()
	var baseURL string
	mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v2.0.0",
			"assets": []map[string]any{
				{"name": "SHA256SUMS.txt", "browser_download_url": baseURL + "/download/SHA256SUMS.txt"},
				{"name": "SHA256SUMS.txt.sigstore.json", "browser_download_url": baseURL + "/download/SHA256SUMS.txt.sigstore.json"},
				{"name": assetName, "browser_download_url": baseURL + "/download/" + assetName},
			},
		})
	})
	mux.HandleFunc("/download/SHA256SUMS.txt.sigstore.json", testutil.ServeTestBundle)
	mux.HandleFunc("/download/SHA256SUMS.txt", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, sumLine)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(binBytes)
	})
	ts, tlsCfg := newMockTLSServer(t, mux)
	baseURL = ts.URL

	// 1. Symlink parent dir must be rejected before any lock/download/probe.
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(root, "symdir")
	if err := os.Symlink(realDir, symDir); err == nil {
		uSym := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     filepath.Join(symDir, "rdp-broker-client"),
			CachePath:      filepath.Join(root, "cache1.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := uSym.Update(context.Background(), "", ""); err == nil {
			t.Fatal("Update accepted symlinked target directory, want rejection")
		}
	}

	// 2. Symlink TargetPath leaf must be rejected with ErrSymlink before lock/probe.
	realTarget := filepath.Join(realDir, "real-bin")
	if err := os.WriteFile(realTarget, []byte("keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	symTarget := filepath.Join(realDir, "sym-bin")
	if err := os.Symlink(realTarget, symTarget); err == nil {
		uLeaf := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     symTarget,
			CachePath:      filepath.Join(root, "cache2.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := uLeaf.Update(context.Background(), "", ""); !errors.Is(err, securefile.ErrSymlink) {
			t.Fatalf("Update(symlink leaf) err = %v, want ErrSymlink", err)
		}
	}

	// 3. On Unix, world/group-writable targetDir and writable installed target fail closed.
	if runtime.GOOS != "windows" {
		writableDir := filepath.Join(root, "worldwritable")
		if err := os.MkdirAll(writableDir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(writableDir, 0o777); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(writableDir, 0o700) })

		uDir := New(Options{
			Role:           RoleClient,
			CurrentVersion: "v1.0.0",
			TargetPath:     filepath.Join(writableDir, "rdp-broker-client"),
			CachePath:      filepath.Join(root, "cache3.json"),
			apiBaseURL:     ts.URL,
			webBaseURL:     ts.URL,
			tlsConfig:      tlsCfg,
			allowedHosts:   []string{"127.0.0.1"},
		})
		if _, err := uDir.Update(context.Background(), "", ""); err == nil || (!errors.Is(err, securefile.ErrInsecurePermissions) && !strings.Contains(err.Error(), "unsafe permissions")) {
			t.Fatalf("Update(0777 targetDir) err = %v, want unsafe permissions / ErrInsecurePermissions", err)
		}

		safeDir := filepath.Join(root, "safe")
		if err := os.MkdirAll(safeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		wwTarget := filepath.Join(safeDir, "rdp-broker-client")
		if err := os.WriteFile(wwTarget, binBytes, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wwTarget, 0o777); err != nil {
			t.Fatal(err)
		}
		uFile := New(Options{
			Role:                         RoleClient,
			CurrentVersion:               "v1.0.0",
			TargetPath:                   wwTarget,
			AllowUnknownInstalledVersion: true,
			CachePath:                    filepath.Join(root, "cache4.json"),
			apiBaseURL:                   ts.URL,
			webBaseURL:                   ts.URL,
			tlsConfig:                    tlsCfg,
			allowedHosts:                 []string{"127.0.0.1"},
		})
		if _, err := uFile.Update(context.Background(), "", ""); !errors.Is(err, securefile.ErrInsecurePermissions) {
			t.Fatalf("Update(0777 installed target) err = %v, want ErrInsecurePermissions", err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("download endpoints hit %d times on rejected targets, want 0", hits.Load())
	}
}

func TestUpdaterValidateURLRejectsPortAndUserinfo(t *testing.T) {
	t.Parallel()

	u := New(Options{Role: RoleClient, CurrentVersion: "v1.0.0"})
	for _, bad := range []string{
		"https://user:pass@github.com/bubbleofmoon/rdp-broker/releases/latest",
		"https://token@api.github.com/repos/bubbleofmoon/rdp-broker/releases/latest",
		"https://github.com:8443/bubbleofmoon/rdp-broker/releases/latest",
		"https://objects.githubusercontent.com:8080/asset",
	} {
		if err := u.validateURLString(bad); err == nil {
			t.Fatalf("validateURLString(%q) succeeded, want error", bad)
		}
	}
	if err := u.validateURLString("https://github.com:443/bubbleofmoon/rdp-broker/releases/latest"); err != nil {
		t.Fatalf("explicit :443 production URL failed: %v", err)
	}

	// Web fallback redirect checks host, repo prefix, query, and fragment.
	for _, tc := range []struct {
		name     string
		location string
	}{
		{"wrong_host", "https://objects.githubusercontent.com/bubbleofmoon/rdp-broker/releases/tag/v2.0.0"},
		{"wrong_repo", "/otherowner/otherrepo/releases/tag/v2.0.0"},
		{"extra_query", "/bubbleofmoon/rdp-broker/releases/tag/v2.0.0?foo=bar"},
		{"extra_fragment", "/bubbleofmoon/rdp-broker/releases/tag/v2.0.0#top"},
	} {
		t.Run("fallback_"+tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/repos/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			})
			mux.HandleFunc("/bubbleofmoon/rdp-broker/releases/latest", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, tc.location, http.StatusFound)
			})
			ts, tlsCfg := newMockTLSServer(t, mux)
			ut := New(Options{
				Role:           RoleClient,
				CurrentVersion: "v1.0.0",
				CachePath:      filepath.Join(t.TempDir(), "cache.json"),
				apiBaseURL:     ts.URL,
				webBaseURL:     ts.URL,
				tlsConfig:      tlsCfg,
				allowedHosts:   []string{"127.0.0.1"},
			})
			if _, err := ut.Check(context.Background(), "", true); err == nil {
				t.Fatalf("fallback Check accepted %s (%q)", tc.name, tc.location)
			}
		})
	}

	// Semver precedence checks.
	v2 := semver{major: 2, minor: 0, patch: 0}
	v19 := semver{major: 1, minor: 9, patch: 9}
	if !isNewerStable("v2.0.0-rc.1", v2) {
		t.Fatal("v2.0.0-rc.1 should upgrade to v2.0.0")
	}
	if isNewerStable("v2.0.0-rc.1", v19) {
		t.Fatal("v2.0.0-rc.1 must NOT downgrade to v1.9.9")
	}
	if isNewerStable("not-a-version", v2) {
		t.Fatal("unparseable non-dev current version must fail closed (false)")
	}
	if !isNewerStable("dev", v2) {
		t.Fatal("dev build should remain upgradable to v2.0.0")
	}

	// probeTargetVersion must accept prerelease versions just like isNewerStable.
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	preBin := compileTestVersionBinary(t, filepath.Join(t.TempDir(), "pre"+ext), "rdp-broker-client v1.2.0-rc.1 (commit pre, built 2026-12-01)", 0)
	preTarget := filepath.Join(t.TempDir(), "rdp-broker-client"+ext)
	writeTestTargetBinary(t, preTarget, preBin)
	uProbe := New(Options{Role: RoleClient, CurrentVersion: "v1.2.0-rc.1"})
	probed, hasInstalled, err := uProbe.probeTargetVersion(context.Background(), preTarget)
	if err != nil || !hasInstalled || probed != "v1.2.0-rc.1" {
		t.Fatalf("probeTargetVersion(prerelease) = (%q, %v, %v), want (v1.2.0-rc.1, true, nil)", probed, hasInstalled, err)
	}
	if !isNewerStable(probed, semver{major: 1, minor: 2, patch: 0}) {
		t.Fatalf("probed prerelease %q must be considered older than v1.2.0", probed)
	}
}

func TestResolveLoopbackSOCKSAddrPinsLoopback(t *testing.T) {
	t.Parallel()

	pinned, err := resolveLoopbackSOCKSAddr(context.Background(), "localhost:1080")
	if err != nil {
		t.Fatalf("resolveLoopbackSOCKSAddr(localhost:1080): %v", err)
	}
	host, port, err := net.SplitHostPort(pinned)
	if err != nil || port != "1080" {
		t.Fatalf("SplitHostPort(%q) = (%q, %q, %v)", pinned, host, port, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		t.Fatalf("pinned host %q is not a loopback IP", pinned)
	}
}

func TestCleanupOldBinaryPreservesUnrelatedDotOldFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	exe := filepath.Join(dir, "rdp-broker-client.exe")
	if err := os.WriteFile(exe, []byte("bin"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepFiles := []string{
		exe + ".keep.old",
		exe + ".backup.old",
		exe + ".12.34.56.old",
		exe + "..old",
		filepath.Join(dir, "other.exe.old"),
	}
	sweepFiles := []string{
		exe + ".old",
		exe + ".4242.old",
		exe + ".4242.987654.old",
	}
	for _, p := range append(append([]string{}, keepFiles...), sweepFiles...) {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if runtime.GOOS != "windows" {
		// On POSIX CleanupOldBinary must be a no-op and remove nothing.
		CleanupOldBinary(exe)
		for _, p := range sweepFiles {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("POSIX CleanupOldBinary unexpectedly removed %s: %v", p, err)
			}
		}
	}

	cleanupOldBinaryForOS(exe, "windows")
	for _, p := range sweepFiles {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected backup pattern %s to be removed, err=%v", p, err)
		}
	}
	for _, p := range keepFiles {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("unrelated .old file %s was unexpectedly removed: %v", p, err)
		}
	}
}
