package adminapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestAdminClientHTTPAndHTTPSDoJSONAndPostNDJSON(t *testing.T) {
	t.Parallel()

	const tok = "client-test-token-123"
	var sawAuth, sawCT atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/echo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+tok {
			sawAuth.Store(true)
		}
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			sawCT.Store(true)
		}
		var req map[string]string
		if err := DecodeJSONBody(w, r, 4096, &req); err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"got": req["msg"]})
	})
	mux.HandleFunc("/api/v1/conflict", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, http.StatusConflict, "already running")
	})
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_, _ = w.Write([]byte(`{"seq":1}` + "\n\n"))
		_ = rc.Flush()
		_, _ = w.Write([]byte(`{"seq":2}` + "\n"))
		_ = rc.Flush()
	})

	// 1. Plain HTTP server.
	httpSrv := httptest.NewServer(mux)
	defer httpSrv.Close()

	cHTTP, err := NewClient(ClientConfig{
		AdminAddr: httpSrv.URL,
		Token:     tok,
	})
	if err != nil {
		t.Fatalf("NewClient(http): %v", err)
	}
	defer cHTTP.Close()

	var echoResp map[string]string
	if err := cHTTP.DoJSON(context.Background(), http.MethodPost, "/api/v1/echo", map[string]string{"msg": "hi"}, &echoResp); err != nil {
		t.Fatalf("DoJSON(http): %v", err)
	}
	if echoResp["got"] != "hi" || !sawAuth.Load() || !sawCT.Load() {
		t.Fatalf("unexpected echo/headers: resp=%v auth=%v ct=%v", echoResp, sawAuth.Load(), sawCT.Load())
	}

	err = cHTTP.DoJSON(context.Background(), http.MethodPost, "/api/v1/conflict", nil, nil)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict err = %v, want ErrConflict", err)
	}

	var seqs []int
	if err := cHTTP.PostNDJSON(context.Background(), "/api/v1/stream", map[string]string{"x": "1"}, func(line []byte) error {
		var item struct {
			Seq int `json:"seq"`
		}
		if err := json.Unmarshal(line, &item); err != nil {
			return err
		}
		seqs = append(seqs, item.Seq)
		return nil
	}); err != nil {
		t.Fatalf("PostNDJSON: %v", err)
	}
	if len(seqs) != 2 || seqs[0] != 1 || seqs[1] != 2 {
		t.Fatalf("PostNDJSON seqs = %v, want [1 2]", seqs)
	}

	// 2. HTTPS server with explicit TLSConfig.
	tlsSrv := httptest.NewTLSServer(mux)
	defer tlsSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	cTLS, err := NewClient(ClientConfig{
		AdminAddr: strings.TrimPrefix(tlsSrv.URL, "https://"),
		Token:     tok,
		TLSConfig: &tls.Config{RootCAs: pool},
	})
	if err != nil {
		t.Fatalf("NewClient(https): %v", err)
	}
	defer cTLS.Close()

	var tlsResp map[string]string
	if err := cTLS.DoJSON(context.Background(), http.MethodPost, "/api/v1/echo", map[string]string{"msg": "tls-ok"}, &tlsResp); err != nil {
		t.Fatalf("DoJSON(https): %v", err)
	}
	if tlsResp["got"] != "tls-ok" {
		t.Fatalf("tlsResp = %+v, want got=tls-ok", tlsResp)
	}
}

func TestAdminClientReloadStateAndSyncLogsCursor(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), ClientStateFile)
	const tok1 = "tok-boot-1"
	const tok2 = "tok-boot-2"

	logs1 := []obs.LogEntry{
		{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "boot1-msg1"},
		{Seq: 2, Time: time.Now().UTC(), Level: "INFO", Message: "boot1-msg2"},
	}
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok1 {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		q, _ := ParseLogsQuery(r)
		var out []obs.LogEntry
		for _, e := range logs1 {
			if e.Seq > q.SinceSeq {
				out = append(out, e)
			}
		}
		WriteJSON(w, http.StatusOK, out)
	}))
	defer srv1.Close()

	lease1, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srv1.URL, "http://"),
		Token:     tok1,
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease1.Release() }()

	c, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
		LogLimit:         1, // force multi-page pagination
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("initial ReloadState = (%v, %v), want (true, nil)", changed, err)
	}
	store := obs.NewLogStore(obs.LogStoreOptions{LevelString: "info"})
	if err := c.syncLogs(context.Background(), store); err != nil {
		t.Fatalf("SyncLogs #1: %v", err)
	}
	if entries := store.Entries(); len(entries) != 2 || entries[0].Message != "boot1-msg1" || entries[1].Message != "boot1-msg2" {
		t.Fatalf("entries after SyncLogs #1 = %+v", entries)
	}

	// Stop server 1 -> SyncLogs fails and marks Disconnected().
	srv1.Close()
	_ = lease1.Release()
	if err := c.syncLogs(context.Background(), store); err == nil {
		t.Fatal("expected SyncLogs error after srv1 stopped")
	}
	if !c.Disconnected() {
		t.Fatal("expected Disconnected() = true after failed SyncLogs")
	}

	// Start server 2 with new port, new token, and reset sequence numbering.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok2 {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		q, _ := ParseLogsQuery(r)
		if q.SinceSeq > 0 {
			WriteJSON(w, http.StatusOK, []obs.LogEntry{})
			return
		}
		WriteJSON(w, http.StatusOK, []obs.LogEntry{
			{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: fmt.Sprintf("boot2-since-%d", q.SinceSeq)},
		})
	}))
	defer srv2.Close()

	lease2, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srv2.URL, "http://"),
		Token:     tok2,
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	defer func() { _ = lease2.Release() }()

	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState #2 = (%v, %v), want (true, nil)", changed, err)
	}
	if err := c.syncLogs(context.Background(), store); err != nil {
		t.Fatalf("SyncLogs #2: %v", err)
	}
	if c.Disconnected() {
		t.Fatal("expected Disconnected() = false after SyncLogs #2 succeeded")
	}
	entries := store.Entries()
	if len(entries) != 3 || entries[2].Message != "boot2-since-0" {
		t.Fatalf("entries after SyncLogs #2 = %+v", entries)
	}
}

type failRoundTripper struct {
	called *atomic.Bool
}

func (f failRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	if f.called != nil {
		f.called.Store(true)
	}
	return nil, errors.New("unexpected network round-trip")
}

func TestAdminClientRefusesNonLoopbackPlaintextHTTP(t *testing.T) {
	t.Parallel()

	for _, addr := range []string{
		"192.0.2.10:9090",
		"http://192.0.2.10:9090",
		"example.com:9090",
		"http://example.com:9090",
	} {
		var rtCalled atomic.Bool
		c, err := NewClient(ClientConfig{
			AdminAddr:  addr,
			Token:      "secret-bearer-token",
			HTTPClient: &http.Client{Transport: failRoundTripper{called: &rtCalled}},
		})
		if err == nil {
			_ = c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil)
			c.Close()
			t.Fatalf("NewClient(%q) succeeded, want fail-closed error before dialing", addr)
		}
		if rtCalled.Load() {
			t.Fatalf("RoundTrip was invoked for non-loopback HTTP %q", addr)
		}
	}

	// State file pointing at non-loopback HTTP (either explicit "http" or omitted scheme without TLS) must also fail closed before dialing.
	for _, tc := range []struct {
		name   string
		scheme string
	}{
		{name: "empty_scheme", scheme: ""},
		{name: "http_scheme", scheme: "http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), ServerStateFile)
			lease, err := AcquireRuntimeState(statePath, RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   "192.0.2.10:9090",
				AdminScheme: tc.scheme,
				Token:       "secret-bearer-token",
				StartedAt:   time.Now().UTC(),
			})
			if err != nil {
				t.Fatalf("AcquireRuntimeState: %v", err)
			}
			defer func() { _ = lease.Release() }()

			var rtCalled atomic.Bool
			c, err := NewClient(ClientConfig{
				StateFile:        statePath,
				AllowStateReload: true,
				HTTPClient:       &http.Client{Transport: failRoundTripper{called: &rtCalled}},
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer c.Close()

			if _, err := c.reloadState(); err == nil {
				t.Fatalf("ReloadState(%s) succeeded for non-loopback HTTP, want error", tc.name)
			}
			if rtCalled.Load() {
				t.Fatal("RoundTrip was invoked after rejected ReloadState")
			}
		})
	}
}

func TestAdminClientPinnedHTTPSAndRuntimeStateReload(t *testing.T) {
	t.Parallel()

	const tok = "pinned-https-token"
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	defer tlsSrv.Close()

	pin := proto.CertPinFromDER(tlsSrv.Certificate().Raw).String()
	addr := strings.TrimPrefix(tlsSrv.URL, "https://")
	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin,
		Token:       tok,
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() { _ = lease.Release() }()

	c, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState = (%v, %v), want (true, nil)", changed, err)
	}
	var resp map[string]string
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil {
		t.Fatalf("DoJSON over pinned HTTPS failed: %v", err)
	}
	if resp["status"] != "ok" {
		t.Fatalf("resp = %+v, want status=ok", resp)
	}

	// Mismatched CertPin must fail TLS verification.
	badPin := "sha256:" + strings.Repeat("0", 64)
	cBad, err := NewClient(ClientConfig{
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     badPin,
		Token:       tok,
	})
	if err != nil {
		t.Fatalf("NewClient(badPin): %v", err)
	}
	defer cBad.Close()
	if err := cBad.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected DoJSON with mismatched CertPin to fail")
	}
}

func TestServerAdminReloadRejectsPlaintextState(t *testing.T) {
	t.Parallel()
	const token = "test-admin-token"
	var verifiedRequests atomic.Int32
	trusted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		verifiedRequests.Add(1)
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	defer trusted.Close()
	var plainRequests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer plain.Close()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		AdminAddr: trusted.Listener.Addr().String(), AdminScheme: "https",
		CertPin: proto.CertPinFromDER(trusted.Certificate().Raw).String(), Token: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	c, err := NewClient(ClientConfig{StateFile: statePath, AllowStateReload: true, RequireHTTPS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	poll := func() error { return c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil) }
	if err := poll(); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(); err != nil {
		t.Fatal(err)
	}
	replacement, err := AcquireRuntimeState(statePath, RuntimeState{
		AdminAddr: plain.Listener.Addr().String(), AdminScheme: "http", Token: token,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Release()
	if _, err := c.reloadState(); err == nil {
		t.Fatal("accepted plaintext endpoint on protected state reload")
	}
	if err := poll(); err != nil {
		t.Fatalf("cached authenticated connection after rejected reload: %v", err)
	}
	if plainRequests.Load() != 0 || verifiedRequests.Load() != 2 {
		t.Fatalf("request counts: plaintext=%d authenticated=%d", plainRequests.Load(), verifiedRequests.Load())
	}
}

func TestAdminClientRejectsRedirects(t *testing.T) {
	t.Parallel()

	const tok = "redirect-secret-token"
	var sinkHits atomic.Int32
	var sinkAuth atomic.Bool
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinkHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			sinkAuth.Store(true)
		}
		WriteJSON(w, http.StatusOK, map[string]string{"leaked": "yes"})
	}))
	defer sinkSrv.Close()

	// Test both a plaintext non-loopback target (must not dial/leak) and a live HTTP sink.
	for _, target := range []string{"http://192.0.2.10:9090/steal", sinkSrv.URL + "/steal"} {
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusFound)
		}))

		pin := proto.CertPinFromDER(tlsSrv.Certificate().Raw).String()
		addr := strings.TrimPrefix(tlsSrv.URL, "https://")

		// 1. Default internal HTTP & stream clients reject 302 without following.
		c, err := NewClient(ClientConfig{
			AdminAddr:   addr,
			AdminScheme: "https",
			CertPin:     pin,
			Token:       tok,
		})
		if err != nil {
			tlsSrv.Close()
			t.Fatalf("NewClient: %v", err)
		}
		var out map[string]string
		err = c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &out)
		var se *StatusError
		if !errors.As(err, &se) || se.StatusCode != http.StatusFound {
			c.Close()
			tlsSrv.Close()
			t.Fatalf("DoJSON(%s) err = %v, want *StatusError(302)", target, err)
		}
		err = c.PostNDJSON(context.Background(), "/api/v1/speedtest", map[string]any{}, nil)
		if !errors.As(err, &se) || se.StatusCode != http.StatusFound {
			c.Close()
			tlsSrv.Close()
			t.Fatalf("PostNDJSON(%s) err = %v, want *StatusError(302)", target, err)
		}
		c.Close()

		// 2. Caller-supplied HTTPClient with permissive CheckRedirect must still not follow redirects.
		callerAllowAll := func(*http.Request, []*http.Request) error { return nil }
		callerHC := &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig,
			},
			CheckRedirect: callerAllowAll,
		}
		cCustom, err := NewClient(ClientConfig{
			AdminAddr:   addr,
			AdminScheme: "https",
			Token:       tok,
			HTTPClient:  callerHC,
		})
		if err != nil {
			tlsSrv.Close()
			t.Fatalf("NewClient(custom): %v", err)
		}
		err = cCustom.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &out)
		if !errors.As(err, &se) || se.StatusCode != http.StatusFound {
			cCustom.Close()
			tlsSrv.Close()
			t.Fatalf("DoJSON(custom, %s) err = %v, want *StatusError(302)", target, err)
		}
		cCustom.Close()
		tlsSrv.Close()
	}

	if sinkHits.Load() != 0 || sinkAuth.Load() {
		t.Fatalf("redirect target was contacted: hits=%d auth=%v", sinkHits.Load(), sinkAuth.Load())
	}
}

func TestAdminClientReloadStateCertPinProvenance(t *testing.T) {
	t.Parallel()

	const tok1 = "pin-prov-tok-1"
	const tok2 = "pin-prov-tok-2"

	srv1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok1 {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"srv": "one"})
	}))
	defer srv1.Close()
	srv2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok2 {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"srv": "two"})
	}))
	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl2 := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der2, err := x509.CreateCertificate(rand.Reader, tmpl2, tmpl2, &key2.PublicKey, key2)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	srv2.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der2},
			PrivateKey:  key2,
		}},
	}
	srv2.StartTLS()
	defer srv2.Close()

	pin1 := proto.CertPinFromDER(srv1.Certificate().Raw).String()
	pin2 := proto.CertPinFromDER(srv2.Certificate().Raw).String()
	if pin1 == pin2 {
		t.Fatal("expected distinct cert pins for two test servers")
	}
	addr1 := strings.TrimPrefix(srv1.URL, "https://")
	addr2 := strings.TrimPrefix(srv2.URL, "https://")

	// 1. State-discovered pin (ExplicitCertPin: false) must update on ReloadState().
	statePath1 := filepath.Join(t.TempDir(), ServerStateFile)
	lease1, err := AcquireRuntimeState(statePath1, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr1,
		AdminScheme: "https",
		CertPin:     pin1,
		Token:       tok1,
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease1.Release() }()

	cDiscovered, err := NewClient(ClientConfig{
		AdminAddr:        addr1,
		AdminScheme:      "https",
		CertPin:          pin1,
		ExplicitCertPin:  false,
		Token:            tok1,
		StateFile:        statePath1,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient(discovered): %v", err)
	}
	defer cDiscovered.Close()

	var resp map[string]string
	if err := cDiscovered.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil || resp["srv"] != "one" {
		t.Fatalf("initial DoJSON(discovered) = (%+v, %v), want srv=one", resp, err)
	}

	_ = lease1.Release()
	lease1, err = AcquireRuntimeState(statePath1, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr2,
		AdminScheme: "https",
		CertPin:     pin2,
		Token:       tok2,
		StartedAt:   time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	if changed, err := cDiscovered.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState(discovered) = (%v, %v), want (true, nil)", changed, err)
	}
	resp = nil
	if err := cDiscovered.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil || resp["srv"] != "two" {
		t.Fatalf("rotated DoJSON(discovered) = (%+v, %v), want srv=two", resp, err)
	}

	// 2. Explicit pin (ExplicitCertPin: true) must remain pinned across ReloadState().
	statePath2 := filepath.Join(t.TempDir(), ServerStateFile)
	lease2, err := AcquireRuntimeState(statePath2, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr1,
		AdminScheme: "https",
		CertPin:     pin1,
		Token:       tok1,
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState(explicit #1): %v", err)
	}
	defer func() { _ = lease2.Release() }()

	cExplicit, err := NewClient(ClientConfig{
		AdminAddr:        addr1,
		AdminScheme:      "https",
		CertPin:          pin1,
		ExplicitCertPin:  true,
		Token:            tok1,
		StateFile:        statePath2,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient(explicit): %v", err)
	}
	defer cExplicit.Close()

	_ = lease2.Release()
	lease2, err = AcquireRuntimeState(statePath2, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr2,
		AdminScheme: "https",
		CertPin:     pin2,
		Token:       tok2,
		StartedAt:   time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState(explicit #2): %v", err)
	}
	if _, err := cExplicit.reloadState(); err != nil {
		t.Fatalf("ReloadState(explicit): %v", err)
	}
	if err := cExplicit.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected DoJSON(explicit) to reject rotated cert pin after ReloadState")
	}
}

func generateTestLeafCert(t *testing.T, serial int64) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return cert, proto.CertPinFromDER(der).String()
}

func TestAdminClientComposesVerifyPeerCertificateWithCertPin(t *testing.T) {
	t.Parallel()

	const tok = "compose-verify-tok"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "yes"})
	}))
	defer srv.Close()

	pin := proto.CertPinFromDER(srv.Certificate().Raw).String()
	badPin := "sha256:" + strings.Repeat("0", 64)
	addr := strings.TrimPrefix(srv.URL, "https://")

	// 1. Valid pin + caller VerifyPeerCertificate returning nil: both pin check and caller callback run.
	var callerCalled atomic.Bool
	cOK, err := NewClient(ClientConfig{
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin,
		Token:       tok,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				callerCalled.Store(true)
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient(ok): %v", err)
	}
	defer cOK.Close()
	var resp map[string]string
	if err := cOK.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil {
		t.Fatalf("DoJSON(ok): %v", err)
	}
	if !callerCalled.Load() {
		t.Fatal("expected caller VerifyPeerCertificate callback to be invoked")
	}

	// 2. Bad pin + permissive caller VerifyPeerCertificate: CertPin MUST still reject.
	var permissiveCalled atomic.Bool
	cBadPin, err := NewClient(ClientConfig{
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     badPin,
		Token:       tok,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				permissiveCalled.Store(true)
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient(badPin): %v", err)
	}
	defer cBadPin.Close()
	if err := cBadPin.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected bad CertPin to fail even when caller VerifyPeerCertificate returns nil")
	}
	if permissiveCalled.Load() {
		t.Fatal("expected CertPin failure to short-circuit before caller VerifyPeerCertificate")
	}

	// 3. Valid pin + rejecting caller VerifyPeerCertificate: caller error MUST fail handshake.
	cCallerReject, err := NewClient(ClientConfig{
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin,
		Token:       tok,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return errors.New("caller rejected cert")
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient(callerReject): %v", err)
	}
	defer cCallerReject.Close()
	if err := cCallerReject.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected caller VerifyPeerCertificate error to reject TLS handshake")
	}
}

func TestAdminClientReloadStateRebuildsTransportWithBaseTLSConfig(t *testing.T) {
	t.Parallel()

	const tok1 = "base-tls-tok-1"
	const tok2 = "base-tls-tok-2"

	cert1, pin1 := generateTestLeafCert(t, 11)
	cert2, pin2 := generateTestLeafCert(t, 12)

	makeMux := func(wantTok, tag string) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+wantTok {
				WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			WriteJSON(w, http.StatusOK, map[string]string{"srv": tag})
		})
		mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+wantTok {
				WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(`{"srv":"` + tag + `"}` + "\n"))
		})
		return mux
	}

	srv1 := httptest.NewUnstartedServer(makeMux(tok1, "one"))
	srv1.TLS = &tls.Config{Certificates: []tls.Certificate{cert1}}
	srv1.StartTLS()
	defer srv1.Close()

	srv2 := httptest.NewUnstartedServer(makeMux(tok2, "two"))
	srv2.TLS = &tls.Config{Certificates: []tls.Certificate{cert2}}
	srv2.StartTLS()
	defer srv2.Close()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   strings.TrimPrefix(srv1.URL, "https://"),
		AdminScheme: "https",
		CertPin:     pin1,
		Token:       tok1,
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease.Release() }()

	var callbackCalls atomic.Int32
	c, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
		TLSConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				callbackCalls.Add(1)
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState #1 = (%v, %v), want (true, nil)", changed, err)
	}
	var resp map[string]string
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil || resp["srv"] != "one" {
		t.Fatalf("DoJSON #1 = (%+v, %v), want srv=one", resp, err)
	}
	var streamTag string
	if err := c.PostNDJSON(context.Background(), "/api/v1/stream", nil, func(line []byte) error {
		var m map[string]string
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		streamTag = m["srv"]
		return nil
	}); err != nil || streamTag != "one" {
		t.Fatalf("PostNDJSON #1 = (%q, %v), want one", streamTag, err)
	}

	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   strings.TrimPrefix(srv2.URL, "https://"),
		AdminScheme: "https",
		CertPin:     pin2,
		Token:       tok2,
		StartedAt:   time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState #2 = (%v, %v), want (true, nil)", changed, err)
	}

	beforeCalls := callbackCalls.Load()
	resp = nil
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil || resp["srv"] != "two" {
		t.Fatalf("DoJSON #2 = (%+v, %v), want srv=two", resp, err)
	}
	streamTag = ""
	if err := c.PostNDJSON(context.Background(), "/api/v1/stream", nil, func(line []byte) error {
		var m map[string]string
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		streamTag = m["srv"]
		return nil
	}); err != nil || streamTag != "two" {
		t.Fatalf("PostNDJSON #2 = (%q, %v), want two", streamTag, err)
	}
	if callbackCalls.Load() <= beforeCalls {
		t.Fatal("expected baseTLSConfig VerifyPeerCertificate callback to remain active after ReloadState")
	}
}

func TestAdminClientExplicitAddrRefreshesMatchingStatePin(t *testing.T) {
	t.Parallel()

	cert1, pin1 := generateTestLeafCert(t, 21)
	cert2, pin2 := generateTestLeafCert(t, 22)

	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&cert1)
	var activeTok atomic.Value
	activeTok.Store("explicit-tok-1")

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return activeCert.Load(), nil
		},
	})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wantTok := activeTok.Load().(string)
			if r.Header.Get("Authorization") != "Bearer "+wantTok {
				WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			WriteJSON(w, http.StatusOK, map[string]string{"tok": wantTok})
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	addr := rawLn.Addr().String()
	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin1,
		Token:       "explicit-tok-1",
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// Explicit AdminAddr with AllowStateReload=false and non-explicit CertPin.
	c, err := NewClient(ClientConfig{
		AdminAddr:        addr,
		AdminScheme:      "https",
		CertPin:          pin1,
		ExplicitCertPin:  false,
		Token:            "explicit-tok-1",
		ExplicitToken:    false,
		StateFile:        statePath,
		AllowStateReload: false,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	var resp map[string]string
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil || resp["tok"] != "explicit-tok-1" {
		t.Fatalf("initial DoJSON = (%+v, %v), want explicit-tok-1", resp, err)
	}

	// Rotate cert + token on the SAME AdminAddr.
	activeCert.Store(&cert2)
	activeTok.Store("explicit-tok-2")
	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin2,
		Token:       "explicit-tok-2",
		StartedAt:   time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}

	// Before reloadState, raw transport with stale pin1 / old token fails.
	if _, err := c.doJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected pre-reload doJSON with stale pin1 to fail after cert rotation")
	}

	// ReloadState refreshes pin2 and token while keeping AdminAddr fixed.
	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState(same addr) = (%v, %v), want (true, nil)", changed, err)
	}
	resp = nil
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil || resp["tok"] != "explicit-tok-2" {
		t.Fatalf("rotated DoJSON = (%+v, %v), want explicit-tok-2", resp, err)
	}

	// State file switching to a DIFFERENT AdminAddr must be rejected when AllowStateReload=false,
	// including distinct loopback IPs on the same port.
	_, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, splitErr)
	}
	for i, mismatchAddr := range []string{"127.0.0.1:1", net.JoinHostPort("127.0.0.2", port), net.JoinHostPort("::1", port)} {
		_ = lease.Release()
		lease, err = AcquireRuntimeState(statePath, RuntimeState{
			PID:         os.Getpid(),
			AdminAddr:   mismatchAddr,
			AdminScheme: "https",
			CertPin:     pin2,
			Token:       "explicit-tok-2",
			StartedAt:   time.Now().UTC().Add(time.Duration(i+2) * time.Second),
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState mismatch %q: %v", mismatchAddr, err)
		}
		if _, err := c.reloadState(); err == nil {
			t.Fatalf("expected ReloadState to reject mismatched AdminAddr %q when AllowStateReload=false (client=%q)", mismatchAddr, addr)
		}
	}
}

func generateTestCASignedLeafCert(t *testing.T, serial int64) (caPool *x509.CertPool, leaf tls.Certificate, leafPin string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial * 100),
		Subject:               pkix.Name{CommonName: "rdp-broker-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(leaf): %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	return pool, tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, proto.CertPinFromDER(leafDER).String()
}

func TestAdminClientPinnedDisablesSessionResumptionOnPinRotation(t *testing.T) {
	t.Parallel()

	cert1, pin1 := generateTestLeafCert(t, 31)
	_, pin2 := generateTestLeafCert(t, 32)
	const tok = "resumption-tok"

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "1"})
	}))
	srv.TLS = &tls.Config{
		Certificates:           []tls.Certificate{cert1},
		SessionTicketsDisabled: false,
	}
	srv.StartTLS()
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin1,
		Token:       tok,
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// Caller supplies a session cache; pinned client MUST disable session resumption
	// so rotating the pin via ReloadState rejects the old server cert even if cached.
	c, err := NewClient(ClientConfig{
		AdminAddr:        addr,
		AdminScheme:      "https",
		CertPin:          pin1,
		Token:            tok,
		StateFile:        statePath,
		AllowStateReload: false,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			ClientSessionCache: tls.NewLRUClientSessionCache(16),
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	var resp map[string]string
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil {
		t.Fatalf("initial DoJSON: %v", err)
	}

	// Rotate expected pin in state file to pin2 while server still presents cert1.
	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin2,
		Token:       tok,
		StartedAt:   time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState = (%v, %v), want (true, nil)", changed, err)
	}

	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected DoJSON against cert1 after pin rotation to pin2 to fail, not resume old TLS session")
	}
}

func TestAdminClientPinnedPreservesStandardCAVerificationAndVerifiedChains(t *testing.T) {
	t.Parallel()

	caPool, caLeafCert, caLeafPin := generateTestCASignedLeafCert(t, 41)
	selfCert, selfPin := generateTestLeafCert(t, 42)
	const tok = "ca-verify-tok"

	caSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "ca"})
	}))
	caSrv.TLS = &tls.Config{Certificates: []tls.Certificate{caLeafCert}}
	caSrv.StartTLS()
	defer caSrv.Close()

	selfSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "self"})
	}))
	selfSrv.TLS = &tls.Config{Certificates: []tls.Certificate{selfCert}}
	selfSrv.StartTLS()
	defer selfSrv.Close()

	// 1. InsecureSkipVerify: false + RootCAs + CertPin succeeds and passes non-empty VerifiedChains.
	var sawVerifiedChains atomic.Bool
	var sawVerifyConn atomic.Bool
	cCA, err := NewClient(ClientConfig{
		AdminAddr:   strings.TrimPrefix(caSrv.URL, "https://"),
		AdminScheme: "https",
		CertPin:     caLeafPin,
		Token:       tok,
		TLSConfig: &tls.Config{
			RootCAs:            caPool,
			InsecureSkipVerify: false,
			VerifyPeerCertificate: func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
				if len(verifiedChains) > 0 {
					sawVerifiedChains.Store(true)
				}
				return nil
			},
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.VerifiedChains) > 0 {
					sawVerifyConn.Store(true)
				}
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient(CA): %v", err)
	}
	defer cCA.Close()

	var resp map[string]string
	if err := cCA.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err != nil {
		t.Fatalf("DoJSON(CA): %v", err)
	}
	if !sawVerifiedChains.Load() {
		t.Fatal("expected VerifyPeerCertificate to receive non-empty VerifiedChains when InsecureSkipVerify=false")
	}
	if !sawVerifyConn.Load() {
		t.Fatal("expected base VerifyConnection to run with non-empty VerifiedChains")
	}

	// 2. Self-signed cert NOT trusted by caPool MUST fail standard CA verification even with matching pin.
	cUntrusted, err := NewClient(ClientConfig{
		AdminAddr:   strings.TrimPrefix(selfSrv.URL, "https://"),
		AdminScheme: "https",
		CertPin:     selfPin,
		Token:       tok,
		TLSConfig: &tls.Config{
			RootCAs:            caPool,
			InsecureSkipVerify: false,
		},
	})
	if err != nil {
		t.Fatalf("NewClient(untrusted): %v", err)
	}
	defer cUntrusted.Close()
	if err := cUntrusted.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected untrusted self-signed cert to fail CA verification when InsecureSkipVerify=false")
	}

	// 3. CA-trusted cert with wrong pin MUST still fail pin verification.
	cBadPin, err := NewClient(ClientConfig{
		AdminAddr:   strings.TrimPrefix(caSrv.URL, "https://"),
		AdminScheme: "https",
		CertPin:     selfPin,
		Token:       tok,
		TLSConfig: &tls.Config{
			RootCAs:            caPool,
			InsecureSkipVerify: false,
		},
	})
	if err != nil {
		t.Fatalf("NewClient(badPin): %v", err)
	}
	defer cBadPin.Close()
	if err := cBadPin.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected CA-signed cert with mismatched pin to fail")
	}
}

func TestAdminClientStreamPreservesCheckRedirectAfterPinRotation(t *testing.T) {
	t.Parallel()

	cert1, pin1 := generateTestLeafCert(t, 51)
	cert2, pin2 := generateTestLeafCert(t, 52)
	const tok = "stream-redir-tok"

	makeRedirectSrv := func(cert tls.Certificate) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://192.0.2.10:9090/steal", http.StatusFound)
		}))
		s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		s.StartTLS()
		return s
	}
	srv1 := makeRedirectSrv(cert1)
	defer srv1.Close()
	srv2 := makeRedirectSrv(cert2)
	defer srv2.Close()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   strings.TrimPrefix(srv1.URL, "https://"),
		AdminScheme: "https",
		CertPin:     pin1,
		Token:       tok,
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease.Release() }()

	var redirCalls atomic.Int32
	c, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
		HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				redirCalls.Add(1)
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState #1 = (%v, %v), want (true, nil)", changed, err)
	}
	err = c.PostNDJSON(context.Background(), "/api/v1/speedtest", map[string]any{}, nil)
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusFound {
		t.Fatalf("PostNDJSON #1 err = %v, want *StatusError(302)", err)
	}
	if redirCalls.Load() != 1 {
		t.Fatalf("redirCalls before rotation = %d, want 1", redirCalls.Load())
	}

	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   strings.TrimPrefix(srv2.URL, "https://"),
		AdminScheme: "https",
		CertPin:     pin2,
		Token:       tok,
		StartedAt:   time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState #2 = (%v, %v), want (true, nil)", changed, err)
	}

	err = c.PostNDJSON(context.Background(), "/api/v1/speedtest", map[string]any{}, nil)
	if !errors.As(err, &se) || se.StatusCode != http.StatusFound {
		t.Fatalf("PostNDJSON #2 err = %v, want *StatusError(302)", err)
	}
	if redirCalls.Load() != 2 {
		t.Fatalf("redirCalls after pin rotation = %d, want 2 (streamClient lost CheckRedirect wrapper)", redirCalls.Load())
	}
}

func TestRedactErrPreservesUnwrappingAndStripsSecrets(t *testing.T) {
	t.Parallel()

	const secret = "super-secret-token-xyz"
	redactor := &obs.Redactor{}
	redactor.RegisterSecretString(secret)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "1"})
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     secret,
		Redactor:  redactor,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	// DoJSON with an already-canceled context and secret-bearing URL query preserves errors.Is/As.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = c.DoJSON(ctx, http.MethodGet, "/api/v1/status?leak="+secret, nil, nil)
	if err == nil {
		t.Fatal("expected canceled DoJSON error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("DoJSON error leaked secret: %q", err.Error())
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("errors.Is(err, context.Canceled) = false for %v", err)
	}
	var ue *url.Error
	if !errors.As(err, &ue) {
		t.Fatalf("errors.As(err, *url.Error) = false for %T (%v)", err, err)
	}
	if strings.Contains(ue.URL, secret) {
		t.Fatalf("unwrapped *url.Error.URL leaked secret: %q", ue.URL)
	}
}

func TestStatusErrorRedactsSecretsAndSanitizesTerminal(t *testing.T) {
	t.Parallel()

	const secret = "status-secret-token-42"
	redactor := &obs.Redactor{}
	redactor.RegisterSecretString(secret)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, http.StatusBadRequest, "bad \x1b[31m\x1b]52;c;evil\x07 token="+secret)
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     secret,
		Redactor:  redactor,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	err = c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil)
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("DoJSON err = %v, want *StatusError", err)
	}
	if strings.Contains(se.Message, secret) {
		t.Fatalf("StatusError.Message leaked secret: %q", se.Message)
	}
	for _, esc := range []string{"\x1b[31m", "\x1b]52", "\x07"} {
		if strings.Contains(se.Message, esc) {
			t.Fatalf("StatusError.Message contained raw escape %q: %q", esc, se.Message)
		}
	}
}

func TestSyncLogsCommitsCursorPerPageOnLaterPageFailure(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch n {
		case 1:
			WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "page1-a"},
				{Seq: 2, Time: time.Now().UTC(), Level: "INFO", Message: "page1-b"},
			})
		case 2:
			WriteError(w, http.StatusInternalServerError, "page 2 failed")
		default:
			if got := r.URL.Query().Get("since_seq"); got != "2" {
				WriteError(w, http.StatusBadRequest, "unexpected since_seq="+got)
				return
			}
			WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 3, Time: time.Now().UTC(), Level: "INFO", Message: "page2-c"},
			})
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     "sync-cursor-tok",
		LogLimit:  2,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	store := obs.NewLogStore(obs.LogStoreOptions{})
	if err := c.syncLogs(context.Background(), store); err == nil {
		t.Fatal("expected SyncLogs to fail on page 2")
	}
	if got := len(store.Entries()); got != 2 {
		t.Fatalf("entries after page 1 = %d, want 2", got)
	}
	if err := c.syncLogs(context.Background(), store); err != nil {
		t.Fatalf("second SyncLogs failed: %v", err)
	}
	entries := store.Entries()
	if len(entries) != 3 || entries[0].Seq != 1 || entries[1].Seq != 2 || entries[2].Seq != 3 {
		t.Fatalf("unexpected entries after recovery (duplicates?): %+v", entries)
	}
}

func TestSameAdminAddr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		a, b string
		want bool
	}{
		{"https://127.0.0.1:9090/", "127.0.0.1:9090", true},
		{"0.0.0.0:9090", "127.0.0.1:9090", true},
		{"[::]:9090", "[::1]:9090", true},
		{"[::ffff:127.0.0.1]:9090", "127.0.0.1:9090", true},
		{"localhost:9090", "LOCALHOST:9090", true},
		{"localhost:9090", "127.0.0.1:9090", false},
		{"LOCALHOST:9090", "[::1]:9090", false},
		{"127.0.0.1:9090", "127.0.0.2:9090", false},
		{"127.0.0.1:9090", "[::1]:9090", false},
		{"127.0.0.1:9090", "127.0.0.1:9091", false},
		{"", "127.0.0.1:9090", false},
	}
	for _, tc := range cases {
		if got := sameAdminAddr(tc.a, tc.b); got != tc.want {
			t.Fatalf("sameAdminAddr(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAdminClientReloadStateRejectsStaleFileWithLiveNonOwnerPID(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	raw, err := json.Marshal(RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: "127.0.0.1:19401",
		Token:     "stale-reload-token",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(statePath, raw); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(statePath+".lock", nil); err != nil {
		t.Fatal(err)
	}

	c, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	changed, err := c.reloadState()
	if err == nil || changed {
		t.Fatalf("ReloadState on stale state with live non-owner PID = (%v, %v), want (false, error)", changed, err)
	}
	if !errors.Is(err, ErrStaleRuntimeState) {
		t.Fatalf("ReloadState error = %v, want ErrStaleRuntimeState", err)
	}
	if c.hasTarget() {
		t.Fatal("expected ReloadState failure not to populate target")
	}
	if _, serr := os.Stat(statePath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected stale state file removed, stat err = %v", serr)
	}
	if _, serr := os.Stat(statePath + ".lock"); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected stale lock file removed, stat err = %v", serr)
	}
}

func TestAdminClientKeepAliveReusesSingleTCPConnection(t *testing.T) {
	t.Parallel()

	const tok = "keepalive-test-token"
	var acceptedTCPConns atomic.Int32
	var seqCounter atomic.Uint64

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		seq := seqCounter.Add(1)
		WriteJSON(w, http.StatusOK, []obs.LogEntry{
			{Seq: seq, Time: time.Now().UTC(), Level: "INFO", Message: fmt.Sprintf("tick-%d", seq)},
		})
	})
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"seq":1}` + "\n"))
	})

	srv := &http.Server{
		Handler: mux,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				acceptedTCPConns.Add(1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr: ln.Addr().String(),
		Token:     tok,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	store := obs.NewLogStore(obs.LogStoreOptions{LevelString: "info"})
	for tick := 0; tick < 4; tick++ {
		var status map[string]any
		if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &status); err != nil {
			t.Fatalf("tick %d status: %v", tick, err)
		}
		if err := c.syncLogs(context.Background(), store); err != nil {
			t.Fatalf("tick %d SyncLogs: %v", tick, err)
		}
	}
	if got := acceptedTCPConns.Load(); got != 1 {
		t.Fatalf("acceptedTCPConns across 4 status+log poll ticks = %d, want 1", got)
	}

	// Verify fallback streamClient transport (when HTTPClient is provided with nil Transport)
	// also pools keep-alive connections across PostNDJSON calls.
	var streamTCPConns atomic.Int32
	streamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(stream): %v", err)
	}
	defer streamLn.Close()
	streamSrv := &http.Server{
		Handler: mux,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				streamTCPConns.Add(1)
			}
		},
	}
	go func() { _ = streamSrv.Serve(streamLn) }()
	defer streamSrv.Close()

	cStreamFallback, err := NewClient(ClientConfig{
		AdminAddr:  streamLn.Addr().String(),
		Token:      tok,
		HTTPClient: &http.Client{},
	})
	if err != nil {
		t.Fatalf("NewClient(stream fallback): %v", err)
	}
	defer cStreamFallback.Close()

	for i := 0; i < 3; i++ {
		if err := cStreamFallback.PostNDJSON(context.Background(), "/api/v1/stream", nil, nil); err != nil {
			t.Fatalf("PostNDJSON #%d: %v", i, err)
		}
	}
	if got := streamTCPConns.Load(); got != 1 {
		t.Fatalf("streamTCPConns across 3 PostNDJSON calls = %d, want 1", got)
	}
}

func TestAdminClientDoJSONWithReloadOn401(t *testing.T) {
	t.Parallel()

	t.Run("state_backed_reloads_and_retries_once_and_resets_cursor", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		var activeTok atomic.Value
		activeTok.Store("tok-1")
		var hits atomic.Int32
		var seenSince []string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			want := activeTok.Load().(string)
			if r.Header.Get("Authorization") != "Bearer "+want {
				WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			switch r.URL.Path {
			case "/api/v1/logs":
				seenSince = append(seenSince, r.URL.Query().Get("since_seq"))
				if want == "tok-1" {
					WriteJSON(w, http.StatusOK, []obs.LogEntry{
						{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "boot1-a"},
						{Seq: 2, Time: time.Now().UTC(), Level: "INFO", Message: "boot1-b"},
					})
					return
				}
				WriteJSON(w, http.StatusOK, []obs.LogEntry{
					{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "boot2-a"},
				})
			case "/api/v1/log-level":
				WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "level": "debug", "log_level": "debug"})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		addr := strings.TrimPrefix(srv.URL, "http://")
		lease1, err := AcquireRuntimeState(statePath, RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: addr,
			Token:     "tok-1",
			StartedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState #1: %v", err)
		}
		defer func() { _ = lease1.Release() }()

		c, err := NewClient(ClientConfig{
			AdminAddr: addr,
			Token:     "tok-1",
			StateFile: statePath,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer c.Close()

		store := obs.NewLogStore(obs.LogStoreOptions{LevelString: "info"})
		if err := c.syncLogs(context.Background(), store); err != nil {
			t.Fatalf("initial SyncLogs: %v", err)
		}

		// Rotate token on server and runtime state file.
		activeTok.Store("tok-2")
		_ = lease1.Release()
		lease2, err := AcquireRuntimeState(statePath, RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: addr,
			Token:     "tok-2",
			StartedAt: time.Now().UTC().Add(time.Second),
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState #2: %v", err)
		}
		defer func() { _ = lease2.Release() }()

		hits.Store(0)
		var resp map[string]any
		if err := c.DoJSON(context.Background(), http.MethodPost, "/api/v1/log-level", map[string]string{"level": "debug"}, &resp); err != nil {
			t.Fatalf("DoJSONWithReload: %v", err)
		}
		if hits.Load() != 2 {
			t.Fatalf("HTTP hits = %d, want 2 (initial 401 + single retry)", hits.Load())
		}
		if resp["level"] != "debug" {
			t.Fatalf("resp = %+v, want level=debug", resp)
		}

		// Cursor must have been reset to 0 on reload.
		if err := c.syncLogs(context.Background(), store); err != nil {
			t.Fatalf("SyncLogs after reload: %v", err)
		}
		if len(seenSince) < 2 || seenSince[1] != "0" {
			t.Fatalf("seenSince = %v, want second query since_seq=0", seenSince)
		}
	})

	t.Run("explicit_token_returns_401_immediately_without_reload", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.Header.Get("Authorization") != "Bearer state-valid-tok" {
				WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
		}))
		defer srv.Close()

		addr := strings.TrimPrefix(srv.URL, "http://")
		lease, err := AcquireRuntimeState(statePath, RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: addr,
			Token:     "state-valid-tok",
			StartedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState: %v", err)
		}
		defer func() { _ = lease.Release() }()

		c, err := NewClient(ClientConfig{
			AdminAddr:        addr,
			Token:            "explicit-wrong-tok",
			ExplicitToken:    true,
			StateFile:        statePath,
			AllowStateReload: true,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer c.Close()

		err = c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil)
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("err = %v, want ErrUnauthorized", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1 (no retry when ExplicitToken=true)", hits.Load())
		}
	})

	t.Run("unchanged_state_returns_401_immediately_without_retry", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), ServerStateFile)
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			WriteError(w, http.StatusUnauthorized, "unauthorized")
		}))
		defer srv.Close()

		addr := strings.TrimPrefix(srv.URL, "http://")
		lease, err := AcquireRuntimeState(statePath, RuntimeState{
			PID:       os.Getpid(),
			AdminAddr: addr,
			Token:     "same-stale-tok",
			StartedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("AcquireRuntimeState: %v", err)
		}
		defer func() { _ = lease.Release() }()

		c, err := NewClient(ClientConfig{
			AdminAddr: addr,
			Token:     "same-stale-tok",
			StateFile: statePath,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		defer c.Close()

		err = c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil)
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("err = %v, want ErrUnauthorized", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1 (no retry when state/token unchanged)", hits.Load())
		}
	})
}

func TestAdminClientSyncStatusAndLogsReloadsOn401AndResetsCursor(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), ClientStateFile)
	const tok1 = "sync-tok-1"
	const tok2 = "sync-tok-2"

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok1 {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, map[string]string{"instance": "one"})
		case "/api/v1/logs":
			WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "inst1-msg1"},
				{Seq: 2, Time: time.Now().UTC(), Level: "INFO", Message: "inst1-msg2"},
			})
		}
	}))
	defer srv1.Close()

	var seenSince2 []string
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok2 {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, map[string]string{"instance": "two"})
		case "/api/v1/logs":
			since := r.URL.Query().Get("since_seq")
			seenSince2 = append(seenSince2, since)
			if since != "0" {
				WriteJSON(w, http.StatusOK, []obs.LogEntry{})
				return
			}
			WriteJSON(w, http.StatusOK, []obs.LogEntry{
				{Seq: 1, Time: time.Now().UTC(), Level: "INFO", Message: "inst2-msg1"},
			})
		}
	}))
	defer srv2.Close()

	// Use a proxy handler on a single listener to simulate fast in-place restart on the same port
	// OR rotated port: first verify fast restart where client is NOT marked disconnected and hits 401!
	var activeTarget atomic.Value
	activeTarget.Store(tok1)
	sharedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if activeTarget.Load().(string) == tok1 {
			srv1.Config.Handler.ServeHTTP(w, r)
			return
		}
		srv2.Config.Handler.ServeHTTP(w, r)
	}))
	defer sharedSrv.Close()

	addr := strings.TrimPrefix(sharedSrv.URL, "http://")
	lease1, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		Token:     tok1,
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease1.Release() }()

	c, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	store := obs.NewLogStore(obs.LogStoreOptions{LevelString: "info"})
	snap, err := SyncStatusAndLogs[map[string]string](context.Background(), c, SyncOptions[map[string]string]{
		LogStore:        store,
		FailOnReloadErr: true,
	})
	if err != nil {
		t.Fatalf("initial SyncStatusAndLogs: %v", err)
	}
	if snap["instance"] != "one" || len(store.Entries()) != 2 {
		t.Fatalf("unexpected initial sync: snap=%+v entries=%+v", snap, store.Entries())
	}

	// Simulate daemon restart with rotated token while client is still attached (not Disconnected()).
	activeTarget.Store(tok2)
	_ = lease1.Release()
	lease2, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srv2.URL, "http://"),
		Token:     tok2,
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	defer func() { _ = lease2.Release() }()

	snap, err = SyncStatusAndLogs[map[string]string](context.Background(), c, SyncOptions[map[string]string]{
		LogStore:        store,
		FailOnReloadErr: true,
	})
	if err != nil {
		t.Fatalf("SyncStatusAndLogs after 401 rotation: %v", err)
	}
	if snap["instance"] != "two" {
		t.Fatalf("snap after reload = %+v, want instance=two", snap)
	}
	if len(seenSince2) == 0 || seenSince2[0] != "0" {
		t.Fatalf("srv2 seenSince = %v, want first poll since_seq=0 after cursor reset", seenSince2)
	}
	entries := store.Entries()
	if len(entries) != 3 || entries[2].Message != "inst2-msg1" {
		t.Fatalf("entries after restart sync = %+v, want inst2-msg1 appended", entries)
	}
}

func TestAdminClientConcurrent401ReloadBothSucceed(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	const tok1 = "concurrent-tok-1"
	const tok2 = "concurrent-tok-2"

	var unauthCount atomic.Int32
	bothGot401 := make(chan struct{})
	var closeOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok2 {
			if unauthCount.Add(1) == 2 {
				closeOnce.Do(func() { close(bothGot401) })
			} else {
				select {
				case <-bothGot401:
				case <-time.After(2 * time.Second):
				}
			}
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	// State file already holds rotated tok2, while client starts with stale tok1.
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		Token:     tok2,
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() { _ = lease.Release() }()

	c, err := NewClient(ClientConfig{
		AdminAddr: addr,
		Token:     tok1,
		StateFile: statePath,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if tr := newDefaultAdminTransport(nil); tr.IdleConnTimeout != 30*time.Second {
		t.Fatalf("newDefaultAdminTransport IdleConnTimeout = %v, want 30s", tr.IdleConnTimeout)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var resp map[string]bool
			errs <- c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent DoJSONWithReload failed: %v", err)
		}
	}
}

func TestAdminClientSyncStatusAndLogsExplicitAddrReloadsRotatedCertPin(t *testing.T) {
	t.Parallel()

	cert1, pin1 := generateTestLeafCert(t, 41)
	cert2, pin2 := generateTestLeafCert(t, 42)

	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&cert1)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return activeCert.Load(), nil
		},
	})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer same-addr-tok" {
				WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			switch r.URL.Path {
			case "/api/v1/status":
				WriteJSON(w, http.StatusOK, map[string]string{"pin": "ok"})
			case "/api/v1/logs":
				WriteJSON(w, http.StatusOK, []obs.LogEntry{})
			}
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	addr := rawLn.Addr().String()
	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin1,
		Token:       "same-addr-tok",
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// Explicit -admin with AllowStateReload=false and ExplicitCertPin=false.
	c, err := NewClient(ClientConfig{
		AdminAddr:        addr,
		AdminScheme:      "https",
		CertPin:          pin1,
		ExplicitCertPin:  false,
		Token:            "same-addr-tok",
		ExplicitToken:    true,
		StateFile:        statePath,
		AllowStateReload: false,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if _, err := SyncStatusAndLogs[map[string]string](context.Background(), c, SyncOptions[map[string]string]{}); err != nil {
		t.Fatalf("initial SyncStatusAndLogs: %v", err)
	}

	// Server restarts on the SAME address with rotated cert2.
	activeCert.Store(&cert2)
	c.Close() // Drop keep-alive sockets to force fresh TLS handshake against cert2.
	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   addr,
		AdminScheme: "https",
		CertPin:     pin2,
		Token:       "same-addr-tok",
		StartedAt:   time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}

	snap, err := SyncStatusAndLogs[map[string]string](context.Background(), c, SyncOptions[map[string]string]{})
	if err != nil {
		t.Fatalf("SyncStatusAndLogs after same-addr cert pin rotation failed: %v", err)
	}
	if snap["pin"] != "ok" {
		t.Fatalf("unexpected snap: %+v", snap)
	}
}

func TestAdminClientSyncStatusAndLogsDoubleRestartReloads401(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	const tok2 = "double-tok-2"
	const tok3 = "double-tok-3"

	var leaseMu sync.Mutex
	var lease *StateLease
	t.Cleanup(func() {
		leaseMu.Lock()
		if lease != nil {
			_ = lease.Release()
		}
		leaseMu.Unlock()
	})

	var activeTok atomic.Value
	activeTok.Store(tok2)
	var first401Once sync.Once
	var srvAddr string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := activeTok.Load().(string)
		if r.URL.Path == "/api/v1/status" && r.Header.Get("Authorization") == "Bearer "+tok2 {
			// Simulate second restart occurring right after pre-check ReloadState() read tok2.
			first401Once.Do(func() {
				activeTok.Store(tok3)
				leaseMu.Lock()
				if lease != nil {
					_ = lease.Release()
				}
				var err error
				lease, err = AcquireRuntimeState(statePath, RuntimeState{
					PID:       os.Getpid(),
					AdminAddr: srvAddr,
					Token:     tok3,
					StartedAt: time.Now().UTC().Add(2 * time.Second),
				})
				leaseMu.Unlock()
				if err != nil {
					t.Errorf("AcquireRuntimeState tok3: %v", err)
				}
			})
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+want {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, map[string]string{"tok": want})
		case "/api/v1/logs":
			WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		}
	}))
	defer srv.Close()
	srvAddr = strings.TrimPrefix(srv.URL, "http://")

	var err error
	leaseMu.Lock()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: srvAddr,
		Token:     tok2,
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	leaseMu.Unlock()
	if err != nil {
		t.Fatalf("AcquireRuntimeState tok2: %v", err)
	}

	c, err := NewClient(ClientConfig{
		AdminAddr:        srvAddr,
		Token:            "stale-tok-1",
		StateFile:        statePath,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	// Pre-mark disconnected so SyncStatusAndLogs runs initial ReloadState() (getting tok2 -> instanceChanged=true),
	// then hits 401 when server restarts again to tok3.
	c.markDisconnected(errors.New("prior disconnect"))

	snap, err := SyncStatusAndLogs[map[string]string](context.Background(), c, SyncOptions[map[string]string]{
		FailOnReloadErr: true,
	})
	if err != nil {
		t.Fatalf("SyncStatusAndLogs double-restart failed: %v", err)
	}
	if snap["tok"] != tok3 {
		t.Fatalf("snap = %+v, want tok=%s", snap, tok3)
	}
}

func TestAdminClientConcurrentTransportReloadRace(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	srvNew := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer race-tok-new" {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, map[string]string{"srv": "new"})
		case "/api/v1/logs":
			WriteJSON(w, http.StatusOK, []obs.LogEntry{})
		}
	}))
	defer srvNew.Close()

	// Dead server address so both concurrent requests fail with transport error first.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: strings.TrimPrefix(srvNew.URL, "http://"),
		Token:     "race-tok-new",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// Inject a custom HTTPClient that synchronizes two concurrent /api/v1/status calls
	// against deadAddr so both capture statusUsed=deadAddr before either reloads state.
	var entered atomic.Int32
	bothEntered := make(chan struct{})
	var closeOnce sync.Once
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == deadAddr && req.URL.Path == "/api/v1/status" {
			if entered.Add(1) == 2 {
				closeOnce.Do(func() { close(bothEntered) })
			} else {
				select {
				case <-bothEntered:
				case <-time.After(2 * time.Second):
				}
			}
			return nil, errors.New("connection refused")
		}
		return http.DefaultTransport.RoundTrip(req)
	})

	c, err := NewClient(ClientConfig{
		AdminAddr:        deadAddr,
		Token:            "race-tok-old",
		StateFile:        statePath,
		AllowStateReload: true,
		HTTPClient:       &http.Client{Transport: rt, Timeout: 3 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, serr := SyncStatusAndLogs[map[string]string](context.Background(), c, SyncOptions[map[string]string]{})
			errs <- serr
		}()
	}
	wg.Wait()
	close(errs)
	for serr := range errs {
		if serr != nil {
			t.Fatalf("concurrent SyncStatusAndLogs failed on transport reload race: %v", serr)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAdminClientNilRedactorStripsLinksAndTerminalEscapes(t *testing.T) {
	t.Parallel()

	const link = "rdpbroker://supersecret@example.com:3389?pin=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, http.StatusBadRequest, "bad \x1b[31m\x1b]52;c;evil\x07 "+link)
	}))
	defer srv.Close()

	// Nil Redactor.
	c, err := NewClient(ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     "tok",
		Redactor:  nil,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	c.markDisconnected(errors.New("err \x1b[31m " + link + "\x07"))
	lastErr := c.LastError()
	if strings.Contains(lastErr, "rdpbroker://") || strings.Contains(lastErr, "\x1b") || strings.Contains(lastErr, "\x07") {
		t.Fatalf("MarkDisconnected with nil redactor leaked link or terminal escape: %q", lastErr)
	}

	err = c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil)
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("DoJSON err = %v, want *StatusError", err)
	}
	if strings.Contains(se.Message, "rdpbroker://") || strings.Contains(se.Message, "\x1b") || strings.Contains(se.Message, "\x07") {
		t.Fatalf("formatStatusError with nil redactor leaked link or escape: %q", se.Message)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = c.DoJSON(ctx, http.MethodGet, "/api/v1/status?link="+link, nil, nil)
	if err == nil {
		t.Fatal("expected canceled DoJSON error")
	}
	if strings.Contains(err.Error(), "rdpbroker://") || strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("redactErr with nil redactor leaked link: %q", err.Error())
	}
}

func TestAdminClientReloadStateClosesIdleConnectionsOnSameAddrRestart(t *testing.T) {
	t.Parallel()

	var connCount atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				connCount.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	addr := ln.Addr().String()
	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		Token:     "ka-same-tok",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease.Release() }()

	c, err := NewClient(ClientConfig{
		AdminAddr:        addr,
		Token:            "ka-same-tok",
		StateFile:        statePath,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil); err != nil {
		t.Fatalf("first DoJSON: %v", err)
	}
	if got := connCount.Load(); got != 1 {
		t.Fatalf("connCount after request 1 = %d, want 1", got)
	}

	// Simulate same-address restart (same baseURL, same token, new StartedAt -> changed == true).
	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: addr,
		Token:     "ka-same-tok",
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}
	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState = (%v, %v), want (true, nil)", changed, err)
	}

	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, nil); err != nil {
		t.Fatalf("second DoJSON: %v", err)
	}
	if got := connCount.Load(); got != 2 {
		t.Fatalf("connCount after same-addr ReloadState = %d, want 2 (idle keep-alive socket was not closed)", got)
	}
}

func TestAdminClientSyncLogsConcurrentResetCursorDoesNotCommitStaleSeq(t *testing.T) {
	t.Parallel()

	inFetch := make(chan struct{})
	releaseFetch := make(chan struct{})
	var fetchOnce sync.Once
	var seenSince []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		since := r.URL.Query().Get("since_seq")
		mu.Lock()
		seenSince = append(seenSince, since)
		mu.Unlock()
		fetchOnce.Do(func() {
			close(inFetch)
			<-releaseFetch
		})
		WriteJSON(w, http.StatusOK, []obs.LogEntry{
			{Seq: 5, Time: time.Now().UTC(), Level: "INFO", Message: "stale-instance-log"},
		})
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		Token:     "cursor-gen-tok",
		LogLimit:  10,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	store := obs.NewLogStore(obs.LogStoreOptions{})
	syncErr := make(chan error, 1)
	go func() {
		syncErr <- c.syncLogs(context.Background(), store)
	}()

	<-inFetch
	c.resetLogCursor()
	close(releaseFetch)

	if err := <-syncErr; err != nil {
		t.Fatalf("first SyncLogs: %v", err)
	}
	if err := c.syncLogs(context.Background(), store); err != nil {
		t.Fatalf("second SyncLogs: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenSince) != 2 || seenSince[0] != "0" || seenSince[1] != "0" {
		t.Fatalf("seenSince = %v, want [0 0] (concurrent ResetLogCursor must prevent committing stale Seq 5)", seenSince)
	}
}

func TestClientCustomHTTPClientWithoutTransportRebuildsPinnedTLSOnReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	cert, pin := generateTestLeafCert(t, 99)

	// Start TLS Host with self-signed cert.
	h, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: false,
		Token:        "pin-tok-1",
		TLSConfig:    &tls.Config{Certificates: []tls.Certificate{cert}},
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
				WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
			})
			mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("{\"line\":1}\n"))
			})
		},
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	if err := h.Start(); err != nil {
		t.Fatalf("Host.Start: %v", err)
	}
	defer func() { _ = h.Close() }()

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   h.Addr().String(),
		AdminScheme: "https",
		CertPin:     pin,
		Token:       "pin-tok-1",
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// Custom HTTPClient and StreamClient specifying Timeout only (Transport == nil):
	// ReloadState must install the pinned HTTPS transport on both clients and trim whitespace state tokens.
	c, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
		HTTPClient:       &http.Client{Timeout: 5 * time.Second},
		StreamClient:     &http.Client{Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	if changed, err := c.reloadState(); err != nil || !changed {
		t.Fatalf("ReloadState = (%v, %v), want (true, nil)", changed, err)
	}

	var out map[string]bool
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &out); err != nil {
		t.Fatalf("DoJSON with Timeout-only HTTPClient against TLS host: %v", err)
	}
	if !out["ok"] {
		t.Fatalf("unexpected response: %+v", out)
	}
	var lines int
	if err := c.PostNDJSON(context.Background(), "/api/v1/stream", struct{}{}, func([]byte) error {
		lines++
		return nil
	}); err != nil || lines != 1 {
		t.Fatalf("PostNDJSON with Timeout-only StreamClient = (%d, %v), want (1, nil)", lines, err)
	}
}

func TestHydrateClientConfigAndLazyDoJSON(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	statePath := filepath.Join(dir, "hydrate.json")
	cert, pin := generateTestLeafCert(t, 101)

	h, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: false,
		Token:        "hydrate-tok-1",
		TLSConfig:    &tls.Config{Certificates: []tls.Certificate{cert}},
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
				WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
			})
		},
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	if err := h.Start(); err != nil {
		t.Fatalf("Host.Start: %v", err)
	}
	defer func() { _ = h.Close() }()

	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:         os.Getpid(),
		AdminAddr:   h.Addr().String(),
		AdminScheme: "https",
		CertPin:     pin,
		Token:       "hydrate-tok-1",
		StartedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState: %v", err)
	}
	defer func() { _ = lease.Release() }()

	discovered, err := HydrateClientConfig(ClientConfig{StateFile: statePath})
	if err != nil {
		t.Fatalf("HydrateClientConfig(state-only): %v", err)
	}
	if discovered.AdminAddr != h.Addr().String() || discovered.Token != "hydrate-tok-1" || discovered.CertPin != pin || !discovered.AllowStateReload {
		t.Fatalf("unexpected discovered config: %+v", discovered)
	}

	enriched, err := HydrateClientConfig(ClientConfig{AdminAddr: h.Addr().String(), StateFile: statePath})
	if err != nil {
		t.Fatalf("HydrateClientConfig(same-addr): %v", err)
	}
	if enriched.Token != "hydrate-tok-1" || enriched.CertPin != pin || enriched.StateFile != statePath || enriched.AllowStateReload {
		t.Fatalf("unexpected enriched config: %+v", enriched)
	}

	mismatch, err := HydrateClientConfig(ClientConfig{AdminAddr: "127.0.0.1:1", StateFile: statePath})
	if err != nil {
		t.Fatalf("HydrateClientConfig(mismatch-addr): %v", err)
	}
	if mismatch.Token != "" || mismatch.CertPin != "" || mismatch.StateFile != "" {
		t.Fatalf("mismatched AdminAddr leaked state credentials: %+v", mismatch)
	}

	lazyClient, err := NewClient(ClientConfig{
		StateFile:        statePath,
		AllowStateReload: true,
	})
	if err != nil {
		t.Fatalf("NewClient(lazy): %v", err)
	}
	defer lazyClient.Close()

	var out map[string]bool
	if err := lazyClient.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &out); err != nil {
		t.Fatalf("lazy DoJSON without prior ReloadState: %v", err)
	}
	if !out["ok"] {
		t.Fatalf("lazy DoJSON response = %+v, want ok=true", out)
	}
}

func TestSyncStatusAndLogsStartedAtResetsCursorOnSameAddrRestart(t *testing.T) {
	t.Parallel()

	type snapPayload struct {
		StartedAt time.Time `json:"started_at"`
	}
	var (
		mu        sync.Mutex
		startedAt = time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
		logs      = []obs.LogEntry{
			{Seq: 1, Time: startedAt, Level: "INFO", Component: "c", Message: "before-restart-1"},
			{Seq: 2, Time: startedAt, Level: "INFO", Component: "c", Message: "before-restart-2"},
		}
		seenSince []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, snapPayload{StartedAt: startedAt})
		case "/api/v1/logs":
			since := r.URL.Query().Get("since_seq")
			seenSince = append(seenSince, since)
			WriteJSON(w, http.StatusOK, logs)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr: strings.TrimPrefix(srv.URL, "http://"),
		LogLimit:  50,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	store := obs.NewLogStore(obs.LogStoreOptions{})
	opts := SyncOptions[snapPayload]{
		LogStore:  store,
		StartedAt: func(s snapPayload) time.Time { return s.StartedAt },
	}
	if _, err := SyncStatusAndLogs(context.Background(), c, opts); err != nil {
		t.Fatalf("SyncStatusAndLogs #1: %v", err)
	}

	// Simulate same-address daemon restart: StartedAt advances, log seq restarts at 1.
	mu.Lock()
	startedAt = startedAt.Add(5 * time.Second)
	logs = []obs.LogEntry{{Seq: 1, Time: startedAt, Level: "INFO", Component: "c", Message: "after-restart-1"}}
	mu.Unlock()

	if _, err := SyncStatusAndLogs(context.Background(), c, opts); err != nil {
		t.Fatalf("SyncStatusAndLogs #2: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenSince) < 2 || seenSince[len(seenSince)-1] != "0" {
		t.Fatalf("seenSince = %v, want last poll since_seq=0 after StartedAt change", seenSince)
	}
	entries := store.Entries()
	if len(entries) != 3 || entries[len(entries)-1].Message != "after-restart-1" {
		t.Fatalf("entries = %+v, want post-restart log ingested", entries)
	}
}

func TestAdminClientDoJSONAndPostNDJSONLazyLoadAnd401Retry(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		validTok = "lazy-tok-1"
		jsonHits atomic.Int32
		ndHits   atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			jsonHits.Add(1)
		case "/api/v1/stream":
			ndHits.Add(1)
		}
		mu.Lock()
		tok := validTok
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+tok {
			WriteError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		switch r.URL.Path {
		case "/api/v1/status":
			WriteJSON(w, http.StatusOK, map[string]string{"tok": tok})
		case "/api/v1/stream":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(`{"tok":"` + tok + `"}` + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adminAddr := strings.TrimPrefix(srv.URL, "http://")
	statePath := filepath.Join(t.TempDir(), ClientStateFile)
	lease, err := AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: adminAddr,
		Token:     "lazy-tok-1",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #1: %v", err)
	}
	defer func() { _ = lease.Release() }()

	// 1. Both DoJSON and PostNDJSON lazily hydrate state on first call without prior reloadState.
	cLazyJSON, err := NewClient(ClientConfig{StateFile: statePath, AllowStateReload: true})
	if err != nil {
		t.Fatalf("NewClient(lazyJSON): %v", err)
	}
	defer cLazyJSON.Close()

	var statusResp map[string]string
	if err := cLazyJSON.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &statusResp); err != nil || statusResp["tok"] != "lazy-tok-1" {
		t.Fatalf("lazy DoJSON = (%+v, %v), want tok=lazy-tok-1", statusResp, err)
	}

	cLazyND, err := NewClient(ClientConfig{StateFile: statePath, AllowStateReload: true})
	if err != nil {
		t.Fatalf("NewClient(lazyND): %v", err)
	}
	defer cLazyND.Close()

	var ndTok string
	if err := cLazyND.PostNDJSON(context.Background(), "/api/v1/stream", nil, func(line []byte) error {
		var m map[string]string
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		ndTok = m["tok"]
		return nil
	}); err != nil || ndTok != "lazy-tok-1" {
		t.Fatalf("lazy PostNDJSON = (%q, %v), want lazy-tok-1", ndTok, err)
	}

	// 2. Token rotates on server + state file -> both DoJSON and PostNDJSON reload on 401 and retry once.
	mu.Lock()
	validTok = "lazy-tok-2"
	mu.Unlock()
	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: adminAddr,
		Token:     "lazy-tok-2",
		StartedAt: time.Now().UTC().Add(time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #2: %v", err)
	}

	jsonHits.Store(0)
	statusResp = nil
	if err := cLazyJSON.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &statusResp); err != nil || statusResp["tok"] != "lazy-tok-2" {
		t.Fatalf("401-retry DoJSON = (%+v, %v), want tok=lazy-tok-2", statusResp, err)
	}
	if got := jsonHits.Load(); got != 2 {
		t.Fatalf("DoJSON request count on 401 retry = %d, want 2", got)
	}

	ndHits.Store(0)
	ndTok = ""
	if err := cLazyND.PostNDJSON(context.Background(), "/api/v1/stream", nil, func(line []byte) error {
		var m map[string]string
		if err := json.Unmarshal(line, &m); err != nil {
			return err
		}
		ndTok = m["tok"]
		return nil
	}); err != nil || ndTok != "lazy-tok-2" {
		t.Fatalf("401-retry PostNDJSON = (%q, %v), want lazy-tok-2", ndTok, err)
	}
	if got := ndHits.Load(); got != 2 {
		t.Fatalf("PostNDJSON request count on 401 retry = %d, want 2", got)
	}

	// 3. Negative: unchanged state token does NOT retry a second time.
	mu.Lock()
	validTok = "lazy-tok-3"
	mu.Unlock()
	jsonHits.Store(0)
	if err := cLazyJSON.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &statusResp); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("DoJSON(unchanged state) err = %v, want ErrUnauthorized", err)
	}
	if got := jsonHits.Load(); got != 1 {
		t.Fatalf("DoJSON(unchanged state) request count = %d, want 1", got)
	}

	ndHits.Store(0)
	if err := cLazyND.PostNDJSON(context.Background(), "/api/v1/stream", nil, nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("PostNDJSON(unchanged state) err = %v, want ErrUnauthorized", err)
	}
	if got := ndHits.Load(); got != 1 {
		t.Fatalf("PostNDJSON(unchanged state) request count = %d, want 1", got)
	}

	// 4. Negative: ExplicitToken client does NOT reload or retry on 401 even when state file has valid token.
	_ = lease.Release()
	lease, err = AcquireRuntimeState(statePath, RuntimeState{
		PID:       os.Getpid(),
		AdminAddr: adminAddr,
		Token:     "lazy-tok-3",
		StartedAt: time.Now().UTC().Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("AcquireRuntimeState #3: %v", err)
	}
	cExplicit, err := NewClient(ClientConfig{
		AdminAddr:     adminAddr,
		Token:         "stale-explicit-tok",
		ExplicitToken: true,
		StateFile:     statePath,
	})
	if err != nil {
		t.Fatalf("NewClient(explicit): %v", err)
	}
	defer cExplicit.Close()

	jsonHits.Store(0)
	if err := cExplicit.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &statusResp); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("DoJSON(explicit) err = %v, want ErrUnauthorized", err)
	}
	if got := jsonHits.Load(); got != 1 {
		t.Fatalf("DoJSON(explicit) request count = %d, want 1", got)
	}

	ndHits.Store(0)
	if err := cExplicit.PostNDJSON(context.Background(), "/api/v1/stream", nil, nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("PostNDJSON(explicit) err = %v, want ErrUnauthorized", err)
	}
	if got := ndHits.Load(); got != 1 {
		t.Fatalf("PostNDJSON(explicit) request count = %d, want 1", got)
	}
}

func TestClientPostNDJSONStreamBoundsAndStopStream(t *testing.T) {
	t.Parallel()

	const tok = "ndjson-bounds-tok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/early-stop":
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = io.WriteString(w, "{\"n\":1}\n{\"n\":2}\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Wait briefly for client close rather than streaming forever if not closed early.
			<-r.Context().Done()
		case "/api/v1/too-many-events":
			w.Header().Set("Content-Type", "application/x-ndjson")
			for i := 0; i <= maxStreamEvents+5; i++ {
				_, _ = io.WriteString(w, "{\"n\":1}\n")
			}
		case "/api/v1/too-many-bytes":
			w.Header().Set("Content-Type", "application/x-ndjson")
			chunk := strings.Repeat(" ", 64*1024) + "\n"
			for total := 0; total <= maxStreamTotalBytes+len(chunk); total += len(chunk) {
				_, _ = io.WriteString(w, chunk)
			}
		}
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		AdminAddr:     strings.TrimPrefix(srv.URL, "http://"),
		Token:         tok,
		ExplicitToken: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var seen int
	if err := c.PostNDJSON(ctx, "/api/v1/early-stop", nil, func(line []byte) error {
		seen++
		return ErrStopStream
	}); err != nil {
		t.Fatalf("PostNDJSON ErrStopStream returned error: %v", err)
	}
	if seen != 1 {
		t.Fatalf("seen lines = %d, want 1", seen)
	}

	if err := c.PostNDJSON(context.Background(), "/api/v1/too-many-events", nil, func([]byte) error { return nil }); err == nil {
		t.Fatal("expected PostNDJSON to reject stream exceeding maxStreamEvents")
	}
	if err := c.PostNDJSON(context.Background(), "/api/v1/too-many-bytes", nil, func([]byte) error { return nil }); err == nil {
		t.Fatal("expected PostNDJSON to reject stream exceeding maxStreamTotalBytes")
	}
}
