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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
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

	if changed, err := c.ReloadState(); err != nil || !changed {
		t.Fatalf("initial ReloadState = (%v, %v), want (true, nil)", changed, err)
	}
	store := obs.NewLogStore(obs.LogStoreOptions{LevelString: "info"})
	if err := c.SyncLogs(context.Background(), store); err != nil {
		t.Fatalf("SyncLogs #1: %v", err)
	}
	if entries := store.Entries(); len(entries) != 2 || entries[0].Message != "boot1-msg1" || entries[1].Message != "boot1-msg2" {
		t.Fatalf("entries after SyncLogs #1 = %+v", entries)
	}

	// Stop server 1 -> SyncLogs fails and marks Disconnected().
	srv1.Close()
	_ = lease1.Release()
	if err := c.SyncLogs(context.Background(), store); err == nil {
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

	if changed, err := c.ReloadState(); err != nil || !changed {
		t.Fatalf("ReloadState #2 = (%v, %v), want (true, nil)", changed, err)
	}
	if err := c.SyncLogs(context.Background(), store); err != nil {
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

			if _, err := c.ReloadState(); err == nil {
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

	if changed, err := c.ReloadState(); err != nil || !changed {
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
	if changed, err := cDiscovered.ReloadState(); err != nil || !changed {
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
	if _, err := cExplicit.ReloadState(); err != nil {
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

	if changed, err := c.ReloadState(); err != nil || !changed {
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
	if changed, err := c.ReloadState(); err != nil || !changed {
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

	// Before ReloadState, stale pin1 must fail.
	if err := c.DoJSON(context.Background(), http.MethodGet, "/api/v1/status", nil, &resp); err == nil {
		t.Fatal("expected DoJSON with stale pin1 to fail after cert rotation")
	}

	// ReloadState refreshes pin2 and token while keeping AdminAddr fixed.
	if changed, err := c.ReloadState(); err != nil || !changed {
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
		if _, err := c.ReloadState(); err == nil {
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
	if changed, err := c.ReloadState(); err != nil || !changed {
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

	if changed, err := c.ReloadState(); err != nil || !changed {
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
	if changed, err := c.ReloadState(); err != nil || !changed {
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
	redactor := obs.NewLogStore(obs.LogStoreOptions{}).Redactor()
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
	redactor := obs.NewLogStore(obs.LogStoreOptions{}).Redactor()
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
	if err := c.SyncLogs(context.Background(), store); err == nil {
		t.Fatal("expected SyncLogs to fail on page 2")
	}
	if got := len(store.Entries()); got != 2 {
		t.Fatalf("entries after page 1 = %d, want 2", got)
	}
	if err := c.SyncLogs(context.Background(), store); err != nil {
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
		if got := SameAdminAddr(tc.a, tc.b); got != tc.want {
			t.Fatalf("SameAdminAddr(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
