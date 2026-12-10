package adminapi

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
)

func TestHostLifecycleStateLeaseAndGracefulShutdown(t *testing.T) {
	t.Parallel()

	statePath := filepath.Join(t.TempDir(), "run", ClientStateFile)
	store := obs.NewLogStore(obs.LogStoreOptions{LevelString: "info"})
	entered := make(chan struct{})
	release := make(chan struct{})

	h, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: true,
		Token:        "host-lifecycle-token",
		StateFile:    statePath,
		BuildState: func(addr, scheme string) RuntimeState {
			return RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   addr,
				AdminScheme: scheme,
				Token:       "host-lifecycle-token",
				StartedAt:   time.Now().UTC(),
			}
		},
		LogStore: store,
		ErrorLog: log.New(io.Discard, "", 0),
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/slow", func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				<-release
				WriteJSON(w, http.StatusOK, map[string]bool{"done": true})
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

	if h.Addr() == nil {
		t.Fatal("Host.Addr() = nil after Start")
	}
	st, err := LookupLiveRuntimeState(statePath)
	if err != nil {
		t.Fatalf("LookupLiveRuntimeState: %v", err)
	}
	if st.AdminAddr != h.Addr().String() || st.AdminScheme != "http" || st.Token != "host-lifecycle-token" {
		t.Fatalf("unexpected RuntimeState: %+v", st)
	}

	// Second Host targeting the same StateFile must fail closed with ErrAlreadyRunning.
	dup, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: true,
		Token:        "dup-tok",
		StateFile:    statePath,
		BuildState: func(addr, scheme string) RuntimeState {
			return RuntimeState{PID: os.Getpid(), AdminAddr: addr, AdminScheme: scheme, Token: "dup-tok"}
		},
	})
	if err != nil {
		t.Fatalf("NewHost(dup): %v", err)
	}
	if serr := dup.Start(); !errors.Is(serr, ErrAlreadyRunning) {
		_ = dup.Close()
		t.Fatalf("dup.Start() err = %v, want ErrAlreadyRunning", serr)
	}

	// Start an inflight request and verify Close() waits for it via Shutdown(2s) + serve join.
	reqResult := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "http://"+h.Addr().String()+"/api/v1/slow", nil)
		req.Header.Set("Authorization", "Bearer host-lifecycle-token")
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			reqResult <- -1
			return
		}
		_ = resp.Body.Close()
		reqResult <- resp.StatusCode
	}()

	<-entered
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- h.Close()
	}()

	select {
	case cerr := <-closeDone:
		t.Fatalf("Host.Close returned before inflight request completed: %v", cerr)
	case <-time.After(60 * time.Millisecond):
	}
	close(release)

	if status := <-reqResult; status != http.StatusOK {
		t.Fatalf("inflight /api/v1/slow status = %d, want 200", status)
	}
	if cerr := <-closeDone; cerr != nil {
		t.Fatalf("Host.Close: %v", cerr)
	}
	// Idempotent second Close().
	if cerr := h.Close(); cerr != nil {
		t.Fatalf("second Host.Close: %v", cerr)
	}

	if _, serr := os.Stat(statePath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("state file still exists after Close: %v", serr)
	}
	if _, serr := os.Stat(statePath + ".lock"); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("lock file still exists after Close: %v", serr)
	}
}

func TestHostUnifiedLogsAndLogLevel(t *testing.T) {
	t.Parallel()

	for _, honorPrivacy := range []bool{true, false} {
		honorPrivacy := honorPrivacy
		name := "honor_privacy_false"
		if honorPrivacy {
			name = "honor_privacy_true"
		}
		t.Run(name, func(t *testing.T) {
			store := obs.NewLogStore(obs.LogStoreOptions{LevelString: "info"})
			store.Redactor().RegisterSecretString("secret-token-xyz")
			store.Logger("test").Info("connecting to target", "server_addr", "203.0.113.42:3389", "secret", "secret-token-xyz")

			var setCalls []string
			h, err := NewHost(HostConfig{
				Addr:         "127.0.0.1:0",
				LoopbackOnly: true,
				Token:        "logs-tok",
				LogStore:     store,
				HonorPrivacy: honorPrivacy,
				SetLogLevel: func(level string) error {
					setCalls = append(setCalls, level)
					return store.SetLevelString(level)
				},
			})
			if err != nil {
				t.Fatalf("NewHost: %v", err)
			}

			handler := h.Handler()

			// GET /api/v1/logs?privacy=true respects HonorPrivacy.
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/logs?privacy=true", nil)
			req.Header.Set("Authorization", "Bearer logs-tok")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/logs = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if strings.Contains(body, "secret-token-xyz") {
				t.Fatalf("logs leaked secret: %s", body)
			}
			if honorPrivacy && strings.Contains(body, "203.0.113.42") {
				t.Fatalf("HonorPrivacy=true did not mask server_addr IP: %s", body)
			}
			if !honorPrivacy && !strings.Contains(body, "203.0.113.42") {
				t.Fatalf("HonorPrivacy=false unexpectedly masked server_addr IP: %s", body)
			}

			// HEAD /api/v1/logs succeeds; POST returns 405; bad query returns 400.
			reqHead := httptest.NewRequest(http.MethodHead, "http://127.0.0.1:9090/api/v1/logs", nil)
			reqHead.Header.Set("Authorization", "Bearer logs-tok")
			recHead := httptest.NewRecorder()
			handler.ServeHTTP(recHead, reqHead)
			if recHead.Code != http.StatusOK {
				t.Fatalf("HEAD /api/v1/logs = %d, want 200", recHead.Code)
			}

			reqPostLogs := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/logs", nil)
			reqPostLogs.Header.Set("Authorization", "Bearer logs-tok")
			recPostLogs := httptest.NewRecorder()
			handler.ServeHTTP(recPostLogs, reqPostLogs)
			if recPostLogs.Code != http.StatusMethodNotAllowed {
				t.Fatalf("POST /api/v1/logs = %d, want 405", recPostLogs.Code)
			}

			reqBadQuery := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/logs?limit=-1", nil)
			reqBadQuery.Header.Set("Authorization", "Bearer logs-tok")
			recBadQuery := httptest.NewRecorder()
			handler.ServeHTTP(recBadQuery, reqBadQuery)
			if recBadQuery.Code != http.StatusBadRequest {
				t.Fatalf("bad limit query = %d, want 400", recBadQuery.Code)
			}

			// POST /api/v1/log-level returns {"ok": true, "level": ..., "log_level": ...}.
			reqLvl := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/log-level", strings.NewReader(`{"level":"DEBUG"}`))
			reqLvl.Header.Set("Authorization", "Bearer logs-tok")
			reqLvl.Header.Set("Content-Type", "application/json")
			recLvl := httptest.NewRecorder()
			handler.ServeHTTP(recLvl, reqLvl)
			if recLvl.Code != http.StatusOK {
				t.Fatalf("POST /api/v1/log-level = %d, want 200; body=%s", recLvl.Code, recLvl.Body.String())
			}
			var lvlOut struct {
				OK       bool   `json:"ok"`
				Level    string `json:"level"`
				LogLevel string `json:"log_level"`
			}
			if err := json.Unmarshal(recLvl.Body.Bytes(), &lvlOut); err != nil {
				t.Fatalf("decode log-level: %v", err)
			}
			if !lvlOut.OK || lvlOut.Level != "debug" || lvlOut.LogLevel != "debug" {
				t.Fatalf("unexpected log-level payload: %+v (raw=%s)", lvlOut, recLvl.Body.String())
			}
			if len(setCalls) != 1 || setCalls[0] != "DEBUG" {
				t.Fatalf("SetLogLevel calls = %v, want [DEBUG]", setCalls)
			}

			// Invalid level returns 400.
			reqBadLvl := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/log-level", strings.NewReader(`{"level":"trace"}`))
			reqBadLvl.Header.Set("Authorization", "Bearer logs-tok")
			reqBadLvl.Header.Set("Content-Type", "application/json")
			recBadLvl := httptest.NewRecorder()
			handler.ServeHTTP(recBadLvl, reqBadLvl)
			if recBadLvl.Code != http.StatusBadRequest {
				t.Fatalf("invalid level = %d, want 400", recBadLvl.Code)
			}
		})
	}
}

func TestHostMiddlewareNonLoopbackTLSAndFailClosed(t *testing.T) {
	t.Parallel()

	_, cert, _ := generateTestCASignedLeafCert(t, 91)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	// Non-loopback without Token or without TLSConfig must fail closed.
	if _, err := NewHost(HostConfig{
		Addr:         "0.0.0.0:0",
		LoopbackOnly: false,
		Token:        "",
		TLSConfig:    tlsCfg,
	}); err == nil {
		t.Fatal("expected NewHost non-loopback without token to fail")
	}
	if _, err := NewHost(HostConfig{
		Addr:         "0.0.0.0:0",
		LoopbackOnly: false,
		Token:        "valid-tok",
		TLSConfig:    nil,
	}); err == nil {
		t.Fatal("expected NewHost non-loopback without TLSConfig to fail")
	}

	// Non-loopback host wraps listener with TLS (MinVersion >= 1.2, ALPN http/1.1) and passes scheme="https" to BuildState.
	statePath := filepath.Join(t.TempDir(), ServerStateFile)
	h, err := NewHost(HostConfig{
		Addr:         "0.0.0.0:0",
		LoopbackOnly: false,
		Token:        "tls-host-tok",
		TLSConfig:    tlsCfg,
		StateFile:    statePath,
		ErrorLog:     log.New(io.Discard, "", 0),
		BuildState: func(addr, scheme string) RuntimeState {
			return RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   addr,
				AdminScheme: scheme,
				Token:       "tls-host-tok",
				StartedAt:   time.Now().UTC(),
			}
		},
		RequireTokenFunc: func(r *http.Request) bool {
			return r.URL.Path != "/api/v1/status"
		},
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
				WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			})
		},
	})
	if err != nil {
		t.Fatalf("NewHost(non-loopback): %v", err)
	}

	// Bind on 127.0.0.1:0 to avoid Windows Firewall prompts while testing non-loopback TLS wrapping.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	if err := h.StartWithListener(rawLn); err != nil {
		_ = rawLn.Close()
		t.Fatalf("StartWithListener: %v", err)
	}
	defer func() { _ = h.Close() }()

	st, err := LookupLiveRuntimeState(statePath)
	if err != nil {
		t.Fatalf("LookupLiveRuntimeState: %v", err)
	}
	if st.AdminScheme != "https" {
		t.Fatalf("RuntimeState.AdminScheme = %q, want https", st.AdminScheme)
	}

	// Plaintext HTTP must fail.
	if resp, err := (&http.Client{Timeout: time.Second}).Get("http://" + h.Addr().String() + "/api/v1/status"); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("plaintext HTTP succeeded against TLS host")
		}
	}

	// HTTPS succeeds with TLS >= 1.2 and http/1.1 ALPN.
	var negProto string
	var tlsVer uint16
	httpsClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2", "http/1.1"},
				VerifyConnection: func(cs tls.ConnectionState) error {
					negProto = cs.NegotiatedProtocol
					tlsVer = cs.Version
					return nil
				},
			},
		},
	}
	defer httpsClient.CloseIdleConnections()
	resp, err := httpsClient.Get("https://" + h.Addr().String() + "/api/v1/status")
	if err != nil {
		t.Fatalf("HTTPS GET /api/v1/status: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS GET /api/v1/status = %d, want 200", resp.StatusCode)
	}
	if tlsVer < tls.VersionTLS12 || negProto != "http/1.1" {
		t.Fatalf("TLS version=%#x ALPN=%q, want >=1.2 and http/1.1", tlsVer, negProto)
	}
}

func TestHostPerRequestWriteDeadlineAndOverride(t *testing.T) {
	t.Parallel()

	h, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: true,
		Token:        "deadline-tok",
		WriteTimeout: 80 * time.Millisecond,
		ErrorLog:     log.New(io.Discard, "", 0),
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/default-slow", func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(450 * time.Millisecond)
				WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
			})
			mux.HandleFunc("/api/v1/extended-slow", func(w http.ResponseWriter, r *http.Request) {
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Second))
				time.Sleep(250 * time.Millisecond)
				WriteJSON(w, http.StatusOK, map[string]bool{"extended": true})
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

	hc := &http.Client{Timeout: 3 * time.Second}
	defer hc.CloseIdleConnections()

	// Default route exceeding short WriteTimeout must fail before completing response.
	reqDefault, _ := http.NewRequest(http.MethodGet, "http://"+h.Addr().String()+"/api/v1/default-slow", nil)
	reqDefault.Header.Set("Authorization", "Bearer deadline-tok")
	if resp, err := hc.Do(reqDefault); err == nil {
		raw, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr == nil && resp.StatusCode == http.StatusOK && strings.Contains(string(raw), `"ok":true`) {
			t.Fatalf("expected /api/v1/default-slow to fail due to write deadline, got 200 %s", raw)
		}
	}

	// Extended route overriding its ResponseController write deadline must succeed.
	reqExt, _ := http.NewRequest(http.MethodGet, "http://"+h.Addr().String()+"/api/v1/extended-slow", nil)
	reqExt.Header.Set("Authorization", "Bearer deadline-tok")
	respExt, err := hc.Do(reqExt)
	if err != nil {
		t.Fatalf("GET /api/v1/extended-slow: %v", err)
	}
	defer respExt.Body.Close()
	if respExt.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/extended-slow = %d, want 200", respExt.StatusCode)
	}
	var out map[string]bool
	if err := json.NewDecoder(respExt.Body).Decode(&out); err != nil || !out["extended"] {
		t.Fatalf("unexpected extended response: out=%+v err=%v", out, err)
	}
}

func TestHostKeepAliveMiddlewareRejectionsRefreshWriteDeadline(t *testing.T) {
	t.Parallel()

	h, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: true,
		Token:        "ka-deadline-tok",
		WriteTimeout: 60 * time.Millisecond,
		ErrorLog:     log.New(io.Discard, "", 0),
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/ok", func(w http.ResponseWriter, r *http.Request) {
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

	hc := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
		},
	}
	defer hc.CloseIdleConnections()

	// 1. Prime keep-alive connection with an authenticated 200 OK.
	req1, _ := http.NewRequest(http.MethodGet, "http://"+h.Addr().String()+"/api/v1/ok", nil)
	req1.Header.Set("Authorization", "Bearer ka-deadline-tok")
	resp1, err := hc.Do(req1)
	if err != nil {
		t.Fatalf("initial GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("initial GET status = %d, want 200", resp1.StatusCode)
	}

	// Wait past request #1's 60ms write deadline while keep-alive socket stays idle (>5x headroom).
	time.Sleep(320 * time.Millisecond)

	// 2. Subsequent 401 and 415 Middleware rejections on the reused keep-alive socket
	// must receive a fresh write deadline and complete cleanly.
	req401, _ := http.NewRequest(http.MethodGet, "http://"+h.Addr().String()+"/api/v1/ok", nil)
	req401.Header.Set("Authorization", "Bearer wrong-tok")
	resp401, err := hc.Do(req401)
	if err != nil {
		t.Fatalf("reused keep-alive 401 request failed (stale write deadline?): %v", err)
	}
	_, _ = io.Copy(io.Discard, resp401.Body)
	_ = resp401.Body.Close()
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("401 status = %d, want 401", resp401.StatusCode)
	}

	req415, _ := http.NewRequest(http.MethodPost, "http://"+h.Addr().String()+"/api/v1/ok", strings.NewReader("{}"))
	req415.Header.Set("Authorization", "Bearer ka-deadline-tok")
	req415.Header.Set("Content-Type", "text/plain")
	resp415, err := hc.Do(req415)
	if err != nil {
		t.Fatalf("reused keep-alive 415 request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp415.Body)
	_ = resp415.Body.Close()
	if resp415.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("415 status = %d, want 415", resp415.StatusCode)
	}
}

func TestHostLoopbackOnlyValidatesAddrAndLogLevel500AndConcurrentClose(t *testing.T) {
	t.Parallel()

	// 1. LoopbackOnly=true must reject non-loopback or invalid listen addresses.
	for _, badAddr := range []string{"0.0.0.0:9090", ":9090", "[::]:9090", "192.168.1.5:9090", "127.0.0.1"} {
		if _, err := NewHost(HostConfig{
			Addr:         badAddr,
			LoopbackOnly: true,
			Token:        "tok",
		}); err == nil {
			t.Fatalf("NewHost(LoopbackOnly=true, Addr=%q) = nil error, want validation failure", badAddr)
		}
	}

	// 2. handleLogLevel returns 500 when both SetLogLevel and LogStore are nil.
	hNoLog, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: true,
		Token:        "no-log-tok",
	})
	if err != nil {
		t.Fatalf("NewHost(no logStore): %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/log-level", strings.NewReader(`{"level":"debug"}`))
	req.Header.Set("Authorization", "Bearer no-log-tok")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	hNoLog.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/v1/log-level with nil LogStore = %d, want 500", rec.Code)
	}

	// 3. Concurrent Close() callers both block until Shutdown + serve join + lease.Release() complete.
	statePath := filepath.Join(t.TempDir(), "run", ClientStateFile)
	entered := make(chan struct{})
	release := make(chan struct{})
	h, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: true,
		Token:        "concurrent-close-tok",
		StateFile:    statePath,
		BuildState: func(addr, scheme string) RuntimeState {
			return RuntimeState{
				PID:         os.Getpid(),
				AdminAddr:   addr,
				AdminScheme: scheme,
				Token:       "concurrent-close-tok",
				StartedAt:   time.Now().UTC(),
			}
		},
		ErrorLog: log.New(io.Discard, "", 0),
		RegisterRoutes: func(mux *http.ServeMux) {
			mux.HandleFunc("/api/v1/hold", func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				<-release
				WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
			})
		},
	})
	if err != nil {
		t.Fatalf("NewHost(concurrent close): %v", err)
	}
	if err := h.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		r, _ := http.NewRequest(http.MethodGet, "http://"+h.Addr().String()+"/api/v1/hold", nil)
		r.Header.Set("Authorization", "Bearer concurrent-close-tok")
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(r)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-entered

	c1Done := make(chan error, 1)
	c2Done := make(chan error, 1)
	go func() { c1Done <- h.Close() }()
	time.Sleep(30 * time.Millisecond)
	go func() { c2Done <- h.Close() }()

	select {
	case cerr := <-c1Done:
		t.Fatalf("Close() #1 returned early while request was blocked: %v", cerr)
	case cerr := <-c2Done:
		t.Fatalf("Close() #2 returned early while Close() #1 was shutting down: %v", cerr)
	case <-time.After(60 * time.Millisecond):
	}

	close(release)
	<-reqDone
	if cerr := <-c1Done; cerr != nil {
		t.Fatalf("Close() #1: %v", cerr)
	}
	if cerr := <-c2Done; cerr != nil {
		t.Fatalf("Close() #2: %v", cerr)
	}
	if _, serr := os.Stat(statePath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("state file still exists after concurrent Close(): %v", serr)
	}
}

type fakeAddrListener struct {
	addr   net.Addr
	closed atomic.Bool
}

func (f *fakeAddrListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (f *fakeAddrListener) Close() error {
	f.closed.Store(true)
	return nil
}
func (f *fakeAddrListener) Addr() net.Addr { return f.addr }

func TestHostStartWithListenerRejectsNonLoopbackAddrWhenLoopbackOnly(t *testing.T) {
	t.Parallel()

	h, err := NewHost(HostConfig{
		Addr:         "127.0.0.1:0",
		LoopbackOnly: true,
		Token:        "loopback-check-tok",
		ErrorLog:     log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	fakeLn := &fakeAddrListener{addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9090}}
	if err := h.StartWithListener(fakeLn); err == nil {
		t.Fatal("StartWithListener(non-loopback) succeeded with LoopbackOnly=true, want error")
	}
	if !fakeLn.closed.Load() {
		t.Fatal("expected StartWithListener to close rejected non-loopback listener")
	}
}
