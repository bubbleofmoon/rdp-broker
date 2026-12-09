package adminapi

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerateToken(t *testing.T) {
	t.Parallel()

	tok1, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken() #1: %v", err)
	}
	tok2, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken() #2: %v", err)
	}
	if len(tok1) != 64 {
		t.Fatalf("len(token) = %d, want 64 hex chars (256 bits)", len(tok1))
	}
	if _, err := hex.DecodeString(tok1); err != nil {
		t.Fatalf("token is not valid hex: %v", err)
	}
	if tok1 == tok2 {
		t.Fatalf("two generated tokens collided: %q", tok1)
	}
}

func TestValidateAdminConfigAndLoopbackHost(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		addr         string
		token        string
		wantLoopback bool
		wantErr      bool
	}{
		{name: "empty_addr", addr: "", token: "", wantLoopback: false},
		{name: "ipv4_loopback_no_token", addr: "127.0.0.1:0", token: "", wantLoopback: true},
		{name: "ipv6_loopback_no_token", addr: "[::1]:9090", token: "", wantLoopback: true},
		{name: "localhost_no_token", addr: "localhost:9090", token: "", wantLoopback: true},
		{name: "non_loopback_with_token", addr: "0.0.0.0:9090", token: "tok", wantLoopback: false},
		{name: "non_loopback_no_token", addr: "0.0.0.0:9090", token: "", wantErr: true},
		{name: "wildcard_colon_no_token", addr: ":9090", token: "", wantErr: true},
		{name: "ipv6_wildcard_no_token", addr: "[::]:9090", token: "", wantErr: true},
		{name: "lan_no_token", addr: "192.168.1.2:9090", token: "  ", wantErr: true},
		{name: "missing_port", addr: "127.0.0.1", token: "", wantErr: true},
		{name: "bad_port", addr: "127.0.0.1:99999", token: "", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotLoopback, err := ValidateAdminConfig(tc.addr, tc.token)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ValidateAdminConfig(%q, %q) succeeded, want error", tc.addr, tc.token)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateAdminConfig(%q, %q) = %v", tc.addr, tc.token, err)
			}
			if gotLoopback != tc.wantLoopback {
				t.Fatalf("loopback = %v, want %v", gotLoopback, tc.wantLoopback)
			}
		})
	}

	for _, good := range []string{"localhost", "LOCALHOST:8080", "127.0.0.1", "127.0.0.2:1234", "[::1]", "[::1]:8080"} {
		if !IsLoopbackRequestHost(good) {
			t.Fatalf("IsLoopbackRequestHost(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "evil.example", "evil.example:8080", "192.168.1.1:8080", "0.0.0.0:8080", "[::]:8080", "[::1]:99999", "localhost:bad"} {
		if IsLoopbackRequestHost(bad) {
			t.Fatalf("IsLoopbackRequestHost(%q) = true, want false", bad)
		}
	}

	for _, okAddr := range []string{"", "127.0.0.1:0", "[::1]:9090", "localhost:9090"} {
		if err := ValidateLoopbackAdminConfig(okAddr); err != nil {
			t.Fatalf("ValidateLoopbackAdminConfig(%q) = %v, want nil", okAddr, err)
		}
	}
	for _, badAddr := range []string{"0.0.0.0:9090", ":9090", "[::]:9090", "192.168.1.2:9090", "127.0.0.1", "127.0.0.1:99999"} {
		if err := ValidateLoopbackAdminConfig(badAddr); err == nil {
			t.Fatalf("ValidateLoopbackAdminConfig(%q) succeeded, want error", badAddr)
		}
	}
}

func TestMiddlewareHostBearerAndContentType(t *testing.T) {
	t.Parallel()

	const tok = "secret-bearer-token-0123456789"
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "yes"})
	})

	mw := Middleware(MiddlewareOptions{
		LoopbackOnly: true,
		Token:        tok,
	}, okHandler)

	// 1. Non-loopback Host header rejected with 403.
	req := httptest.NewRequest(http.MethodGet, "http://evil.example:9090/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback Host status = %d, want 403", rec.Code)
	}

	// 2. Missing / invalid Bearer rejected with 401 + WWW-Authenticate: Bearer.
	for _, auth := range []string{"", "Basic Zm9v", "Bearer wrong", "Bearer " + tok[:len(tok)-1]} {
		req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/status", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec = httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth=%q status = %d, want 401", auth, rec.Code)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
			t.Fatalf("WWW-Authenticate = %q, want Bearer", got)
		}
	}

	// 3. Mutating requests enforce application/json when body or Content-Type is present.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		// Non-JSON Content-Type rejected with 415.
		req = httptest.NewRequest(method, "http://127.0.0.1:9090/api/v1/log-level", strings.NewReader("level=debug"))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("%s form-urlencoded status = %d, want 415", method, rec.Code)
		}

		// Non-empty body with missing Content-Type rejected with 415.
		req = httptest.NewRequest(method, "http://127.0.0.1:9090/api/v1/log-level", strings.NewReader(`{"level":"debug"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec = httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("%s missing Content-Type with body status = %d, want 415", method, rec.Code)
		}

		// Empty body without Content-Type allowed (so read-only routes can still return 405).
		req = httptest.NewRequest(method, "http://127.0.0.1:9090/api/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec = httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s empty body status = %d, want 200", method, rec.Code)
		}

		// Valid application/json; charset=utf-8 allowed.
		req = httptest.NewRequest(method, "http://127.0.0.1:9090/api/v1/log-level", strings.NewReader(`{"level":"debug"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		rec = httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s valid json status = %d, want 200", method, rec.Code)
		}
	}

	// 4. WriteJSON sets expected headers and JSON body.
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["ok"] != "yes" {
		t.Fatalf("unexpected JSON response: %q (%v)", rec.Body.String(), err)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json...", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}

	// 5. RequireTokenFunc can exempt specific routes while still checking Host header.
	mwSelective := Middleware(MiddlewareOptions{
		LoopbackOnly: true,
		Token:        tok,
		RequireTokenFunc: func(r *http.Request) bool {
			return r.URL.Path != "/api/v1/status"
		},
	}, okHandler)

	req = httptest.NewRequest(http.MethodGet, "http://localhost:9090/api/v1/status", nil)
	rec = httptest.NewRecorder()
	mwSelective.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("exempted GET /api/v1/status without token = %d, want 200", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://localhost:9090/api/v1/link", nil)
	rec = httptest.NewRecorder()
	mwSelective.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("protected POST /api/v1/link without token = %d, want 401", rec.Code)
	}
}

func TestMethodAndLogQueryHelpers(t *testing.T) {
	t.Parallel()

	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(m, "http://127.0.0.1:9090/api/v1/status", nil)
		if !RequireReadOnlyMethod(rec, req) {
			t.Fatalf("RequireReadOnlyMethod(%s) = false, want true", m)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(m, "http://127.0.0.1:9090/api/v1/status", nil)
		if RequireReadOnlyMethod(rec, req) {
			t.Fatalf("RequireReadOnlyMethod(%s) = true, want false", m)
		}
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("RequireReadOnlyMethod(%s) status=%d Allow=%q", m, rec.Code, rec.Header().Get("Allow"))
		}
	}

	recPost := httptest.NewRecorder()
	if !RequirePostMethod(recPost, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/link", nil)) {
		t.Fatal("RequirePostMethod(POST) = false, want true")
	}
	recGet := httptest.NewRecorder()
	if RequirePostMethod(recGet, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/link", nil)) {
		t.Fatal("RequirePostMethod(GET) = true, want false")
	}
	if recGet.Code != http.StatusMethodNotAllowed || recGet.Header().Get("Allow") != "POST" {
		t.Fatalf("RequirePostMethod(GET) status=%d Allow=%q", recGet.Code, recGet.Header().Get("Allow"))
	}

	for _, lvl := range []string{"", "debug", "INFO", "warn", "warning", "error"} {
		if !ValidLogQueryLevel(lvl) {
			t.Fatalf("ValidLogQueryLevel(%q) = false, want true", lvl)
		}
	}
	for _, bad := range []string{"trace", "fatal", "bogus"} {
		if ValidLogQueryLevel(bad) {
			t.Fatalf("ValidLogQueryLevel(%q) = true, want false", bad)
		}
	}

	q, err := ParseLogsQuery(httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/logs?level=warn&limit=25&since_seq=42&privacy=true", nil))
	if err != nil {
		t.Fatalf("ParseLogsQuery valid: %v", err)
	}
	if q.Level != "warn" || q.Limit != 25 || q.SinceSeq != 42 || !q.Privacy {
		t.Fatalf("ParseLogsQuery got %+v", q)
	}
	for _, badURL := range []string{
		"http://127.0.0.1:9090/api/v1/logs?level=bogus",
		"http://127.0.0.1:9090/api/v1/logs?limit=-1",
		"http://127.0.0.1:9090/api/v1/logs?limit=abc",
		"http://127.0.0.1:9090/api/v1/logs?since_seq=-1",
		"http://127.0.0.1:9090/api/v1/logs?privacy=maybe",
	} {
		if _, err := ParseLogsQuery(httptest.NewRequest(http.MethodGet, badURL, nil)); err == nil {
			t.Fatalf("expected error for %s", badURL)
		}
	}
}

func TestNormalizeLoopbackAddr(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{in: ":9090", want: "127.0.0.1:9090"},
		{in: "0.0.0.0:9090", want: "127.0.0.1:9090"},
		{in: "[::]:9090", want: "[::1]:9090"},
		{in: "127.0.0.1:9090", want: "127.0.0.1:9090"},
		{in: "[::1]:9090", want: "[::1]:9090"},
		{in: "localhost:9090", want: "localhost:9090"},
		{in: "bad-addr", want: "bad-addr"},
	}
	for _, tc := range cases {
		if got := NormalizeLoopbackAddr(tc.in); got != tc.want {
			t.Fatalf("NormalizeLoopbackAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMiddlewareAndConfigFailClosedOnWhitespaceOrEmptyTokens(t *testing.T) {
	t.Parallel()

	called := false
	mw := Middleware(MiddlewareOptions{
		Token: "   \t\n ",
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "http://198.51.100.10:9090/api/v1/status", nil)
	req.RemoteAddr = "198.51.100.20:54321"
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatalf("non-loopback request with empty/whitespace server token = status %d (called=%v), want 401 and false", rec.Code, called)
	}

	if _, err := NewHost(HostConfig{Addr: "127.0.0.1:0", LoopbackOnly: true, Token: "   "}); err == nil {
		t.Fatal("NewHost accepted whitespace-only Token, want error")
	}
	if _, err := NewClient(ClientConfig{AdminAddr: "127.0.0.1:9090", Token: "   ", ExplicitToken: true}); err == nil {
		t.Fatal("NewClient accepted whitespace-only Token, want error")
	}
}
