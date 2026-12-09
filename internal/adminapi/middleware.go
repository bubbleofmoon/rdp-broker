// Package adminapi provides shared loopback HTTP Admin API middleware,
// configuration validation, per-boot Bearer token generation, and atomic
// zero-secret runtime state file management.
package adminapi

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// GenerateToken returns a fresh 256-bit cryptographically random Bearer token
// encoded as 64 lowercase hexadecimal characters.
func GenerateToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate admin token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func parseAdminHostPort(adminAddr string) (host string, empty bool, err error) {
	addr := strings.TrimSpace(adminAddr)
	if addr == "" {
		return "", true, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false, fmt.Errorf("invalid -admin address %q: %w", adminAddr, err)
	}
	if !validPortString(port) {
		return "", false, fmt.Errorf("invalid -admin port %q", port)
	}
	return host, false, nil
}

// ValidateLoopbackAdminConfig validates that an admin listen address is either
// empty or binds strictly to a loopback host (127.0.0.1, ::1, or localhost).
func ValidateLoopbackAdminConfig(adminAddr string) error {
	host, empty, err := parseAdminHostPort(adminAddr)
	if err != nil || empty {
		return err
	}
	if !IsLoopbackHost(host) {
		return fmt.Errorf("non-loopback -admin %q is not allowed (must bind to loopback)", adminAddr)
	}
	return nil
}

// ValidateAdminConfig validates an admin listen address and Bearer token,
// returning whether the address binds strictly to loopback. Non-loopback binds
// require a non-empty token. An empty adminAddr returns (false, nil).
func ValidateAdminConfig(adminAddr, adminToken string) (loopbackOnly bool, err error) {
	host, empty, err := parseAdminHostPort(adminAddr)
	if err != nil || empty {
		return false, err
	}
	loopbackOnly = IsLoopbackHost(host)
	if !loopbackOnly && strings.TrimSpace(adminToken) == "" {
		return false, fmt.Errorf("non-loopback -admin %q requires a non-empty -admin-token", adminAddr)
	}
	return loopbackOnly, nil
}

func validPortString(port string) bool {
	if port == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}

// IsLoopbackHost reports whether host is "localhost" or a loopback IP literal.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// IsLoopbackRequestHost reports whether an HTTP Host header (with or without
// port) targets a loopback host, defeating browser DNS-rebinding attacks.
func IsLoopbackRequestHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	if strings.HasPrefix(h, "[") {
		if strings.HasSuffix(h, "]") {
			return IsLoopbackHost(h[1 : len(h)-1])
		}
		host, port, err := net.SplitHostPort(h)
		if err != nil || !validPortString(port) {
			return false
		}
		return IsLoopbackHost(host)
	}
	if strings.Count(h, ":") == 1 {
		host, port, err := net.SplitHostPort(h)
		if err != nil || !validPortString(port) {
			return false
		}
		return IsLoopbackHost(host)
	}
	return IsLoopbackHost(h)
}

// MiddlewareOptions configures loopback Host validation and Bearer token auth.
type MiddlewareOptions struct {
	LoopbackOnly bool
	Token        string
	// RequireTokenFunc optionally controls per-request whether Bearer auth is
	// enforced when Token is non-empty. A nil func requires Token on all routes.
	RequireTokenFunc func(r *http.Request) bool
}

// Middleware wraps next with loopback Host validation, constant-time Bearer
// token authentication, and application/json Content-Type checks on mutating
// requests.
func Middleware(opts MiddlewareOptions, next http.Handler) http.Handler {
	token := strings.TrimSpace(opts.Token)
	whitespaceOnlyToken := opts.Token != "" && token == ""
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if opts.LoopbackOnly && !IsLoopbackRequestHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if (!opts.LoopbackOnly && token == "") || whitespaceOnlyToken {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		needToken := token != "" && (opts.RequireTokenFunc == nil || opts.RequireTokenFunc(r))
		if needToken && !bearerTokenMatches(r.Header.Get("Authorization"), token) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if isMutatingMethod(r.Method) && !hasValidMutationContentType(r) {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isMutatingMethod(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}

func hasValidMutationContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return r.ContentLength == 0
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func bearerTokenMatches(authHeader, wantToken string) bool {
	const prefix = "Bearer "
	if len(authHeader) < len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return false
	}
	got := authHeader[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(wantToken)) == 1
}

// WriteJSON writes status and JSON-encodes v with no-store caching headers.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
