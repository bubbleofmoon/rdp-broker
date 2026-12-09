package adminapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// ErrConflict indicates an HTTP 409 Conflict from an Admin API endpoint.
var ErrConflict = errors.New("admin API conflict")

// DecodeJSONBody decodes an optional JSON request body bounded by maxBytes,
// rejecting malformed JSON, oversized payloads, or trailing JSON content. An
// empty request body leaves dst untouched and returns nil.
func DecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if r.Body == nil {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	var body io.Reader
	if w != nil {
		body = http.MaxBytesReader(w, r.Body, maxBytes)
	} else {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
		if err != nil {
			return err
		}
		if int64(len(raw)) > maxBytes {
			return errors.New("http: request body too large")
		}
		body = bytes.NewReader(raw)
	}
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

// WriteError writes status and a JSON {"error": msg} payload with no-store
// caching headers.
func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, map[string]string{"error": msg})
}

// LogsQuery holds validated query parameters for GET /api/v1/logs.
type LogsQuery struct {
	Level    string
	Limit    int
	SinceSeq uint64
	Privacy  bool
}

// RequireReadOnlyMethod enforces GET or HEAD, writing 405 Method Not Allowed otherwise.
func RequireReadOnlyMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// RequirePostMethod enforces POST, writing 405 Method Not Allowed otherwise.
func RequirePostMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost {
		return true
	}
	w.Header().Set("Allow", "POST")
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	return false
}

// ValidLogQueryLevel reports whether raw is empty or a valid log query level.
func ValidLogQueryLevel(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "debug", "info", "warn", "warning", "error":
		return true
	default:
		return false
	}
}

// ParseOptionalBoolQuery parses an optional boolean query parameter ("", "0", "false", "1", "true").
func ParseOptionalBoolQuery(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, errors.New("invalid boolean query parameter")
	}
}

// ParseLogsQuery parses and validates level, limit, since_seq, and privacy query parameters.
func ParseLogsQuery(r *http.Request) (LogsQuery, error) {
	q := r.URL.Query()
	level := strings.TrimSpace(q.Get("level"))
	if !ValidLogQueryLevel(level) {
		return LogsQuery{}, errors.New("invalid level parameter")
	}
	limit := 0
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 0 {
			return LogsQuery{}, errors.New("invalid limit parameter")
		}
		limit = n
	}
	var sinceSeq uint64
	if rawSince := strings.TrimSpace(q.Get("since_seq")); rawSince != "" {
		n, err := strconv.ParseUint(rawSince, 10, 64)
		if err != nil {
			return LogsQuery{}, errors.New("invalid since_seq parameter")
		}
		sinceSeq = n
	}
	privacy, err := ParseOptionalBoolQuery(q.Get("privacy"))
	if err != nil {
		return LogsQuery{}, errors.New("invalid privacy parameter")
	}
	return LogsQuery{
		Level:    level,
		Limit:    limit,
		SinceSeq: sinceSeq,
		Privacy:  privacy,
	}, nil
}

// NormalizeLoopbackAddr rewrites wildcard listen hosts ("", "0.0.0.0", "::")
// to their loopback dial equivalents ("127.0.0.1" or "::1").
func NormalizeLoopbackAddr(addr string) string {
	trimmed := strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return trimmed
	}
	switch host {
	case "", "0.0.0.0":
		return net.JoinHostPort("127.0.0.1", port)
	case "::":
		return net.JoinHostPort("::1", port)
	default:
		return trimmed
	}
}
