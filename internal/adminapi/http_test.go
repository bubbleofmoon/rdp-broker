package adminapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeJSONBodyAndWriteError(t *testing.T) {
	t.Parallel()

	t.Run("empty_body_allowed_and_leaves_dst_untouched", func(t *testing.T) {
		type payload struct {
			Level string `json:"level"`
		}
		dst := payload{Level: "info"}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/log-level", nil)
		rec := httptest.NewRecorder()
		if err := DecodeJSONBody(rec, req, 1024, &dst); err != nil {
			t.Fatalf("DecodeJSONBody(nil body): %v", err)
		}
		if dst.Level != "info" {
			t.Fatalf("dst mutated on empty body: %+v", dst)
		}

		reqEmpty := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/log-level", strings.NewReader("  \n"))
		recEmpty := httptest.NewRecorder()
		if err := DecodeJSONBody(recEmpty, reqEmpty, 1024, &dst); err != nil {
			t.Fatalf("DecodeJSONBody(whitespace body): %v", err)
		}
	})

	t.Run("decodes_valid_json_and_rejects_trailing_or_oversized", func(t *testing.T) {
		var dst struct {
			Host string `json:"host"`
		}
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/link", strings.NewReader(`{"host":"vpn.example:3389"}`))
		rec := httptest.NewRecorder()
		if err := DecodeJSONBody(rec, req, 1024, &dst); err != nil {
			t.Fatalf("DecodeJSONBody(valid): %v", err)
		}
		if dst.Host != "vpn.example:3389" {
			t.Fatalf("dst.Host = %q, want vpn.example:3389", dst.Host)
		}

		reqTrail := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/link", strings.NewReader(`{"host":"a"}{"extra":1}`))
		if err := DecodeJSONBody(httptest.NewRecorder(), reqTrail, 1024, &dst); err == nil {
			t.Fatal("expected error on trailing JSON content")
		}

		reqBig := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/link", strings.NewReader(`{"host":"`+strings.Repeat("x", 200)+`"}`))
		if err := DecodeJSONBody(httptest.NewRecorder(), reqBig, 64, &dst); err == nil {
			t.Fatal("expected error when body exceeds maxBytes")
		}
	})

	t.Run("write_error_sets_headers_status_and_json_error", func(t *testing.T) {
		rec := httptest.NewRecorder()
		WriteError(rec, http.StatusConflict, "busy")
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
		var out map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("Unmarshal WriteError body: %v", err)
		}
		if out["error"] != "busy" {
			t.Fatalf("error = %q, want busy", out["error"])
		}
	})
}
