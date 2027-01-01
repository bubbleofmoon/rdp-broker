package clientcmd

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISanitizePostParseSecretsAndRejectDiagOutModes(t *testing.T) {
	t.Setenv("RDP_BROKER_PSK", "")
	t.Setenv("RDP_BROKER_ADMIN_TOKEN", "")
	t.Setenv("RDP_BROKER_LINK", "")

	const secretPSK = "inline-cli-secret-psk-987654"
	const secretTok = "inline-cli-secret-tok-123456"

	t.Run("post_parse_pin_error_redacts_psk", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runClient([]string{"-psk", secretPSK, "-pin", secretPSK}, &stdout, &stderr, nil); code == 0 {
			t.Fatal("expected non-zero exit")
		}
		if strings.Contains(stderr.String(), secretPSK) {
			t.Fatalf("stderr leaked inline PSK: %q", stderr.String())
		}
	})

	t.Run("post_parse_stop_error_redacts_admin_token", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runClient([]string{"-stop", "-admin-token", secretTok, "-admin", secretTok}, &stdout, &stderr, nil); code == 0 {
			t.Fatal("expected non-zero exit")
		}
		if strings.Contains(stderr.String(), secretTok) {
			t.Fatalf("stderr leaked inline admin token: %q", stderr.String())
		}
	})

	for _, flag := range []string{"-doctor", "-speedtest"} {
		t.Run("reject_diag_out_with_"+strings.TrimPrefix(flag, "-"), func(t *testing.T) {
			diagPath := filepath.Join(t.TempDir(), "diag.json")
			_, err := parseClientCLI([]string{
				flag,
				"-server", "127.0.0.1:1",
				"-socks", "127.0.0.1:0",
				"-insecure",
				"-psk", "diag-repro-psk",
				"-diag-out", diagPath,
			}, &bytes.Buffer{})
			if err == nil {
				t.Fatalf("parseClientCLI(%s -diag-out) succeeded, want error", flag)
			}
		})
	}
}
