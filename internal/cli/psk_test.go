package cli

import (
	"bytes"
	"flag"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestResolvePSKPrecedenceAndFileErrors(t *testing.T) {
	t.Run("missing_psk_fails_closed", func(t *testing.T) {
		t.Setenv(EnvPSK, "")
		_, err := ResolvePSK("", "", false)
		if err == nil {
			t.Fatal("expected fail-closed error when no PSK is configured")
		}
		if !strings.Contains(err.Error(), "missing PSK") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("env_provides_psk_when_flag_and_file_unset", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		got, err := ResolvePSK("", "", false)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if string(got) != "from-env" {
			t.Fatalf("got %q, want %q", got, "from-env")
		}
	})

	t.Run("whitespace_only_env_rejected", func(t *testing.T) {
		for _, raw := range []string{"   ", "\t\n", " \r\n\t "} {
			t.Setenv(EnvPSK, raw)
			_, err := ResolvePSK("", "", false)
			if err == nil {
				t.Fatalf("expected error for whitespace-only %s=%q", EnvPSK, raw)
			}
			if !strings.Contains(err.Error(), "whitespace-only") || !strings.Contains(err.Error(), EnvPSK) {
				t.Fatalf("unexpected error for %s=%q: %v", EnvPSK, raw, err)
			}
		}
	})

	t.Run("non_whitespace_env_preserves_surrounding_spaces", func(t *testing.T) {
		t.Setenv(EnvPSK, " from-env ")
		got, err := ResolvePSK("", "", false)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if string(got) != " from-env " {
			t.Fatalf("got %q, want %q", got, " from-env ")
		}
	})

	t.Run("explicit_flag_overrides_env", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		got, err := ResolvePSK("", "from-flag", true)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if string(got) != "from-flag" {
			t.Fatalf("got %q, want %q", got, "from-flag")
		}
	})

	t.Run("explicit_empty_flag_overrides_env_and_fails_closed", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		if _, err := ResolvePSK("", "", true); err == nil {
			t.Fatal("expected error for explicit empty -psk even when RDP_BROKER_PSK is set")
		}
	})

	t.Run("file_overrides_flag_and_env_and_trims_trailing_whitespace", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		path := filepath.Join(t.TempDir(), "psk.txt")
		if err := securefile.WriteOwnerOnlyFile(path, []byte("from-file-secret \t\r\n\n")); err != nil {
			t.Fatal(err)
		}
		got, err := ResolvePSK(path, "from-flag", true)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if !bytes.Equal(got, []byte("from-file-secret")) {
			t.Fatalf("got %q, want %q", got, "from-file-secret")
		}
	})

	t.Run("missing_psk_file_fails", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		missing := filepath.Join(t.TempDir(), "missing.psk")
		if _, err := ResolvePSK(missing, "from-flag", true); err == nil {
			t.Fatal("expected error for missing psk-file")
		}
	})

	t.Run("empty_or_whitespace_psk_file_fails", func(t *testing.T) {
		for _, raw := range []string{"", "\n", "  \t\r\n"} {
			path := filepath.Join(t.TempDir(), "empty.psk")
			if err := securefile.WriteOwnerOnlyFile(path, []byte(raw)); err != nil {
				t.Fatal(err)
			}
			if _, err := ResolvePSK(path, "", false); err == nil {
				t.Fatalf("expected error for empty/whitespace psk-file %q", raw)
			}
		}
	})
}

func TestResolvePSKFromFlagSet(t *testing.T) {
	parse := func(args ...string) (*flag.FlagSet, string, string) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		pskStr := fs.String("psk", "", "")
		pskFile := fs.String("psk-file", "", "")
		if err := fs.Parse(args); err != nil {
			t.Fatalf("fs.Parse(%v): %v", args, err)
		}
		return fs, *pskFile, *pskStr
	}

	t.Run("omitted_flag_without_env_fails_closed", func(t *testing.T) {
		t.Setenv(EnvPSK, "")
		fs, file, psk := parse()
		if _, err := ResolvePSKFromFlagSet(fs, file, psk); err == nil {
			t.Fatal("expected error when -psk, -psk-file, and RDP_BROKER_PSK are all unset")
		}
	})

	t.Run("omitted_flag_uses_env", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		fs, file, psk := parse()
		got, err := ResolvePSKFromFlagSet(fs, file, psk)
		if err != nil {
			t.Fatalf("ResolvePSKFromFlagSet: %v", err)
		}
		if string(got) != "from-env" {
			t.Fatalf("got %q, want %q", got, "from-env")
		}
	})

	t.Run("explicit_psk_overrides_env", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		fs, file, psk := parse("-psk", "from-flag")
		got, err := ResolvePSKFromFlagSet(fs, file, psk)
		if err != nil {
			t.Fatalf("ResolvePSKFromFlagSet: %v", err)
		}
		if string(got) != "from-flag" {
			t.Fatalf("got %q, want %q", got, "from-flag")
		}
	})

	t.Run("explicit_empty_psk_overrides_env_and_fails", func(t *testing.T) {
		t.Setenv(EnvPSK, "from-env")
		fs, file, psk := parse("-psk", "")
		if _, err := ResolvePSKFromFlagSet(fs, file, psk); err == nil {
			t.Fatal("expected error for explicit empty -psk")
		}
	})

	t.Run("whitespace_only_env_fails_when_flags_omitted", func(t *testing.T) {
		t.Setenv(EnvPSK, " \t\n")
		fs, file, psk := parse()
		if _, err := ResolvePSKFromFlagSet(fs, file, psk); err == nil {
			t.Fatal("expected error for whitespace-only RDP_BROKER_PSK")
		}
	})
}
