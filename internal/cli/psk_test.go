package cli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

func TestResolvePSKPrecedenceAndFileErrors(t *testing.T) {
	t.Run("dev_default", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "")
		got, err := ResolvePSK("", DefaultDevPSK, false)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if string(got) != DefaultDevPSK {
			t.Fatalf("got %q, want %q", got, DefaultDevPSK)
		}
	})

	t.Run("env_overrides_default", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "from-env")
		got, err := ResolvePSK("", DefaultDevPSK, false)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if string(got) != "from-env" {
			t.Fatalf("got %q, want %q", got, "from-env")
		}
	})

	t.Run("explicit_flag_overrides_env", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "from-env")
		got, err := ResolvePSK("", "from-flag", true)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if string(got) != "from-flag" {
			t.Fatalf("got %q, want %q", got, "from-flag")
		}
	})

	t.Run("explicit_empty_flag_overrides_env_for_validation", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "from-env")
		got, err := ResolvePSK("", "", true)
		if err != nil {
			t.Fatalf("ResolvePSK: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("got %q, want empty slice", got)
		}
	})

	t.Run("file_overrides_flag_and_env_and_trims_trailing_whitespace", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "from-env")
		path := filepath.Join(t.TempDir(), "psk.txt")
		if err := os.WriteFile(path, []byte("from-file-secret \t\r\n\n"), 0o600); err != nil {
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
		t.Setenv("RDP_BROKER_PSK", "from-env")
		missing := filepath.Join(t.TempDir(), "missing.psk")
		if _, err := ResolvePSK(missing, "from-flag", true); err == nil {
			t.Fatal("expected error for missing psk-file")
		}
	})

	t.Run("empty_or_whitespace_psk_file_fails", func(t *testing.T) {
		for _, raw := range []string{"", "\n", "  \t\r\n"} {
			path := filepath.Join(t.TempDir(), "empty.psk")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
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
		pskStr := fs.String("psk", DefaultDevPSK, "")
		pskFile := fs.String("psk-file", "", "")
		if err := fs.Parse(args); err != nil {
			t.Fatalf("fs.Parse(%v): %v", args, err)
		}
		return fs, *pskFile, *pskStr
	}

	t.Run("explicit_default_psk_yields_to_env", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "from-env")
		fs, file, psk := parse("-psk", DefaultDevPSK)
		got, err := ResolvePSKFromFlagSet(fs, file, psk)
		if err != nil {
			t.Fatalf("ResolvePSKFromFlagSet: %v", err)
		}
		if string(got) != "from-env" {
			t.Fatalf("got %q, want %q", got, "from-env")
		}
	})

	t.Run("explicit_non_default_psk_overrides_env", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "from-env")
		fs, file, psk := parse("-psk", "from-flag")
		got, err := ResolvePSKFromFlagSet(fs, file, psk)
		if err != nil {
			t.Fatalf("ResolvePSKFromFlagSet: %v", err)
		}
		if string(got) != "from-flag" {
			t.Fatalf("got %q, want %q", got, "from-flag")
		}
	})

	t.Run("explicit_empty_psk_overrides_env_for_validation", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "from-env")
		fs, file, psk := parse("-psk", "")
		got, err := ResolvePSKFromFlagSet(fs, file, psk)
		if err != nil {
			t.Fatalf("ResolvePSKFromFlagSet: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("got %q, want empty slice", got)
		}
	})

	t.Run("explicit_default_psk_without_env_falls_back_to_default", func(t *testing.T) {
		t.Setenv("RDP_BROKER_PSK", "")
		fs, file, psk := parse("-psk", DefaultDevPSK)
		got, err := ResolvePSKFromFlagSet(fs, file, psk)
		if err != nil {
			t.Fatalf("ResolvePSKFromFlagSet: %v", err)
		}
		if string(got) != DefaultDevPSK {
			t.Fatalf("got %q, want %q", got, DefaultDevPSK)
		}
	})
}
