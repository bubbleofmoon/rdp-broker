package cli

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveAdminTokenFromFlagSet(t *testing.T) {
	t.Run("unset_returns_empty_not_explicit", func(t *testing.T) {
		t.Setenv(EnvAdminToken, "")
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fTok := fs.String("admin-token", "", "")
		fFile := fs.String("admin-token-file", "", "")
		if err := fs.Parse(nil); err != nil {
			t.Fatal(err)
		}
		tok, explicit, err := ResolveAdminTokenFromFlagSet(fs, *fFile, *fTok)
		if err != nil || explicit || tok != "" {
			t.Fatalf("unset token = (%q, %v, %v), want (\"\", false, nil)", tok, explicit, err)
		}
	})

	t.Run("precedence_file_over_flag_over_env", func(t *testing.T) {
		t.Setenv(EnvAdminToken, "env-tok\n")
		fsEnv := flag.NewFlagSet("test", flag.ContinueOnError)
		fTok := fsEnv.String("admin-token", "", "")
		fFile := fsEnv.String("admin-token-file", "", "")
		if err := fsEnv.Parse(nil); err != nil {
			t.Fatal(err)
		}
		tok, explicit, err := ResolveAdminTokenFromFlagSet(fsEnv, *fFile, *fTok)
		if err != nil || !explicit || tok != "env-tok" {
			t.Fatalf("env token = (%q, %v, %v), want (env-tok, true, nil)", tok, explicit, err)
		}

		fsFlag := flag.NewFlagSet("test", flag.ContinueOnError)
		fTok2 := fsFlag.String("admin-token", "", "")
		fFile2 := fsFlag.String("admin-token-file", "", "")
		if err := fsFlag.Parse([]string{"-admin-token", "flag-tok"}); err != nil {
			t.Fatal(err)
		}
		tok, explicit, err = ResolveAdminTokenFromFlagSet(fsFlag, *fFile2, *fTok2)
		if err != nil || !explicit || tok != "flag-tok" {
			t.Fatalf("flag token = (%q, %v, %v), want (flag-tok, true, nil)", tok, explicit, err)
		}

		tokPath := filepath.Join(t.TempDir(), "adm.tok")
		if err := os.WriteFile(tokPath, []byte("file-tok\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fsFile := flag.NewFlagSet("test", flag.ContinueOnError)
		fTok3 := fsFile.String("admin-token", "", "")
		fFile3 := fsFile.String("admin-token-file", "", "")
		if err := fsFile.Parse([]string{"-admin-token", "flag-tok", "-admin-token-file", tokPath}); err != nil {
			t.Fatal(err)
		}
		tok, explicit, err = ResolveAdminTokenFromFlagSet(fsFile, *fFile3, *fTok3)
		if err != nil || !explicit || tok != "file-tok" {
			t.Fatalf("file token = (%q, %v, %v), want (file-tok, true, nil)", tok, explicit, err)
		}
	})

	t.Run("errors_on_empty_or_missing_token_file", func(t *testing.T) {
		emptyPath := filepath.Join(t.TempDir(), "empty.tok")
		if err := os.WriteFile(emptyPath, []byte("  \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(nil, emptyPath, ""); err == nil {
			t.Fatal("expected error for empty -admin-token-file")
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(nil, filepath.Join(t.TempDir(), "missing.tok"), ""); err == nil {
			t.Fatal("expected error for missing -admin-token-file")
		}
	})
}

func TestSanitizeError(t *testing.T) {
	t.Parallel()

	if got := SanitizeError(nil, "tok", nil); got != "" {
		t.Fatalf("SanitizeError(nil) = %q, want empty", got)
	}
	got := SanitizeError(nil, "super-secret-token", errors.New("bad \x1b[31mmsg\x1b[0m Bearer super-secret-token"))
	if strings.Contains(got, "super-secret-token") || strings.Contains(got, "\x1b") {
		t.Fatalf("SanitizeError leaked secret or ANSI: %q", got)
	}
	if !strings.Contains(got, "msg") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("SanitizeError unexpected output: %q", got)
	}
}
