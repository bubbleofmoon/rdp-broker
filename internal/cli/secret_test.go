package cli

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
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
		if err := securefile.WriteOwnerOnlyFile(tokPath, []byte("file-tok\r\n")); err != nil {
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
		if err := securefile.WriteOwnerOnlyFile(emptyPath, []byte("  \n")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(nil, emptyPath, ""); err == nil {
			t.Fatal("expected error for empty -admin-token-file")
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(nil, filepath.Join(t.TempDir(), "missing.tok"), ""); err == nil {
			t.Fatal("expected error for missing -admin-token-file")
		}
	})

	t.Run("trims_leading_and_trailing_whitespace_across_sources", func(t *testing.T) {
		parse := func(args ...string) (*flag.FlagSet, string, string) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fTok := fs.String("admin-token", "", "")
			fFile := fs.String("admin-token-file", "", "")
			if err := fs.Parse(args); err != nil {
				t.Fatalf("fs.Parse(%v): %v", args, err)
			}
			return fs, *fFile, *fTok
		}

		t.Setenv(EnvAdminToken, "  \t env-tok \r\n ")
		fsEnv, fileEnv, tokEnv := parse()
		tok, explicit, err := ResolveAdminTokenFromFlagSet(fsEnv, fileEnv, tokEnv)
		if err != nil || !explicit || tok != "env-tok" {
			t.Fatalf("env token = (%q, %v, %v), want (env-tok, true, nil)", tok, explicit, err)
		}

		fsFlag, fileFlag, tokFlag := parse("-admin-token", "  \t flag-tok \n ")
		tok, explicit, err = ResolveAdminTokenFromFlagSet(fsFlag, fileFlag, tokFlag)
		if err != nil || !explicit || tok != "flag-tok" {
			t.Fatalf("flag token = (%q, %v, %v), want (flag-tok, true, nil)", tok, explicit, err)
		}

		tokPath := filepath.Join(t.TempDir(), "adm-spaces.tok")
		if err := securefile.WriteOwnerOnlyFile(tokPath, []byte("  \t file-tok \r\n ")); err != nil {
			t.Fatal(err)
		}
		fsFile, fileVal, tokVal := parse("-admin-token-file", tokPath)
		tok, explicit, err = ResolveAdminTokenFromFlagSet(fsFile, fileVal, tokVal)
		if err != nil || !explicit || tok != "file-tok" {
			t.Fatalf("file token = (%q, %v, %v), want (file-tok, true, nil)", tok, explicit, err)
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

func TestSanitizeErrorAvoidsLogStoreAllocations(t *testing.T) {
	benignErr := errors.New("dial tcp 127.0.0.1:9090: connection refused")
	if allocs := testing.AllocsPerRun(50, func() {
		if got := SanitizeError(nil, "", benignErr); got != benignErr.Error() {
			t.Fatalf("SanitizeError(nil, '', err) = %q", got)
		}
	}); allocs != 0 {
		t.Fatalf("SanitizeError(nil, '', benignErr) allocs = %.1f, want 0", allocs)
	}

	// Token-seeded sanitization must not allocate a 1,000-entry LogStore ring buffer.
	tokenErr := errors.New("connection refused")
	allocs := testing.AllocsPerRun(50, func() {
		if got := SanitizeError(nil, "tok-12345678", tokenErr); got != "connection refused" {
			t.Fatalf("SanitizeError(nil, tok, err) = %q", got)
		}
	})
	if allocs > 25 {
		t.Fatalf("SanitizeError(nil, tok, err) allocs = %.1f, want <= 25 (no LogStore ring allocation)", allocs)
	}

	const runs = 50
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < runs; i++ {
		if got := SanitizeError(nil, "tok-12345678", tokenErr); got != "connection refused" {
			t.Fatalf("SanitizeError(nil, tok, err) = %q", got)
		}
	}
	runtime.ReadMemStats(&after)
	bytesPerCall := (after.TotalAlloc - before.TotalAlloc) / runs
	if bytesPerCall > 4096 {
		t.Fatalf("SanitizeError(nil, tok, err) allocated %d B/call, want <= 4096 B/call (no LogStore ring)", bytesPerCall)
	}
}

func TestResolveAdminTokenRejectsWhitespaceAndSymlinks(t *testing.T) {
	t.Run("whitespace_flag_and_env_rejected", func(t *testing.T) {
		t.Setenv(EnvAdminToken, "   \t  ")
		fs := flag.NewFlagSet("tok", flag.ContinueOnError)
		fTok := fs.String("admin-token", "", "")
		fFile := fs.String("admin-token-file", "", "")
		if err := fs.Parse(nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(fs, *fFile, *fTok); err == nil {
			t.Fatal("expected whitespace-only RDP_BROKER_ADMIN_TOKEN to be rejected")
		}

		t.Setenv(EnvAdminToken, "")
		fs2 := flag.NewFlagSet("tok2", flag.ContinueOnError)
		fTok2 := fs2.String("admin-token", "", "")
		fFile2 := fs2.String("admin-token-file", "", "")
		if err := fs2.Parse([]string{"-admin-token", "   "}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(fs2, *fFile2, *fTok2); err == nil {
			t.Fatal("expected whitespace-only -admin-token flag to be rejected")
		}
	})

	t.Run("symlink_secret_file_rejected", func(t *testing.T) {
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.tok")
		if err := securefile.WriteOwnerOnlyFile(realPath, []byte("secret-token\n")); err != nil {
			t.Fatal(err)
		}
		symPath := filepath.Join(dir, "sym.tok")
		if err := os.Symlink(realPath, symPath); err != nil {
			t.Skipf("os.Symlink unavailable: %v", err)
		}
		fs := flag.NewFlagSet("sym", flag.ContinueOnError)
		fTok := fs.String("admin-token", "", "")
		fFile := fs.String("admin-token-file", "", "")
		if err := fs.Parse([]string{"-admin-token-file", symPath}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(fs, *fFile, *fTok); err == nil {
			t.Fatal("expected symlinked -admin-token-file to be rejected")
		}
	})

	t.Run("permissive_secret_files_rejected", func(t *testing.T) {
		dir := t.TempDir()
		badPath := filepath.Join(dir, "bad.tok")
		if err := os.WriteFile(badPath, []byte("too-open-secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(badPath, 0o644)
		}
		fs := flag.NewFlagSet("perm", flag.ContinueOnError)
		fTok := fs.String("admin-token", "", "")
		fFile := fs.String("admin-token-file", "", "")
		if err := fs.Parse([]string{"-admin-token-file", badPath}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveAdminTokenFromFlagSet(fs, *fFile, *fTok); !errors.Is(err, securefile.ErrInsecurePermissions) {
			t.Fatalf("ResolveAdminTokenFromFlagSet(permissive file) = %v, want ErrInsecurePermissions", err)
		}
		if _, _, err := ResolveServerAdminTokenFromFlagSet(fs, *fFile, *fTok); !errors.Is(err, securefile.ErrInsecurePermissions) {
			t.Fatalf("ResolveServerAdminTokenFromFlagSet(permissive file) = %v, want ErrInsecurePermissions", err)
		}
	})
}

func TestSanitizeFlagSetOutputRedactsErrorAndOutput(t *testing.T) {
	t.Parallel()

	const cliSecret = "cli-inline-secret-9876"
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var rawBuf strings.Builder
	fs.SetOutput(&rawBuf)
	_ = fs.String("admin-token", "", "")
	var port int
	fs.IntVar(&port, "port", 0, "")

	parseErr := fs.Parse([]string{"-admin-token", cliSecret, "-port", cliSecret})
	if parseErr == nil {
		t.Fatal("expected parse error for non-int port")
	}

	var cleanOut strings.Builder
	sanitizedErr := SanitizeFlagSetOutput(parseErr, rawBuf.String(), &cleanOut, cliSecret)
	if sanitizedErr == nil {
		t.Fatal("expected non-nil sanitized error")
	}
	if strings.Contains(cleanOut.String(), cliSecret) {
		t.Fatalf("SanitizeFlagSetOutput leaked secret in flag output: %q", cleanOut.String())
	}
	if strings.Contains(sanitizedErr.Error(), cliSecret) {
		t.Fatalf("SanitizeFlagSetOutput leaked secret in returned error: %q", sanitizedErr.Error())
	}
}
