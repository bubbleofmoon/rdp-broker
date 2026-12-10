package cli

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestResolveLinkPrecedenceAndErrors(t *testing.T) {
	t.Run("none_when_unset", func(t *testing.T) {
		t.Setenv(EnvLink, "")
		got, src, err := ResolveLink("", "", false)
		if err != nil || got != "" || src != LinkSourceNone {
			t.Fatalf("got=(%q,%v,%v), want empty LinkSourceNone", got, src, err)
		}
	})

	t.Run("env_then_flag_then_file", func(t *testing.T) {
		t.Setenv(EnvLink, "rdpbroker://env@1.2.3.4:3389?pin=0123\n")
		got, src, err := ResolveLink("", "", false)
		if err != nil || src != LinkSourceEnv || got != "rdpbroker://env@1.2.3.4:3389?pin=0123" {
			t.Fatalf("env resolve = (%q,%v,%v)", got, src, err)
		}

		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		lf := fs.String("link", "", "")
		lfile := fs.String("link-file", "", "")
		if err := fs.Parse([]string{"-link", "rdpbroker://flag@1.2.3.4:3389?pin=0123"}); err != nil {
			t.Fatal(err)
		}
		got, src, err = ResolveLinkFromFlagSet(fs, *lfile, *lf)
		if err != nil || src != LinkSourceFlag || got != "rdpbroker://flag@1.2.3.4:3389?pin=0123" {
			t.Fatalf("flag resolve = (%q,%v,%v)", got, src, err)
		}

		p := filepath.Join(t.TempDir(), "broker.link")
		if err := securefile.WriteOwnerOnlyFile(p, []byte("  rdpbroker://file@1.2.3.4:3389?pin=0123\r\n")); err != nil {
			t.Fatal(err)
		}
		got, src, err = ResolveLink(p, "rdpbroker://flag@1.2.3.4:3389?pin=0123", true)
		if err != nil || src != LinkSourceFile || got != "rdpbroker://file@1.2.3.4:3389?pin=0123" {
			t.Fatalf("file resolve = (%q,%v,%v)", got, src, err)
		}
	})

	t.Run("rejects_missing_or_empty", func(t *testing.T) {
		if _, _, err := ResolveLink(filepath.Join(t.TempDir(), "missing"), "", false); err == nil {
			t.Fatal("expected error for missing link file")
		}
		empty := filepath.Join(t.TempDir(), "empty.link")
		if err := securefile.WriteOwnerOnlyFile(empty, []byte(" \r\n ")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveLink(empty, "", false); err == nil {
			t.Fatal("expected error for empty link file")
		}
		if _, _, err := ResolveLink("", "  ", true); err == nil {
			t.Fatal("expected error for explicit empty -link")
		}
	})

	t.Run("rejects_insecure_oversized_or_symlink_link_file", func(t *testing.T) {
		dir := t.TempDir()
		badPerms := filepath.Join(dir, "bad-perms.link")
		if err := os.WriteFile(badPerms, []byte("rdpbroker://file@1.2.3.4:3389?pin=0123\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		checkPerms := true
		if runtime.GOOS != "windows" {
			if err := os.Chmod(badPerms, 0o644); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(badPerms); err != nil || info.Mode().Perm()&0o077 == 0 {
				checkPerms = false
			}
		}
		if checkPerms {
			if _, _, err := ResolveLink(badPerms, "", false); !errors.Is(err, securefile.ErrInsecurePermissions) {
				t.Fatalf("ResolveLink(insecure) err = %v, want ErrInsecurePermissions", err)
			}
		}

		oversized := filepath.Join(dir, "oversized.link")
		payload := "rdpbroker://file@1.2.3.4:3389?pin=0123#" + strings.Repeat("a", proto.MaxLinkFileBytes) + "\n"
		if err := securefile.WriteOwnerOnlyFile(oversized, []byte(payload)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveLink(oversized, "", false); !errors.Is(err, securefile.ErrFileTooLarge) {
			t.Fatalf("ResolveLink(oversized) err = %v, want ErrFileTooLarge", err)
		}

		realFile := filepath.Join(dir, "real.link")
		if err := securefile.WriteOwnerOnlyFile(realFile, []byte("rdpbroker://file@1.2.3.4:3389?pin=0123\n")); err != nil {
			t.Fatal(err)
		}
		sym := filepath.Join(dir, "sym.link")
		if err := os.Symlink(realFile, sym); err == nil {
			if _, _, err := ResolveLink(sym, "", false); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("ResolveLink(symlink) err = %v, want ErrSymlink", err)
			}
		}
	})

	t.Run("strips_leading_utf8_bom_across_sources", func(t *testing.T) {
		const wantLink = "rdpbroker://bom@1.2.3.4:3389?pin=0123"
		t.Setenv(EnvLink, "\xef\xbb\xbf"+wantLink+"\r\n")
		got, src, err := ResolveLink("", "", false)
		if err != nil || src != LinkSourceEnv || got != wantLink {
			t.Fatalf("ResolveLink(env BOM) = (%q, %v, %v), want (%q, LinkSourceEnv, nil)", got, src, err, wantLink)
		}

		bomFile := filepath.Join(t.TempDir(), "bom.link")
		if err := securefile.WriteOwnerOnlyFile(bomFile, []byte("\xef\xbb\xbf"+wantLink+"\n")); err != nil {
			t.Fatal(err)
		}
		got, src, err = ResolveLink(bomFile, "", false)
		if err != nil || src != LinkSourceFile || got != wantLink {
			t.Fatalf("ResolveLink(file BOM) = (%q, %v, %v), want (%q, LinkSourceFile, nil)", got, src, err, wantLink)
		}

		if _, _, err := ResolveLink("", "\xef\xbb\xbf  ", true); err == nil {
			t.Fatal("expected explicit BOM-only -link to fail closed")
		}
	})
}
