package cli

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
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
		if err := os.WriteFile(p, []byte("  rdpbroker://file@1.2.3.4:3389?pin=0123\r\n"), 0o600); err != nil {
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
		if err := os.WriteFile(empty, []byte(" \r\n "), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ResolveLink(empty, "", false); err == nil {
			t.Fatal("expected error for empty link file")
		}
		if _, _, err := ResolveLink("", "  ", true); err == nil {
			t.Fatal("expected error for explicit empty -link")
		}
	})
}
