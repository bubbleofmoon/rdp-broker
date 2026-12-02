//go:build windows

package server

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestToWinLongPath(t *testing.T) {
	t.Run("short_local_path", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "short.dat")
		got, err := toWinLongPath(p)
		if err != nil {
			t.Fatalf("toWinLongPath(%q): %v", p, err)
		}
		if len(got) < 248 && strings.HasPrefix(got, `\\?\`) {
			t.Fatalf("short path got unexpected long prefix: %q", got)
		}
		if !filepath.IsAbs(got) {
			t.Fatalf("expected absolute path, got %q", got)
		}
	})

	t.Run("long_local_path_gets_extended_prefix", func(t *testing.T) {
		longLocal := `C:\` + strings.Repeat("segment\\", 35) + "file.dat"
		got, err := toWinLongPath(longLocal)
		if err != nil {
			t.Fatalf("toWinLongPath(%q): %v", longLocal, err)
		}
		want := `\\?\` + filepath.Clean(longLocal)
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("long_unc_path_gets_unc_extended_prefix", func(t *testing.T) {
		longUNC := `\\server\share\` + strings.Repeat("segment\\", 35) + "file.dat"
		got, err := toWinLongPath(longUNC)
		if err != nil {
			t.Fatalf("toWinLongPath(%q): %v", longUNC, err)
		}
		want := `\\?\UNC\server\share\` + strings.Repeat("segment\\", 35) + "file.dat"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("already_extended_path_preserved", func(t *testing.T) {
		ext := `\\?\C:\already\extended\path.dat`
		got, err := toWinLongPath(ext)
		if err != nil {
			t.Fatalf("toWinLongPath(%q): %v", ext, err)
		}
		if got != ext {
			t.Fatalf("got %q, want %q", got, ext)
		}
	})
}

func TestStripWinExtendedPrefixPreservesVolumeGUID(t *testing.T) {
	vol := `\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\dir\file.pem`
	if got := stripWinExtendedPrefix(vol); got != vol {
		t.Fatalf("stripWinExtendedPrefix(%q) = %q, want preserved volume GUID path", vol, got)
	}
	if got := stripWinExtendedPrefix(`\\?\C:\dir\file.pem`); got != `C:\dir\file.pem` {
		t.Fatalf("stripWinExtendedPrefix(drive) = %q, want C:\\dir\\file.pem", got)
	}
	if got := stripWinExtendedPrefix(`\\?\UNC\server\share\file.pem`); got != `\\server\share\file.pem` {
		t.Fatalf("stripWinExtendedPrefix(UNC) = %q, want \\\\server\\share\\file.pem", got)
	}
}
