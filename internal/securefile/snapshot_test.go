package securefile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestSnapshotRegularFileIdentity(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "image")
	if info, err := securefile.SnapshotRegularFile(target); err != nil || info != nil {
		t.Fatal("missing image must have an absent snapshot")
	}
	if _, err := securefile.SnapshotRegularFile(dir); err == nil {
		t.Fatal("directory accepted as an executable")
	}
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := securefile.CheckRegularFileSnapshot(target, nil); !errors.Is(err, securefile.ErrFileIdentityChanged) {
		t.Fatalf("missed newly present image: %v", err)
	}
	before, err := securefile.SnapshotRegularFile(target)
	if err != nil || before == nil {
		t.Fatalf("capture image: %v", err)
	}
	if err := securefile.CheckRegularFileSnapshot(target, before); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "other")
	if err := os.WriteFile(replacement, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(replacement, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, target); err != nil {
		t.Fatal(err)
	}
	if err := securefile.CheckRegularFileSnapshot(target, before); !errors.Is(err, securefile.ErrFileIdentityChanged) {
		t.Fatalf("missed a replacement with the same length and timestamp: %v", err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := securefile.CheckRegularFileSnapshot(target, before); !errors.Is(err, securefile.ErrFileIdentityChanged) {
		t.Fatalf("missed removed image: %v", err)
	}
}
