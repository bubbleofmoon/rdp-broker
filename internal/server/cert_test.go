package server

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveServerCert(t *testing.T) {
	t.Run("ephemeral_cert_does_not_write_files", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		cert, pin, err := resolveServerCert(Config{PSK: []byte("psk")})
		if err != nil {
			t.Fatalf("resolveServerCert: %v", err)
		}
		if len(cert.Certificate) == 0 || pin == ([32]byte{}) {
			t.Fatal("expected non-empty ephemeral cert and pin")
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("ephemeral cert wrote files: %v", entries)
		}
	})

	t.Run("auto_persist_reuse_and_errors", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")

		_, pin1, err := resolveServerCert(Config{
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		})
		if err != nil {
			t.Fatalf("first auto persist: %v", err)
		}
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("Stat key: %v", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("key mode = %#o, want 0600", info.Mode().Perm())
		}

		_, pin2, err := resolveServerCert(Config{
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		})
		if err != nil {
			t.Fatalf("reuse auto persist: %v", err)
		}
		if pin1 != pin2 {
			t.Fatalf("reused pin = %s, want %s", pin2, pin1)
		}

		// Directory path as AutoCertFile fails.
		if _, _, err := resolveServerCert(Config{
			AutoCertFile: dir,
			AutoKeyFile:  keyPath,
		}); err == nil {
			t.Fatal("expected error when AutoCertFile is a directory")
		}

		// Incomplete pair on disk fails without regenerating.
		if err := os.Remove(keyPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := resolveServerCert(Config{
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		}); err == nil {
			t.Fatal("expected error for incomplete persisted cert pair")
		}
	})

	t.Run("explicit_pair_and_missing_file", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		_, pin1, err := resolveServerCert(Config{
			AutoCertFile: certPath,
			AutoKeyFile:  keyPath,
		})
		if err != nil {
			t.Fatal(err)
		}

		_, pin2, err := resolveServerCert(Config{
			CertFile: certPath,
			KeyFile:  keyPath,
		})
		if err != nil {
			t.Fatalf("load explicit pair: %v", err)
		}
		if pin1 != pin2 {
			t.Fatalf("explicit pin = %s, want %s", pin2, pin1)
		}

		if _, _, err := resolveServerCert(Config{
			CertFile: filepath.Join(dir, "missing.pem"),
			KeyFile:  keyPath,
		}); err == nil {
			t.Fatal("expected error for missing explicit cert file")
		}
	})
}
