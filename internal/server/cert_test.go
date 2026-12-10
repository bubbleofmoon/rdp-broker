package server

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func TestVerifyAutoCertFileUnchangedRejectsReplacement(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	content := []byte("same size and modification time")
	if err := securefile.WriteOwnerOnlyFile(path, content); err != nil {
		t.Fatal(err)
	}
	before, err := statAutoCertFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(dir, "original.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := verifyAutoCertFileUnchanged(path, before, len(content)); !errors.Is(err, securefile.ErrFileIdentityChanged) {
		t.Fatalf("verify replaced file = %v, want ErrFileIdentityChanged", err)
	}
}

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

	t.Run("explicit_combined_pem_bundle", func(t *testing.T) {
		dir := t.TempDir()
		_, der, priv, err := generateSelfSignedCert()
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		bundle := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})...,
		)
		bundlePath := filepath.Join(dir, "bundle.pem")
		if err := securefile.WriteOwnerOnlyFile(bundlePath, bundle); err != nil {
			t.Fatal(err)
		}

		pin, err := ResolveCertPin(Config{
			PSK:      []byte("psk"),
			CertFile: bundlePath,
			KeyFile:  bundlePath,
		})
		if err != nil {
			t.Fatalf("ResolveCertPin combined PEM bundle: %v", err)
		}
		if want := proto.CertPinFromDER(der); pin != want {
			t.Fatalf("combined bundle pin = %s, want %s", pin, want)
		}
	})
}

func TestWriteCertPairAtomicRollback(t *testing.T) {
	_, der, priv, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert: %v", err)
	}

	assertDirEmpty := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%q): %v", dir, err)
		}
		if len(entries) != 0 {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("expected %q to have no leftover files, got %v", dir, names)
		}
	}

	t.Run("first_replace_post_rename_sync_failure_cleans_cert_and_temps", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			if err := securefile.ReplaceFileDurable(tmp, dst); err != nil {
				return err
			}
			return errors.New("simulated syncDir failure after cert rename")
		})
		if err == nil {
			t.Fatal("expected error")
		}
		assertDirEmpty(t, dir)
	})

	t.Run("second_replace_pre_rename_failure_rolls_back_cert", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		calls := 0
		err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			calls++
			if calls == 1 {
				return securefile.ReplaceFileDurable(tmp, dst)
			}
			return errors.New("simulated key rename failure")
		})
		if err == nil {
			t.Fatal("expected error")
		}
		assertDirEmpty(t, dir)
	})

	t.Run("second_replace_post_rename_sync_failure_removes_both_cert_and_key", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		calls := 0
		err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			calls++
			if err := securefile.ReplaceFileDurable(tmp, dst); err != nil {
				return err
			}
			if calls == 2 {
				return errors.New("simulated syncDir failure after key rename")
			}
			return nil
		})
		if err == nil {
			t.Fatal("expected error")
		}
		assertDirEmpty(t, dir)
	})

	t.Run("second_replace_failure_restores_existing_pair", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		origCert := []byte("ORIGINAL-CERT")
		origKey := []byte("ORIGINAL-KEY")
		if err := os.WriteFile(certPath, origCert, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			calls++
			if dst == keyPath && calls == 2 {
				if err := securefile.ReplaceFileDurable(tmp, dst); err != nil {
					return err
				}
				return errors.New("simulated syncDir failure after key overwrite")
			}
			return securefile.ReplaceFileDurable(tmp, dst)
		})
		if err == nil {
			t.Fatal("expected error")
		}
		gotCert, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatalf("ReadFile(cert): %v", err)
		}
		gotKey, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatalf("ReadFile(key): %v", err)
		}
		if !bytes.Equal(gotCert, origCert) {
			t.Fatalf("cert not restored: got %q, want %q", gotCert, origCert)
		}
		if !bytes.Equal(gotKey, origKey) {
			t.Fatalf("key not restored: got %q, want %q", gotKey, origKey)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("restored key mode = %#o, want 0600", info.Mode().Perm())
			}
		}
		if _, err := os.Stat(certPath + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cert lock file still exists after failure: err=%v", err)
		}
	})

	t.Run("pre_rename_cert_failure_does_not_touch_existing_pair", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		origCert := []byte("ORIGINAL-CERT")
		origKey := []byte("ORIGINAL-KEY")
		if err := os.WriteFile(certPath, origCert, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
			t.Fatal(err)
		}
		primaryErr := errors.New("simulated pre-rename cert failure")
		calls := 0
		err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			calls++
			return primaryErr
		})
		if !errors.Is(err, primaryErr) {
			t.Fatalf("err = %v, want %v", err, primaryErr)
		}
		if calls != 1 {
			t.Fatalf("replaceFn calls = %d, want 1 (must not roll back untouched files)", calls)
		}
		if got, _ := os.ReadFile(certPath); !bytes.Equal(got, origCert) {
			t.Fatalf("cert modified: got %q, want %q", got, origCert)
		}
		if got, _ := os.ReadFile(keyPath); !bytes.Equal(got, origKey) {
			t.Fatalf("key modified: got %q, want %q", got, origKey)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("expected only cert.pem and key.pem, got %d entries", len(entries))
		}
	})

	t.Run("pre_rename_key_failure_does_not_overwrite_existing_key", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		origCert := []byte("ORIGINAL-CERT")
		origKey := []byte("ORIGINAL-KEY")
		if err := os.WriteFile(certPath, origCert, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
			t.Fatal(err)
		}
		primaryErr := errors.New("simulated pre-rename key failure")
		calls := 0
		err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			calls++
			if calls == 2 {
				return primaryErr
			}
			return securefile.ReplaceFileDurable(tmp, dst)
		})
		if !errors.Is(err, primaryErr) {
			t.Fatalf("err = %v, want %v", err, primaryErr)
		}
		if calls != 3 {
			t.Fatalf("replaceFn calls = %d, want 3 (replace cert, fail key pre-rename, restore cert only)", calls)
		}
		if got, _ := os.ReadFile(certPath); !bytes.Equal(got, origCert) {
			t.Fatalf("cert not restored: got %q, want %q", got, origCert)
		}
		if got, _ := os.ReadFile(keyPath); !bytes.Equal(got, origKey) {
			t.Fatalf("key unexpectedly modified: got %q, want %q", got, origKey)
		}
	})

	t.Run("rollback_restore_failure_is_joined_with_primary_error", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		if err := os.WriteFile(certPath, []byte("ORIGINAL-CERT"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, []byte("ORIGINAL-KEY"), 0o600); err != nil {
			t.Fatal(err)
		}
		primaryErr := errors.New("simulated syncDir failure after key overwrite")
		rollbackCertErr := errors.New("simulated cert rollback failure")
		rollbackKeyErr := errors.New("simulated key rollback failure")
		calls := 0
		err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
			calls++
			switch calls {
			case 1:
				return securefile.ReplaceFileDurable(tmp, dst)
			case 2:
				if err := securefile.ReplaceFileDurable(tmp, dst); err != nil {
					return err
				}
				return primaryErr
			case 3:
				return rollbackCertErr
			case 4:
				return rollbackKeyErr
			default:
				return errors.New("unexpected extra replaceFn call")
			}
		})
		if !errors.Is(err, primaryErr) {
			t.Fatalf("err = %v, want primaryErr joined", err)
		}
		if !errors.Is(err, rollbackCertErr) {
			t.Fatalf("err = %v, want rollbackCertErr joined", err)
		}
		if !errors.Is(err, rollbackKeyErr) {
			t.Fatalf("err = %v, want rollbackKeyErr joined", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("expected no leftover restore temp or lock files, got %d entries", len(entries))
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("rollback_remove_failure_is_joined_with_primary_error", func(t *testing.T) {
			dir := t.TempDir()
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			certPath := filepath.Join(dir, "cert.pem")
			keyPath := filepath.Join(dir, "key.pem")
			primaryErr := errors.New("simulated key rename failure")
			calls := 0
			err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
				calls++
				if calls == 1 {
					return securefile.ReplaceFileDurable(tmp, dst)
				}
				if err := os.Chmod(dir, 0o500); err != nil {
					return err
				}
				return primaryErr
			})
			if !errors.Is(err, primaryErr) {
				t.Fatalf("err = %v, want primaryErr", err)
			}
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("err = %v, want rollback os.Remove permission error joined", err)
			}
		})
	}

	t.Run("lock_contention_prevents_concurrent_write_and_cleans_lock", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		origCert := []byte("ORIGINAL-CERT")
		origKey := []byte("ORIGINAL-KEY")
		if err := os.WriteFile(certPath, origCert, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
			t.Fatal(err)
		}
		lock, err := securefile.AcquireFileLock(certPath + ".lock")
		if err != nil {
			t.Fatalf("AcquireFileLock: %v", err)
		}
		err = writeCertPairAtomicWith(certPath, keyPath, der, priv, securefile.ReplaceFileDurable)
		if !errors.Is(err, securefile.ErrLockContention) {
			_ = lock.Release()
			t.Fatalf("writeCertPairAtomicWith under contention = %v, want ErrLockContention", err)
		}
		if got, _ := os.ReadFile(certPath); !bytes.Equal(got, origCert) {
			_ = lock.Release()
			t.Fatalf("cert modified under lock contention")
		}
		if got, _ := os.ReadFile(keyPath); !bytes.Equal(got, origKey) {
			_ = lock.Release()
			t.Fatalf("key modified under lock contention")
		}
		if err := lock.Release(); err != nil {
			t.Fatalf("lock.Release: %v", err)
		}
		if err := writeCertPairAtomicWith(certPath, keyPath, der, priv, securefile.ReplaceFileDurable); err != nil {
			t.Fatalf("writeCertPairAtomicWith after release: %v", err)
		}
		if _, err := os.Stat(certPath + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cert lock file still exists after success: err=%v", err)
		}
	})
}

func TestLoadOrPersistCertLockAndCollision(t *testing.T) {
	t.Run("rejects_cert_key_and_lock_path_collisions_without_modifying_key", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		lockCollisionKey := certPath + ".lock"
		sentinel := []byte("DO-NOT-DELETE-EXISTING-KEY")
		if err := os.WriteFile(lockCollisionKey, sentinel, 0o600); err != nil {
			t.Fatal(err)
		}

		_, der, priv, err := generateSelfSignedCert()
		if err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			cert string
			key  string
		}{
			{name: "same_path", cert: certPath, key: certPath},
			{name: "lock_collision", cert: certPath, key: lockCollisionKey},
			{name: "unclean_lock_collision", cert: dir + string(filepath.Separator) + "." + string(filepath.Separator) + "cert.pem", key: lockCollisionKey},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, _, err := loadOrPersistCert(tc.cert, tc.key); err == nil {
					t.Fatalf("loadOrPersistCert(%q, %q) succeeded, want collision error", tc.cert, tc.key)
				}
				if err := writeCertPairAtomicWith(tc.cert, tc.key, der, priv, securefile.ReplaceFileDurable); err == nil {
					t.Fatalf("writeCertPairAtomicWith(%q, %q) succeeded, want collision error", tc.cert, tc.key)
				}
			})
		}

		got, err := os.ReadFile(lockCollisionKey)
		if err != nil {
			t.Fatalf("sentinel file removed or unreadable: %v", err)
		}
		if !bytes.Equal(got, sentinel) {
			t.Fatalf("sentinel modified: got %q, want %q", got, sentinel)
		}
	})

	t.Run("concurrent_first_start_produces_identical_pin", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")

		const workers = 6
		start := make(chan struct{})
		type result struct {
			pin proto.CertPin
			err error
		}
		results := make(chan result, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, pin, err := loadOrPersistCert(certPath, keyPath)
				results <- result{pin: pin, err: err}
			}()
		}
		close(start)
		wg.Wait()
		close(results)

		var wantPin proto.CertPin
		for res := range results {
			if res.err != nil {
				t.Fatalf("concurrent loadOrPersistCert error: %v", res.err)
			}
			if res.pin == (proto.CertPin{}) {
				t.Fatal("concurrent loadOrPersistCert returned zero pin")
			}
			if wantPin == (proto.CertPin{}) {
				wantPin = res.pin
			} else if res.pin != wantPin {
				t.Fatalf("concurrent CertPin mismatch: got %s, want %s", res.pin, wantPin)
			}
		}
		if _, diskPin, err := loadKeyPair(certPath, keyPath); err != nil {
			t.Fatalf("loadKeyPair: %v", err)
		} else if diskPin != wantPin {
			t.Fatalf("on-disk CertPin = %s, want %s", diskPin, wantPin)
		}
		if _, err := os.Stat(certPath + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cert lock file still exists: err=%v", err)
		}
	})

	t.Run("waits_for_in_flight_first_start_and_loads_persisted_pin", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")

		_, der, priv, err := generateSelfSignedCert()
		if err != nil {
			t.Fatal(err)
		}
		wantPin := proto.CertPinFromDER(der)
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

		lock, err := securefile.AcquireFileLock(certPath + ".lock")
		if err != nil {
			t.Fatalf("AcquireFileLock: %v", err)
		}
		defer func() { _ = lock.Release() }()

		type result struct {
			pin proto.CertPin
			err error
		}
		done := make(chan result, 1)
		go func() {
			_, pin, err := loadOrPersistCert(certPath, keyPath)
			done <- result{pin: pin, err: err}
		}()

		select {
		case res := <-done:
			t.Fatalf("loadOrPersistCert returned while lock was held: pin=%s err=%v", res.pin, res.err)
		case <-time.After(50 * time.Millisecond):
		}

		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := lock.Release(); err != nil {
			t.Fatalf("lock.Release: %v", err)
		}

		res := <-done
		if res.err != nil {
			t.Fatalf("loadOrPersistCert after lock release: %v", res.err)
		}
		if res.pin != wantPin {
			t.Fatalf("loaded pin = %s, want %s", res.pin, wantPin)
		}
	})

	t.Run("existing_pair_waits_for_writer_lock", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")

		_, wantPin, err := loadOrPersistCert(certPath, keyPath)
		if err != nil {
			t.Fatalf("initial loadOrPersistCert: %v", err)
		}

		// Hold the lock file externally; loading must serialize under lock
		// so an uncommitted or rolling-back writer's pin cannot be observed.
		lock, err := securefile.AcquireFileLock(certPath + ".lock")
		if err != nil {
			t.Fatalf("AcquireFileLock: %v", err)
		}
		released := false
		defer func() {
			if !released {
				_ = lock.Release()
			}
		}()

		done := make(chan proto.CertPin, 1)
		errCh := make(chan error, 1)
		go func() {
			_, pin, err := loadOrPersistCert(certPath, keyPath)
			if err != nil {
				errCh <- err
				return
			}
			done <- pin
		}()

		select {
		case err := <-errCh:
			t.Fatalf("loadOrPersistCert failed while lock held: %v", err)
		case gotPin := <-done:
			t.Fatalf("loadOrPersistCert returned pin %s before writer released lock", gotPin)
		case <-time.After(100 * time.Millisecond):
		}

		if err := lock.Release(); err != nil {
			t.Fatalf("lock.Release: %v", err)
		}
		released = true

		select {
		case err := <-errCh:
			t.Fatalf("loadOrPersistCert with existing pair failed: %v", err)
		case gotPin := <-done:
			if gotPin != wantPin {
				t.Fatalf("loaded pin = %s, want %s", gotPin, wantPin)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("loadOrPersistCert did not complete after lock release")
		}
	})

	t.Run("corrupt_existing_pair_returns_error_without_overwriting", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "auto-cert.pem")
		keyPath := filepath.Join(dir, "auto-key.pem")
		corruptCert := []byte("not-a-valid-cert-pem")
		corruptKey := []byte("not-a-valid-key-pem")
		if err := os.WriteFile(certPath, corruptCert, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := securefile.WriteOwnerOnlyFile(keyPath, corruptKey); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadOrPersistCert(certPath, keyPath); err == nil {
			t.Fatal("loadOrPersistCert succeeded for corrupt existing pair, want error")
		}
		if got, err := os.ReadFile(certPath); err != nil || !bytes.Equal(got, corruptCert) {
			t.Fatalf("cert file overwritten on error: got=%q err=%v", got, err)
		}
		if got, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(got, corruptKey) {
			t.Fatalf("key file overwritten on error: got=%q err=%v", got, err)
		}
	})

	t.Run("read_only_loader_respects_existing_writer_and_preserves_lock", func(t *testing.T) {
		dir := t.TempDir()
		certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		_, wantPin, err := loadOrPersistCert(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		lockPath := certLockPath(certPath)
		writer, err := securefile.AcquireFileLock(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.ReleaseWithoutRemove()
		if _, _, err := loadReadOnlyAutoCertPair(certPath, keyPath); !errors.Is(err, securefile.ErrLockContention) {
			t.Fatalf("read-only loader with exclusive writer = %v, want lock contention", err)
		}
		if err := writer.ReleaseWithoutRemove(); err != nil {
			t.Fatal(err)
		}
		if _, pin, err := loadReadOnlyAutoCertPair(certPath, keyPath); err != nil || pin != wantPin {
			t.Fatalf("read-only loader after writer released = %v, %v", pin, err)
		}
		if _, err := os.Lstat(lockPath); err != nil {
			t.Fatalf("read-only loader removed existing lock: %v", err)
		}
	})
	if runtime.GOOS != "windows" {
		t.Run("inaccessible_lock_in_writable_dir_does_not_bypass_lock", func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("root can open a mode-000 lock file")
			}
			dir := t.TempDir()
			certPath := filepath.Join(dir, "auto-cert.pem")
			keyPath := filepath.Join(dir, "auto-key.pem")
			if _, _, err := loadOrPersistCert(certPath, keyPath); err != nil {
				t.Fatal(err)
			}
			lockPath := certLockPath(certPath)
			if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lockPath, 0); err != nil {
				t.Fatal(err)
			}
			if _, _, err := loadOrPersistCert(certPath, keyPath); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("loadOrPersistCert = %v, want permission error from lock", err)
			}
		})
		t.Run("read_only_dir_loads_existing_pair_and_resolves_pin", func(t *testing.T) {
			dir := t.TempDir()
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			certPath := filepath.Join(dir, "auto-cert.pem")
			keyPath := filepath.Join(dir, "auto-key.pem")

			_, wantPin, err := loadOrPersistCert(certPath, keyPath)
			if err != nil {
				t.Fatalf("initial loadOrPersistCert: %v", err)
			}
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatalf("Chmod(0500): %v", err)
			}

			_, gotPin, err := loadOrPersistCert(certPath, keyPath)
			if err != nil {
				t.Fatalf("loadOrPersistCert on read-only dir: %v", err)
			}
			if gotPin != wantPin {
				t.Fatalf("loadOrPersistCert pin = %s, want %s", gotPin, wantPin)
			}

			resolvedPin, err := ResolveCertPin(Config{
				PSK:          []byte("psk"),
				AutoCertFile: certPath,
				AutoKeyFile:  keyPath,
			})
			if err != nil {
				t.Fatalf("ResolveCertPin on read-only dir: %v", err)
			}
			if resolvedPin != wantPin {
				t.Fatalf("ResolveCertPin = %s, want %s", resolvedPin, wantPin)
			}
			if _, err := os.Stat(certPath + ".lock"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected lock file in read-only dir: err=%v", err)
			}
		})

		t.Run("rejects_symlink_lock_and_symlink_dir_aliases_and_dotdot_mismatch", func(t *testing.T) {
			_, der, priv, err := generateSelfSignedCert()
			if err != nil {
				t.Fatal(err)
			}

			// 1. Existing symlink at lockPath pointing to keyPath must be rejected without touching target.
			symDir := t.TempDir()
			symCert := filepath.Join(symDir, "cert.pem")
			symKey := filepath.Join(symDir, "key.pem")
			sentinel := []byte("DO-NOT-TOUCH-SYMLINK-TARGET")
			if err := os.WriteFile(symKey, sentinel, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(symKey, symCert+".lock"); err != nil {
				t.Fatalf("Symlink: %v", err)
			}
			if _, _, err := loadOrPersistCert(symCert, symKey); err == nil {
				t.Fatal("loadOrPersistCert succeeded with symlink lockPath, want error")
			}
			if err := writeCertPairAtomicWith(symCert, symKey, der, priv, securefile.ReplaceFileDurable); err == nil {
				t.Fatal("writeCertPairAtomicWith succeeded with symlink lockPath, want error")
			}
			if got, err := os.ReadFile(symKey); err != nil || !bytes.Equal(got, sentinel) {
				t.Fatalf("symlink target modified or removed: got=%q err=%v", got, err)
			}

			// 2. Symlinked parent directory alias must be rejected even before keyFile exists.
			base := t.TempDir()
			realDir := filepath.Join(base, "real")
			linkDir := filepath.Join(base, "link")
			if err := os.Mkdir(realDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(realDir, linkDir); err != nil {
				t.Fatal(err)
			}
			aliasCert := filepath.Join(linkDir, "cert.pem")
			aliasKey := filepath.Join(realDir, "cert.pem.lock")
			if err := (Config{PSK: []byte("psk"), AutoCertFile: aliasCert, AutoKeyFile: aliasKey}).Validate(); err == nil {
				t.Fatal("Validate() succeeded for symlinked dir alias to cert lock")
			}
			if _, _, err := loadOrPersistCert(aliasCert, aliasKey); err == nil {
				t.Fatal("loadOrPersistCert succeeded for symlinked dir alias to cert lock")
			}
			if err := writeCertPairAtomicWith(aliasCert, aliasKey, der, priv, securefile.ReplaceFileDurable); err == nil {
				t.Fatal("writeCertPairAtomicWith succeeded for symlinked dir alias to cert lock")
			}

			// 3. symlink/.. in certFile must be rejected by safe parent dir checks without touching parentB or parentA.
			parentA := filepath.Join(base, "parentA")
			subReal := filepath.Join(parentA, "subReal")
			parentB := filepath.Join(base, "parentB")
			subLink := filepath.Join(parentB, "subLink")
			if err := os.MkdirAll(subReal, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(parentB, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(subReal, subLink); err != nil {
				t.Fatal(err)
			}
			uncleanCert := parentB + "/subLink/../cert.pem"
			if gotLock, wantLock := certLockPath(uncleanCert), uncleanCert+".lock"; gotLock != wantLock {
				t.Fatalf("certLockPath(%q) = %q, want %q", uncleanCert, gotLock, wantLock)
			}
			dotdotKeyCollision := filepath.Join(parentA, "cert.pem.lock")
			if err := (Config{PSK: []byte("psk"), AutoCertFile: uncleanCert, AutoKeyFile: dotdotKeyCollision}).Validate(); err == nil {
				t.Fatal("Validate() succeeded for symlink/.. lock collision")
			}
			if _, _, err := loadOrPersistCert(uncleanCert, dotdotKeyCollision); err == nil {
				t.Fatal("loadOrPersistCert succeeded for symlink/.. lock collision")
			}
			dotdotKeyValid := filepath.Join(parentA, "key.pem")
			if _, _, err := loadOrPersistCert(uncleanCert, dotdotKeyValid); err == nil {
				t.Fatal("loadOrPersistCert succeeded with symlinked ancestor parentB/subLink/..")
			}
			if entries, err := os.ReadDir(parentB); err != nil || len(entries) != 1 || entries[0].Name() != "subLink" {
				t.Fatalf("parentB polluted by rejected symlink/.. cert paths: entries=%v err=%v", entries, err)
			}
		})

		t.Run("rejects_unreadable_symlink_dotdot_parent_dir", func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("requires non-root to enforce 0100 directory read restriction")
			}
			base := t.TempDir()
			parentA := filepath.Join(base, "parentA")
			subReal := filepath.Join(parentA, "subReal")
			parentB := filepath.Join(base, "parentB")
			subLink := filepath.Join(parentB, "subLink")
			if err := os.MkdirAll(subReal, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(parentB, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(subReal, subLink); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(parentB, 0o100); err != nil {
				t.Fatalf("Chmod(0100): %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(parentB, 0o700) })

			uncleanCert := parentB + "/subLink/../cert.pem"
			keyPath := filepath.Join(parentA, "key.pem")
			if _, _, err := loadOrPersistCert(uncleanCert, keyPath); err == nil {
				t.Fatal("loadOrPersistCert succeeded with symlink/.. under 0100 parentB, want error")
			}
		})

		t.Run("rejects_dangling_relative_symlink_across_intermediate_symlink_dotdot", func(t *testing.T) {
			_, der, priv, err := generateSelfSignedCert()
			if err != nil {
				t.Fatal(err)
			}

			base := t.TempDir()
			dirA := filepath.Join(base, "A")
			subDir := filepath.Join(dirA, "sub")
			dirB := filepath.Join(base, "B")
			if err := os.MkdirAll(subDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dirB, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(subDir, filepath.Join(dirB, "link")); err != nil {
				t.Fatal(err)
			}
			danglingKey := filepath.Join(dirB, "key.pem")
			if err := os.Symlink("link/../cert.pem.lock", danglingKey); err != nil {
				t.Fatal(err)
			}

			certPath := filepath.Join(dirA, "cert.pem")
			if err := (Config{PSK: []byte("psk"), AutoCertFile: certPath, AutoKeyFile: danglingKey}).Validate(); err == nil {
				t.Fatal("Validate() succeeded for dangling relative symlink across link/../cert.pem.lock")
			}
			if _, _, err := loadOrPersistCert(certPath, danglingKey); err == nil {
				t.Fatal("loadOrPersistCert succeeded for dangling relative symlink across link/../cert.pem.lock")
			}
			if err := writeCertPairAtomicWith(certPath, danglingKey, der, priv, securefile.ReplaceFileDurable); err == nil {
				t.Fatal("writeCertPairAtomicWith succeeded for dangling relative symlink across link/../cert.pem.lock")
			}
			if _, err := os.Stat(filepath.Join(dirA, "cert.pem.lock")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected absent A/cert.pem.lock, got err=%v", err)
			}
		})
	}

	t.Run("rejects_hardlink_between_key_and_lock", func(t *testing.T) {
		dir := t.TempDir()
		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		lockPath := certPath + ".lock"
		sentinel := []byte("DO-NOT-DELETE-HARDLINK")
		if err := os.WriteFile(lockPath, sentinel, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(lockPath, keyPath); err != nil {
			t.Skipf("os.Link unsupported: %v", err)
		}
		_, der, priv, err := generateSelfSignedCert()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadOrPersistCert(certPath, keyPath); err == nil {
			t.Fatal("loadOrPersistCert succeeded when keyFile and lockPath are hardlinked")
		}
		if gotLock, err := os.ReadFile(lockPath); err != nil || !bytes.Equal(gotLock, sentinel) {
			t.Fatalf("lockPath modified or removed by loadOrPersistCert: got=%q err=%v", gotLock, err)
		}
		if err := writeCertPairAtomicWith(certPath, keyPath, der, priv, securefile.ReplaceFileDurable); err == nil {
			t.Fatal("writeCertPairAtomicWith succeeded when keyFile and lockPath are hardlinked")
		}
		if got, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(got, sentinel) {
			t.Fatalf("hardlinked key modified or removed: got=%q err=%v", got, err)
		}
	})

	t.Run("rejects_non_directory_prefix_with_dotdot", func(t *testing.T) {
		dir := t.TempDir()
		existingFile := filepath.Join(dir, "existing-file")
		if err := os.WriteFile(existingFile, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}

		certPath := filepath.Join(dir, "cert.pem")
		badKeyPath := existingFile + string(filepath.Separator) + ".." + string(filepath.Separator) + "key.pem"
		if err := validateCertPairPaths(certPath, badKeyPath); !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("validateCertPairPaths(%q, %q) err = %v, want ENOTDIR", certPath, badKeyPath, err)
		}

		badCertPath := existingFile + string(filepath.Separator) + ".." + string(filepath.Separator) + "cert.pem"
		keyPath := filepath.Join(dir, "key.pem")
		if err := validateCertPairPaths(badCertPath, keyPath); !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("validateCertPairPaths(%q, %q) err = %v, want ENOTDIR", badCertPath, keyPath, err)
		}

		if err := (Config{PSK: []byte("psk"), AutoCertFile: certPath, AutoKeyFile: badKeyPath}).Validate(); !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("Config.Validate() err = %v, want ENOTDIR", err)
		}
	})
}

func TestAutoPersistCertRejectsSymlinks(t *testing.T) {
	_, der, priv, err := generateSelfSignedCert()
	if err != nil {
		t.Fatalf("generateSelfSignedCert: %v", err)
	}
	wantPin := proto.CertPinFromDER(der)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	symlinkOrSkip := func(t *testing.T, target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("os.Symlink unavailable: %v", err)
			}
			t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
		}
	}

	cases := []struct {
		name       string
		certIsLink bool
		dangling   bool
	}{
		{name: "live_cert_symlink", certIsLink: true, dangling: false},
		{name: "dangling_cert_symlink", certIsLink: true, dangling: true},
		{name: "live_key_symlink", certIsLink: false, dangling: false},
		{name: "dangling_key_symlink", certIsLink: false, dangling: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath := filepath.Join(dir, "auto-cert.pem")
			keyPath := filepath.Join(dir, "auto-key.pem")

			var targetPath string
			var wantBytes []byte
			if tc.certIsLink {
				targetPath = filepath.Join(dir, "target-cert.pem")
				wantBytes = certPEM
				if !tc.dangling {
					if err := os.WriteFile(targetPath, wantBytes, 0o644); err != nil {
						t.Fatal(err)
					}
					if runtime.GOOS != "windows" {
						if err := os.Chmod(targetPath, 0o644); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				symlinkOrSkip(t, targetPath, certPath)
			} else {
				targetPath = filepath.Join(dir, "target-key.pem")
				wantBytes = keyPEM
				if !tc.dangling {
					if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(targetPath, wantBytes, 0o644); err != nil {
						t.Fatal(err)
					}
					if runtime.GOOS != "windows" {
						if err := os.Chmod(targetPath, 0o644); err != nil {
							t.Fatal(err)
						}
					}
				}
				symlinkOrSkip(t, targetPath, keyPath)
			}

			if _, err := ResolveCertPin(Config{
				PSK:          []byte("psk"),
				AutoCertFile: certPath,
				AutoKeyFile:  keyPath,
			}); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("ResolveCertPin err = %v, want securefile.ErrSymlink", err)
			}
			if _, _, err := loadOrPersistCert(certPath, keyPath); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("loadOrPersistCert err = %v, want securefile.ErrSymlink", err)
			}
			if err := writeCertPairAtomicWith(certPath, keyPath, der, priv, securefile.ReplaceFileDurable); !errors.Is(err, securefile.ErrSymlink) {
				t.Fatalf("writeCertPairAtomicWith err = %v, want securefile.ErrSymlink", err)
			}
			if !tc.dangling {
				if _, _, err := loadExistingAutoCertPair(certPath, keyPath); !errors.Is(err, securefile.ErrSymlink) {
					t.Fatalf("loadExistingAutoCertPair err = %v, want securefile.ErrSymlink", err)
				}
				got, err := os.ReadFile(targetPath)
				if err != nil {
					t.Fatalf("ReadFile(%q): %v", targetPath, err)
				}
				if !bytes.Equal(got, wantBytes) {
					t.Fatalf("symlink target %q was modified", targetPath)
				}
				if !tc.certIsLink && runtime.GOOS != "windows" {
					info, err := os.Stat(targetPath)
					if err != nil {
						t.Fatal(err)
					}
					if info.Mode().Perm() != 0o644 {
						t.Fatalf("symlink target key mode = %#o, want unchanged 0644", info.Mode().Perm())
					}
				}
			} else if _, err := os.Stat(targetPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("dangling symlink target %q unexpectedly exists: err=%v", targetPath, err)
			}
		})
	}

	if runtime.GOOS != "windows" {
		t.Run("permissive_existing_key_restricted_on_reload", func(t *testing.T) {
			dir := t.TempDir()
			certPath := filepath.Join(dir, "auto-cert.pem")
			keyPath := filepath.Join(dir, "auto-key.pem")
			if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyPath, keyPEM, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(keyPath, 0o644); err != nil {
				t.Fatal(err)
			}

			gotPin, err := ResolveCertPin(Config{
				PSK:          []byte("psk"),
				AutoCertFile: certPath,
				AutoKeyFile:  keyPath,
			})
			if err != nil {
				t.Fatalf("ResolveCertPin: %v", err)
			}
			if gotPin != wantPin {
				t.Fatalf("pin = %s, want %s", gotPin, wantPin)
			}
			info, err := os.Stat(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("key mode = %#o, want 0600", info.Mode().Perm())
			}
		})
	}

	for _, target := range []string{"cert", "key"} {
		t.Run("oversized_"+target+"_snapshot_rejected_before_replace", func(t *testing.T) {
			dir := t.TempDir()
			certPath := filepath.Join(dir, "auto-cert.pem")
			keyPath := filepath.Join(dir, "auto-key.pem")
			oversized := bytes.Repeat([]byte("A"), maxAutoCertFileBytes+1)
			if target == "cert" {
				if err := os.WriteFile(certPath, oversized, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(keyPath, oversized, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			calls := 0
			err := writeCertPairAtomicWith(certPath, keyPath, der, priv, func(tmp, dst string) error {
				calls++
				return securefile.ReplaceFileDurable(tmp, dst)
			})
			if !errors.Is(err, securefile.ErrFileTooLarge) {
				t.Fatalf("writeCertPairAtomicWith(oversized %s) err = %v, want securefile.ErrFileTooLarge", target, err)
			}
			if calls != 0 {
				t.Fatalf("replaceFn called %d times, want 0", calls)
			}
		})
	}
}

func TestLoadKeyPairExplicitLimitsAndPermissions(t *testing.T) {
	t.Parallel()

	_, der, priv, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	wantPin := proto.CertPinFromDER(der)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	certPath := filepath.Join(dir, "explicit-cert.pem")
	keyPath := filepath.Join(dir, "explicit-key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o640); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := securefile.EnsureOwnerOnlyFile(keyPath); err != nil {
			t.Fatal(err)
		}
	}

	// 0640 key (compatible with root:ssl-cert) on POSIX or owner-only on Windows must load cleanly.
	if _, gotPin, err := loadKeyPair(certPath, keyPath); err != nil {
		t.Fatalf("loadKeyPair(0640) = %v, want nil", err)
	} else if gotPin != wantPin {
		t.Fatalf("pin = %s, want %s", gotPin, wantPin)
	}

	if runtime.GOOS != "windows" {
		// World-readable (0644) and group-writable (0660) explicit keys must be rejected.
		for _, mode := range []os.FileMode{0o644, 0o660} {
			if err := os.Chmod(keyPath, mode); err != nil {
				t.Fatal(err)
			}
			if _, _, err := loadKeyPair(certPath, keyPath); !errors.Is(err, securefile.ErrInsecurePermissions) {
				t.Fatalf("loadKeyPair(mode %#o) = %v, want ErrInsecurePermissions", mode, err)
			}
		}
		_ = os.Chmod(keyPath, 0o600)
	}

	// Oversized PEM (> maxAutoCertFileBytes) must be rejected fail-closed.
	bigKey := filepath.Join(dir, "big-key.pem")
	if err := securefile.WriteOwnerOnlyFile(bigKey, bytes.Repeat([]byte("A"), maxAutoCertFileBytes+1)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadKeyPair(certPath, bigKey); !errors.Is(err, securefile.ErrFileTooLarge) {
		t.Fatalf("loadKeyPair(oversized) = %v, want ErrFileTooLarge", err)
	}
}

func TestLoadOrPersistCertRejectsUnsafeParentDirBeforeLock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 0777 parent test applies on non-Windows kernels")
	}
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "world-writable-parent")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if _, _, err := loadOrPersistCert(certPath, keyPath); err == nil {
		t.Fatal("loadOrPersistCert succeeded in 0777 parent dir, want error")
	}
	for _, p := range []string{certPath, keyPath, certLockPath(certPath)} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("loadOrPersistCert created %q in unsafe parent dir: err=%v", p, err)
		}
	}
}

func TestLoadOrPersistCertRetriesTransientMismatchUnderLock(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")

	// Start with an empty 0-byte key alongside cert (simulating unlocked fast-path race
	// where fast path fails to parse and must fall through to acquire lock and fail or load).
	_, der, priv, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	wantPin := proto.CertPinFromDER(der)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(keyPath, []byte("partial-not-pem")); err != nil {
		t.Fatal(err)
	}

	lock, err := securefile.AcquireFileLock(certLockPath(certPath))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct {
		pin proto.CertPin
		err error
	}, 1)
	go func() {
		_, pin, err := loadOrPersistCert(certPath, keyPath)
		done <- struct {
			pin proto.CertPin
			err error
		}{pin: pin, err: err}
	}()

	// Give loadOrPersistCert a brief window to inspect the partial key and block
	// waiting on certLock before completing the concurrent key write.
	time.Sleep(50 * time.Millisecond)
	if err := securefile.WriteOwnerOnlyFile(keyPath, keyPEM); err != nil {
		_ = lock.Release()
		t.Fatal(err)
	}
	_ = lock.Release()

	res := <-done
	if res.err != nil {
		t.Fatalf("loadOrPersistCert after lock retry: %v", res.err)
	}
	if res.pin != wantPin {
		t.Fatalf("pin = %s, want %s", res.pin, wantPin)
	}
}

func TestLoadKeyPairRejectsBroadWindowsKeyDACL(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DACL test only applies on Windows")
	}
	t.Parallel()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "explicit-cert.pem")
	keyPath := filepath.Join(dir, "explicit-key.pem")
	_, der, priv, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := securefile.WriteOwnerOnlyFile(keyPath, keyPEM); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls", keyPath, "/grant", "*S-1-1-0:(R)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant Everyone:(R) failed: %v (%s)", err, string(out))
	}
	if _, _, err := loadKeyPair(certPath, keyPath); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("loadKeyPair(Everyone:(R) key on Windows) err = %v, want ErrInsecurePermissions", err)
	}

	if err := securefile.WriteOwnerOnlyFile(keyPath, keyPEM); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls", keyPath, "/grant", "*S-1-5-32-545:(M)").CombinedOutput(); err != nil {
		t.Fatalf("icacls grant Users:(M) failed: %v (%s)", err, string(out))
	}
	if _, _, err := loadKeyPair(certPath, keyPath); !errors.Is(err, securefile.ErrInsecurePermissions) {
		t.Fatalf("loadKeyPair(Users:(M) key on Windows) err = %v, want ErrInsecurePermissions", err)
	}
}
