package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// ResolveCertPin validates cfg's certificate configuration, loads or
// auto-persists the server TLS certificate without starting listeners, and
// returns its leaf certificate SHA-256 pin.
func ResolveCertPin(cfg Config) (proto.CertPin, error) {
	if err := cfg.Validate(); err != nil {
		return proto.CertPin{}, err
	}
	_, pin, err := resolveServerCert(cfg)
	if err != nil {
		return proto.CertPin{}, err
	}
	return pin, nil
}

func resolveServerCert(cfg Config) (tls.Certificate, proto.CertPin, error) {
	var cert tls.Certificate
	var pin proto.CertPin
	var err error
	switch {
	case cfg.CertFile != "":
		cert, pin, err = loadKeyPair(cfg.CertFile, cfg.KeyFile)
	case cfg.AutoCertFile != "":
		cert, pin, err = loadOrPersistCert(cfg.AutoCertFile, cfg.AutoKeyFile)
	default:
		cert, _, _, err = generateSelfSignedCert()
		if err == nil {
			pin = proto.CertPinFromDER(cert.Certificate[0])
		}
	}
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
			cert.Leaf = leaf
		}
	}
	return cert, pin, nil
}

func loadKeyPair(certFile, keyFile string) (tls.Certificate, proto.CertPin, error) {
	keyPEM, err := readExplicitCertPEM(keyFile, true, maxAutoCertFileBytes)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	certPEM := keyPEM
	if certFile != keyFile {
		certPEM, err = readExplicitCertPEM(certFile, false, maxAutoCertFileBytes)
		if err != nil {
			return tls.Certificate{}, proto.CertPin{}, err
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, proto.CertPin{}, errors.New("TLS certificate chain is empty")
	}
	return cert, proto.CertPinFromDER(cert.Certificate[0]), nil
}

const (
	certLockWaitTimeout   = 10 * time.Second
	certLockRetryInterval = 10 * time.Millisecond
	maxAutoCertFileBytes  = 1 << 20
)

func certLockPath(certFile string) string {
	return certFile + ".lock"
}

func checkCertLockSafe(lockPath, keyFile string) error {
	lockInfo, exists, err := securefile.StatRegularFileNoFollow(lockPath)
	if err != nil {
		return fmt.Errorf("cert lock path %q: %w", lockPath, err)
	}
	if !exists || keyFile == "" {
		return nil
	}
	keyInfo, keyErr := os.Stat(keyFile)
	if keyErr != nil {
		if errors.Is(keyErr, os.ErrNotExist) {
			return nil
		}
		return keyErr
	}
	if os.SameFile(keyInfo, lockInfo) {
		return fmt.Errorf("key path %q aliases reserved cert lock %q", keyFile, lockPath)
	}
	return nil
}

func validateCertPairPaths(certFile, keyFile string) error {
	if certFile == "" || keyFile == "" {
		return nil
	}
	lockPath := certLockPath(certFile)
	canonCert, err := securefile.ResolveAliasPath(certFile)
	if err != nil {
		return err
	}
	canonKey, err := securefile.ResolveAliasPath(keyFile)
	if err != nil {
		return err
	}
	canonLock, err := securefile.ResolveAliasPath(lockPath)
	if err != nil {
		return err
	}
	if canonCert == canonKey {
		return fmt.Errorf("certificate and key paths must be distinct (%q)", certFile)
	}
	if certInfo, cerr := os.Stat(certFile); cerr == nil {
		if keyInfo, kerr := os.Stat(keyFile); kerr == nil && os.SameFile(certInfo, keyInfo) {
			return fmt.Errorf("certificate and key paths refer to the same file (%q)", certFile)
		} else if kerr != nil && !errors.Is(kerr, os.ErrNotExist) {
			return kerr
		}
	} else if !errors.Is(cerr, os.ErrNotExist) {
		return cerr
	}
	if canonKey == canonLock {
		return fmt.Errorf("key path %q collides with reserved cert lock %q", keyFile, lockPath)
	}
	return checkCertLockSafe(lockPath, keyFile)
}

func validateCertPairDirs(certFile, keyFile string) error {
	for _, p := range []string{certFile, keyFile} {
		if p == "" {
			continue
		}
		if _, derr := securefile.ValidateExistingSafeDir(securefile.RawParentDir(p)); derr != nil {
			return fmt.Errorf("unsafe directory for %q: %w", p, derr)
		}
	}
	return nil
}

func acquireCertLock(certFile, keyFile string) (*securefile.FileLock, error) {
	if err := validateCertPairPaths(certFile, keyFile); err != nil {
		return nil, err
	}
	if err := validateCertPairDirs(certFile, keyFile); err != nil {
		return nil, err
	}
	lock, err := securefile.AcquireFileLock(certLockPath(certFile))
	if err != nil {
		return nil, err
	}
	if err := verifyHeldCertLockNotAliased(lock, certFile, keyFile); err != nil {
		return nil, err
	}
	return lock, nil
}

func acquireCertLockWait(certFile, keyFile string, timeout time.Duration) (*securefile.FileLock, error) {
	if err := validateCertPairPaths(certFile, keyFile); err != nil {
		return nil, err
	}
	if err := validateCertPairDirs(certFile, keyFile); err != nil {
		return nil, err
	}
	lockPath := certLockPath(certFile)
	lock, err := securefile.AcquireFileLockWait(lockPath, timeout, certLockRetryInterval, func() error {
		return checkCertLockSafe(lockPath, keyFile)
	})
	if err != nil {
		return nil, err
	}
	if err := verifyHeldCertLockNotAliased(lock, certFile, keyFile); err != nil {
		return nil, err
	}
	return lock, nil
}

func verifyHeldCertLockNotAliased(lock *securefile.FileLock, certFile, keyFile string) error {
	for _, p := range []string{certFile, keyFile} {
		if p == "" {
			continue
		}
		same, err := lock.SameTarget(p)
		if err != nil {
			_ = lock.ReleaseWithoutRemove()
			return fmt.Errorf("verify cert lock identity against %q: %w", p, err)
		}
		if same {
			_ = lock.ReleaseWithoutRemove()
			return fmt.Errorf("cert path %q aliases reserved cert lock", p)
		}
	}
	return nil
}

func loadExistingAutoCertPair(certFile, keyFile string) (tls.Certificate, proto.CertPin, error) {
	certInfo, err := statAutoCertFile(certFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	keyInfo, err := statAutoCertFile(keyFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	certPEM, err := securefile.ReadRegularFileNoFollow(certFile, maxAutoCertFileBytes)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	keyPEM, err := securefile.ReadOwnerOnlyFile(keyFile, maxAutoCertFileBytes)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if err := verifyAutoCertFileUnchanged(certFile, certInfo, len(certPEM)); err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if err := verifyAutoCertFileUnchanged(keyFile, keyInfo, len(keyPEM)); err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, proto.CertPin{}, errors.New("TLS certificate chain is empty")
	}
	return cert, proto.CertPinFromDER(cert.Certificate[0]), nil
}

func statAutoCertFile(path string) (os.FileInfo, error) {
	info, exists, err := securefile.StatRegularFileNoFollow(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("stat persisted TLS file %q: %w", path, os.ErrNotExist)
	}
	// Windows path-based FileInfo resolves its file ID lazily. Capture it now
	// while this pathname still refers to the file whose metadata we recorded.
	if !os.SameFile(info, info) {
		return nil, fmt.Errorf("cannot determine persisted TLS file identity for %q: %w", path, securefile.ErrFileIdentityChanged)
	}
	return info, nil
}

func verifyAutoCertFileUnchanged(path string, before os.FileInfo, bytesRead int) error {
	after, err := statAutoCertFile(path)
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || before.Size() != int64(bytesRead) ||
		!before.ModTime().Equal(after.ModTime()) {
		return fmt.Errorf("persisted TLS file %q changed while reading: %w", path, securefile.ErrFileIdentityChanged)
	}
	return nil
}

func loadReadOnlyAutoCertPair(certFile, keyFile string) (cert tls.Certificate, pin proto.CertPin, err error) {
	lockPath := certLockPath(certFile)
	_, lockExists, err := securefile.StatRegularFileNoFollow(lockPath)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if lockExists {
		lock, lockErr := securefile.AcquireSharedFileLock(lockPath)
		if lockErr != nil {
			return tls.Certificate{}, proto.CertPin{}, lockErr
		}
		if err := verifyHeldCertLockNotAliased(lock, certFile, keyFile); err != nil {
			return tls.Certificate{}, proto.CertPin{}, err
		}
		defer func() {
			if releaseErr := lock.ReleaseWithoutRemove(); releaseErr != nil {
				cert, pin = tls.Certificate{}, proto.CertPin{}
				err = errors.Join(err, releaseErr)
			}
		}()
		return loadExistingAutoCertPair(certFile, keyFile)
	}
	cert, pin, err = loadExistingAutoCertPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if exists, err := securefile.RegularFileExistsNoFollow(lockPath); err != nil || exists {
		if err == nil {
			err = fmt.Errorf("cert lock %q appeared during the unlocked read: %w", lockPath, securefile.ErrLockContention)
		}
		return tls.Certificate{}, proto.CertPin{}, err
	}
	return cert, pin, nil
}

func tryLoadPersistedCertPair(certFile, keyFile string) (cert tls.Certificate, pin proto.CertPin, certExists, keyExists, loaded bool, err error) {
	certExists, err = securefile.RegularFileExistsNoFollow(certFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, false, false, false, err
	}
	keyExists, err = securefile.RegularFileExistsNoFollow(keyFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, false, false, false, err
	}
	if !certExists || !keyExists {
		return tls.Certificate{}, proto.CertPin{}, certExists, keyExists, false, nil
	}
	if err := securefile.EnsureOwnerOnlyFile(keyFile); err != nil {
		return tls.Certificate{}, proto.CertPin{}, true, true, false, fmt.Errorf("secure persisted TLS key: %w", err)
	}
	cert, pin, lerr := loadExistingAutoCertPair(certFile, keyFile)
	if lerr != nil {
		return tls.Certificate{}, proto.CertPin{}, true, true, false, fmt.Errorf("load persisted TLS cert pair: %w", lerr)
	}
	return cert, pin, true, true, true, nil
}

func loadOrPersistCert(certFile, keyFile string) (retCert tls.Certificate, retPin proto.CertPin, retErr error) {
	if err := validateCertPairPaths(certFile, keyFile); err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if err := validateCertPairDirs(certFile, keyFile); err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}

	if isReadOnlyParentDir(certFile, keyFile) {
		return loadReadOnlyAutoCertPair(certFile, keyFile)
	}
	lockPath := certLockPath(certFile)
	lock, err := acquireCertLockWait(certFile, keyFile, certLockWaitTimeout)
	if err != nil {
		if isReadOnlyFSError(err) || (errors.Is(err, os.ErrPermission) && isReadOnlyParentDir(certFile, keyFile)) {
			cert, pin, lerr := loadReadOnlyAutoCertPair(certFile, keyFile)
			if lerr != nil {
				return tls.Certificate{}, proto.CertPin{}, errors.Join(err, lerr)
			}
			return cert, pin, nil
		}
		return tls.Certificate{}, proto.CertPin{}, err
	}
	defer func() {
		if rerr := lock.Release(); rerr != nil {
			retCert = tls.Certificate{}
			retPin = proto.CertPin{}
			retErr = errors.Join(retErr, fmt.Errorf("release cert lock %q: %w", lockPath, rerr))
		}
	}()

	cert, pin, certExists, keyExists, loaded, err := tryLoadPersistedCertPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if loaded {
		return cert, pin, nil
	}
	if certExists != keyExists {
		return tls.Certificate{}, proto.CertPin{}, fmt.Errorf("incomplete persisted TLS cert pair (%q exists=%v, %q exists=%v)", certFile, certExists, keyFile, keyExists)
	}

	cert, der, priv, err := generateSelfSignedCert()
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if err := writeCertPairAtomicLocked(certFile, keyFile, der, priv, securefile.ReplaceFileDurable); err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	return cert, proto.CertPinFromDER(der), nil
}

func writeCertPairAtomicWith(certFile, keyFile string, der []byte, priv *ecdsa.PrivateKey, replaceFn func(string, string) error) (retErr error) {
	lockPath := certLockPath(certFile)
	lock, err := acquireCertLock(certFile, keyFile)
	if err != nil {
		return err
	}
	defer func() {
		if rerr := lock.Release(); rerr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("release cert lock %q: %w", lockPath, rerr))
		}
	}()
	return writeCertPairAtomicLocked(certFile, keyFile, der, priv, replaceFn)
}

func writeCertPairAtomicLocked(certFile, keyFile string, der []byte, priv *ecdsa.PrivateKey, replaceFn func(string, string) error) error {

	certExists, err := securefile.RegularFileExistsNoFollow(certFile)
	if err != nil {
		return err
	}
	keyExists, err := securefile.RegularFileExistsNoFollow(keyFile)
	if err != nil {
		return err
	}
	var origCert, origKey []byte
	if certExists {
		origCert, err = securefile.ReadRegularFileNoFollow(certFile, maxAutoCertFileBytes)
		if err != nil {
			return err
		}
	}
	if keyExists {
		origKey, err = securefile.ReadRegularFileNoFollow(keyFile, maxAutoCertFileBytes)
		if err != nil {
			return err
		}
	}

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := validateCertPairDirs(certFile, keyFile); err != nil {
		return err
	}
	tmpCert, err := securefile.StageFile(securefile.RawParentDir(certFile), ".rdp-broker-cert-*", certPEM, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmpCert) }()

	tmpKey, err := securefile.StageFile(securefile.RawParentDir(keyFile), ".rdp-broker-key-*", keyPEM, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmpKey) }()

	rollbackFile := func(dst string, existed bool, orig []byte, perm os.FileMode) error {
		if !existed {
			if rerr := os.Remove(dst); rerr != nil {
				return fmt.Errorf("rollback remove %q: %w", dst, rerr)
			}
			if serr := securefile.SyncDir(securefile.RawParentDir(dst)); serr != nil {
				return fmt.Errorf("rollback sync dir %q: %w", securefile.RawParentDir(dst), serr)
			}
			return nil
		}
		backupTmp, berr := securefile.StageFile(securefile.RawParentDir(dst), ".rdp-broker-restore-*", orig, perm)
		if berr != nil {
			return fmt.Errorf("rollback stage %q: %w", dst, berr)
		}
		if rerr := replaceFn(backupTmp, dst); rerr != nil {
			if remErr := os.Remove(backupTmp); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
				return fmt.Errorf("rollback restore %q: %w", dst, errors.Join(rerr, fmt.Errorf("remove temp %q: %w", backupTmp, remErr)))
			}
			return fmt.Errorf("rollback restore %q: %w", dst, rerr)
		}
		return nil
	}

	var certReplaced, keyReplaced bool
	rollback := func(primaryErr error) error {
		errs := []error{primaryErr}
		if certReplaced {
			if rerr := rollbackFile(certFile, certExists, origCert, 0o644); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		if keyReplaced {
			if rerr := rollbackFile(keyFile, keyExists, origKey, 0o600); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		return errors.Join(errs...)
	}

	if err := replaceFn(tmpCert, certFile); err != nil {
		if _, serr := os.Stat(tmpCert); errors.Is(serr, os.ErrNotExist) {
			certReplaced = true
		}
		return rollback(err)
	}
	certReplaced = true

	if err := replaceFn(tmpKey, keyFile); err != nil {
		if _, serr := os.Stat(tmpKey); errors.Is(serr, os.ErrNotExist) {
			keyReplaced = true
		}
		return rollback(err)
	}
	keyReplaced = true
	return nil
}

func generateSelfSignedCert() (tls.Certificate, []byte, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "WIN-DESKTOP-RDP"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, der, priv, nil
}
