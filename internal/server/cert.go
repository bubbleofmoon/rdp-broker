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
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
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

func acquireCertLock(certFile, keyFile string) (*securefile.FileLock, error) {
	if err := validateCertPairPaths(certFile, keyFile); err != nil {
		return nil, err
	}
	return securefile.AcquireFileLock(certLockPath(certFile))
}

func acquireCertLockWait(certFile, keyFile string, timeout time.Duration) (*securefile.FileLock, error) {
	if err := validateCertPairPaths(certFile, keyFile); err != nil {
		return nil, err
	}
	lockPath := certLockPath(certFile)
	return securefile.AcquireFileLockWait(lockPath, timeout, certLockRetryInterval, func() error {
		return checkCertLockSafe(lockPath, keyFile)
	})
}

func loadExistingAutoCertPair(certFile, keyFile string) (tls.Certificate, proto.CertPin, error) {
	if err := securefile.EnsureOwnerOnlyFile(keyFile); err != nil {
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
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, proto.CertPin{}, errors.New("TLS certificate chain is empty")
	}
	return cert, proto.CertPinFromDER(cert.Certificate[0]), nil
}

func loadOrPersistCert(certFile, keyFile string) (retCert tls.Certificate, retPin proto.CertPin, retErr error) {
	if err := validateCertPairPaths(certFile, keyFile); err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	certExists, err := securefile.RegularFileExistsNoFollow(certFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	keyExists, err := securefile.RegularFileExistsNoFollow(keyFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if certExists && keyExists {
		return loadExistingAutoCertPair(certFile, keyFile)
	}

	lockPath := certLockPath(certFile)
	lock, err := acquireCertLockWait(certFile, keyFile, certLockWaitTimeout)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	defer func() {
		if rerr := lock.Release(); rerr != nil {
			retCert = tls.Certificate{}
			retPin = proto.CertPin{}
			retErr = errors.Join(retErr, fmt.Errorf("release cert lock %q: %w", lockPath, rerr))
		}
	}()

	certExists, err = securefile.RegularFileExistsNoFollow(certFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	keyExists, err = securefile.RegularFileExistsNoFollow(keyFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if certExists && keyExists {
		return loadExistingAutoCertPair(certFile, keyFile)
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
