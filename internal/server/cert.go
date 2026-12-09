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
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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

func retryWindowsDeletePending[T any](fn func() (T, error)) (T, error) {
	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		v, err := fn()
		if err == nil || runtime.GOOS != "windows" || !errors.Is(err, os.ErrPermission) || attempt+1 == maxAttempts {
			return v, err
		}
		// On Windows, concurrent os.Remove(lockPath) leaves a brief
		// STATUS_DELETE_PENDING window that surfaces as ERROR_ACCESS_DENIED.
		time.Sleep(time.Millisecond)
	}
	return fn()
}

func resolveCertAliasPath(p string) (string, error) {
	cur, queue, err := initAliasWalk(p)
	if err != nil {
		return "", err
	}

	const maxSymlinkHops = 40
	hops := 0
	missing := false
	var missingTail []string

	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		if comp == "" || comp == "." {
			continue
		}
		if missing {
			if comp == ".." {
				if len(missingTail) > 0 && missingTail[len(missingTail)-1] != ".." {
					missingTail = missingTail[:len(missingTail)-1]
					if len(missingTail) == 0 {
						missing = false
					}
				} else {
					cur = filepath.Dir(cur)
				}
			} else {
				missingTail = append(missingTail, comp)
			}
			continue
		}

		if comp == ".." {
			cur = filepath.Dir(cur)
			continue
		}

		next := filepath.Join(cur, comp)
		info, lerr := retryWindowsDeletePending(func() (os.FileInfo, error) { return os.Lstat(next) })
		if lerr == nil {
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
				if len(queue) > 0 && !info.IsDir() {
					return "", fmt.Errorf("%q is not a directory: %w", next, syscall.ENOTDIR)
				}
				cur = next
				continue
			}
			hops++
			if hops > maxSymlinkHops {
				return "", fmt.Errorf("too many levels of symbolic links resolving %q", p)
			}
			target, rerr := os.Readlink(next)
			if rerr != nil {
				return "", rerr
			}
			newRoot, targetComps, terr := splitAliasTarget(cur, target)
			if terr != nil {
				return "", terr
			}
			cur = newRoot
			queue = append(targetComps, queue...)
			continue
		}
		if errors.Is(lerr, os.ErrNotExist) {
			missing = true
			missingTail = append(missingTail, comp)
			continue
		}
		return "", lerr
	}

	if resolvedCur, rerr := retryWindowsDeletePending(func() (string, error) { return evalExistingPrefix(cur) }); rerr == nil {
		cur = resolvedCur
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return "", rerr
	}

	if len(missingTail) > 0 {
		args := make([]string, 0, 1+len(missingTail))
		args = append(args, cur)
		args = append(args, missingTail...)
		cur = filepath.Join(args...)
	}
	abs, err := filepath.Abs(cur)
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	return abs, nil
}

func splitRawPathComponents(p string) (string, bool, []string) {
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	rooted := len(rest) > 0 && (rest[0] == '/' || (runtime.GOOS == "windows" && rest[0] == '\\'))
	if rooted {
		rest = rest[1:]
	}
	parts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == '/' || (runtime.GOOS == "windows" && r == '\\')
	})
	comps := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		comps = append(comps, part)
	}
	return vol, rooted, comps
}

func resolveAnchorBase(anchor string) (string, error) {
	absBase, err := filepath.Abs(anchor)
	if err != nil {
		return "", err
	}
	if resolvedBase, rerr := retryWindowsDeletePending(func() (string, error) { return evalExistingPrefix(absBase) }); rerr == nil {
		return resolvedBase, nil
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return "", rerr
	}
	return absBase, nil
}

func initAliasWalk(p string) (string, []string, error) {
	vol, rooted, comps := splitRawPathComponents(p)
	if rooted {
		if runtime.GOOS == "windows" && vol == "" {
			root, err := filepath.Abs(string(filepath.Separator))
			if err != nil {
				return "", nil, err
			}
			return root, comps, nil
		}
		return vol + string(filepath.Separator), comps, nil
	}
	baseAnchor := "."
	if vol != "" {
		baseAnchor = vol + "."
	}
	absBase, err := resolveAnchorBase(baseAnchor)
	if err != nil {
		return "", nil, err
	}
	return absBase, comps, nil
}

func splitAliasTarget(cur, target string) (string, []string, error) {
	vol, rooted, comps := splitRawPathComponents(target)
	if rooted {
		if runtime.GOOS == "windows" && vol == "" {
			if curVol := filepath.VolumeName(cur); curVol != "" {
				return curVol + string(filepath.Separator), comps, nil
			}
			root, err := filepath.Abs(string(filepath.Separator))
			if err != nil {
				return "", nil, err
			}
			return root, comps, nil
		}
		return vol + string(filepath.Separator), comps, nil
	}
	if vol != "" {
		absBase, err := resolveAnchorBase(vol + ".")
		if err != nil {
			return "", nil, err
		}
		return absBase, comps, nil
	}
	return cur, comps, nil
}

func checkCertLockSafe(lockPath, keyFile string) error {
	lockLstat, lockErr := retryWindowsDeletePending(func() (os.FileInfo, error) { return os.Lstat(lockPath) })
	if lockErr == nil {
		if lockLstat.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("cert lock path %q must not be a symlink", lockPath)
		}
		if lockLstat.IsDir() {
			return fmt.Errorf("cert lock path %q is a directory", lockPath)
		}
		if keyFile != "" {
			keyInfo, keyErr := os.Stat(keyFile)
			if keyErr == nil && os.SameFile(keyInfo, lockLstat) {
				return fmt.Errorf("key path %q aliases reserved cert lock %q", keyFile, lockPath)
			}
			if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
				return keyErr
			}
		}
	} else if !errors.Is(lockErr, os.ErrNotExist) {
		return lockErr
	}
	return nil
}

func validateCertPairPaths(certFile, keyFile string) error {
	if certFile == "" || keyFile == "" {
		return nil
	}
	lockPath := certLockPath(certFile)
	canonCert, err := resolveCertAliasPath(certFile)
	if err != nil {
		return err
	}
	canonKey, err := resolveCertAliasPath(keyFile)
	if err != nil {
		return err
	}
	canonLock, err := resolveCertAliasPath(lockPath)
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
	deadline := time.Now().Add(timeout)
	for {
		if err := checkCertLockSafe(lockPath, keyFile); err != nil {
			return nil, err
		}
		lock, err := securefile.AcquireFileLock(lockPath)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, securefile.ErrLockContention) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(certLockRetryInterval)
	}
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
	certExists, err := fileExists(certFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	keyExists, err := fileExists(keyFile)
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

	certExists, err = fileExists(certFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	keyExists, err = fileExists(keyFile)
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

func fileExists(path string) (bool, error) {
	info, err := retryWindowsDeletePending(func() (os.FileInfo, error) { return os.Lstat(path) })
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return false, fmt.Errorf("auto-persisted TLS path %q must not be a symlink: %w", path, securefile.ErrSymlink)
	}
	if info.IsDir() {
		return false, fmt.Errorf("%q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%q is not a regular file (mode %s)", path, info.Mode())
	}
	return true, nil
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

	certExists, err := fileExists(certFile)
	if err != nil {
		return err
	}
	keyExists, err := fileExists(keyFile)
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
