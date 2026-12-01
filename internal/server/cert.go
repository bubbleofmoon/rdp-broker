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
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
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

func loadOrPersistCert(certFile, keyFile string) (tls.Certificate, proto.CertPin, error) {
	certExists, err := fileExists(certFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	keyExists, err := fileExists(keyFile)
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if certExists && keyExists {
		return loadKeyPair(certFile, keyFile)
	}
	if certExists != keyExists {
		return tls.Certificate{}, proto.CertPin{}, fmt.Errorf("incomplete persisted TLS cert pair (%q exists=%v, %q exists=%v)", certFile, certExists, keyFile, keyExists)
	}

	cert, der, priv, err := generateSelfSignedCert()
	if err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	if err := writeCertPairAtomic(certFile, keyFile, der, priv); err != nil {
		return tls.Certificate{}, proto.CertPin{}, err
	}
	return cert, proto.CertPinFromDER(der), nil
}

func fileExists(path string) (bool, error) {
	info, err := os.Stat(path)
	if err == nil {
		if info.IsDir() {
			return false, fmt.Errorf("%q is a directory", path)
		}
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func writeCertPairAtomic(certFile, keyFile string, der []byte, priv *ecdsa.PrivateKey) error {
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tmpCert, err := writeTempFile(filepath.Dir(certFile), ".rdp-broker-cert-*", certPEM, 0o644)
	if err != nil {
		return err
	}
	cleanupCert := true
	defer func() {
		if cleanupCert {
			_ = os.Remove(tmpCert)
		}
	}()

	tmpKey, err := writeTempFile(filepath.Dir(keyFile), ".rdp-broker-key-*", keyPEM, 0o600)
	if err != nil {
		return err
	}
	cleanupKey := true
	defer func() {
		if cleanupKey {
			_ = os.Remove(tmpKey)
		}
	}()

	if err := os.Rename(tmpCert, certFile); err != nil {
		return err
	}
	cleanupCert = false

	if err := os.Rename(tmpKey, keyFile); err != nil {
		_ = os.Remove(certFile)
		return err
	}
	cleanupKey = false
	return nil
}

func writeTempFile(dir, pattern string, data []byte, perm os.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(name)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	ok = true
	return name, nil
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
