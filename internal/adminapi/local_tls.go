package adminapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

// A loopback admin listener accepts a fresh client certificate for exactly
// one boot. Its private key travels only in the protected runtime record.
// It is independent of both the bearer token and the connection link.
func localTLS(base *tls.Config) (*tls.Config, string, string, error) {
	conf := &tls.Config{}
	if base != nil {
		conf = base.Clone()
	}
	if len(conf.Certificates) == 0 {
		server, _, err := adminCertificate(x509.ExtKeyUsageServerAuth)
		if err != nil {
			return nil, "", "", err
		}
		conf.Certificates = []tls.Certificate{server}
	}
	if len(conf.Certificates[0].Certificate) == 0 {
		return nil, "", "", errors.New("empty local admin certificate")
	}
	client, identity, err := adminCertificate(x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, "", "", err
	}
	conf.MinVersion = tls.VersionTLS13
	conf.SessionTicketsDisabled = true
	conf.ClientAuth = tls.RequireAndVerifyClientCert
	conf.ClientCAs = x509.NewCertPool()
	conf.ClientCAs.AddCert(client.Leaf)
	pin := proto.CertPinFromDER(conf.Certificates[0].Certificate[0])
	return conf, pin.String(), identity, nil
}

func adminCertificate(usage x509.ExtKeyUsage) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rdp-broker local admin"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	if usage == x509.ExtKeyUsageServerAuth {
		return cert, "", nil
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	identity := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	identity = append(identity, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})...)
	return cert, string(identity), nil
}

func adminTransportTLS(base *tls.Config, pin, identity string) (*tls.Config, string, error) {
	cfg, normalized, err := buildAdminTLSConfig(base, pin)
	if err != nil || identity == "" {
		return cfg, normalized, err
	}
	if normalized == "" {
		return nil, "", errors.New("local admin identity requires a certificate pin")
	}
	cert, err := tls.X509KeyPair([]byte(identity), []byte(identity))
	if err != nil {
		return nil, "", errors.New("invalid local admin identity")
	}
	cfg.Certificates = []tls.Certificate{cert}
	cfg.MinVersion = tls.VersionTLS13
	return cfg, normalized, nil
}
