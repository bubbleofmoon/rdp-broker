package offline

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const trustedRootMediaType01 = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"

// TrustedRoot holds parsed Sigstore offline trust anchors.
type TrustedRoot struct {
	RekorLogs               map[string]*TransparencyLog
	CTLogs                  map[string]*TransparencyLog
	CertificateAuthorities  []*FulcioCA
	TimestampingAuthorities []*TimestampAuthority
}

// TransparencyLog represents a Rekor or CT log key and validity window.
type TransparencyLog struct {
	BaseURL           string
	ID                []byte
	HashFunc          crypto.Hash
	PublicKey         crypto.PublicKey
	SignatureHashFunc crypto.Hash
	ValidStart        time.Time
	ValidEnd          time.Time
}

// FulcioCA represents a Fulcio certificate authority chain and validity window.
type FulcioCA struct {
	URI           string
	Root          *x509.Certificate
	Intermediates []*x509.Certificate
	ValidStart    time.Time
	ValidEnd      time.Time
}

// TimestampAuthority represents an RFC 3161 TSA certificate chain and validity window.
type TimestampAuthority struct {
	URI           string
	Leaf          *x509.Certificate
	Intermediates []*x509.Certificate
	Root          *x509.Certificate
	ValidStart    time.Time
	ValidEnd      time.Time
}

// ParseTrustedRoot parses a Sigstore trusted_root.json document strictly.
func ParseTrustedRoot(data []byte) (*TrustedRoot, error) {
	tr := &TrustedRoot{
		RekorLogs: make(map[string]*TransparencyLog),
		CTLogs:    make(map[string]*TransparencyLog),
	}
	var mediaType string
	d := newStrictDecoder(data)
	err := d.readObject(0, func(key string) error {
		switch key {
		case "mediaType":
			var err error
			mediaType, err = d.readString()
			return err
		case "tlogs":
			return d.readArray(1, 64, func(int) error {
				tl, err := parseTransparencyLog(d, 2)
				if err != nil {
					return err
				}
				tr.RekorLogs[hex.EncodeToString(tl.ID)] = tl
				return nil
			})
		case "ctlogs":
			return d.readArray(1, 64, func(int) error {
				tl, err := parseTransparencyLog(d, 2)
				if err != nil {
					return err
				}
				tr.CTLogs[hex.EncodeToString(tl.ID)] = tl
				return nil
			})
		case "certificateAuthorities":
			return d.readArray(1, 64, func(int) error {
				ca, err := parseFulcioCA(d, 2)
				if err != nil {
					return err
				}
				tr.CertificateAuthorities = append(tr.CertificateAuthorities, ca)
				return nil
			})
		case "timestampAuthorities":
			return d.readArray(1, 64, func(int) error {
				tsa, err := parseTimestampAuthority(d, 2)
				if err != nil {
					return err
				}
				tr.TimestampingAuthorities = append(tr.TimestampingAuthorities, tsa)
				return nil
			})
		default:
			return fmt.Errorf("unknown trusted root field %q", key)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := d.expectEOF(); err != nil {
		return nil, err
	}
	if mediaType != trustedRootMediaType01 {
		return nil, fmt.Errorf("unsupported trusted root mediaType %q", mediaType)
	}
	return tr, nil
}

func parseTransparencyLog(d *strictDecoder, depth int) (*TransparencyLog, error) {
	var (
		baseURL    string
		hashAlg    string
		logID      []byte
		rawKey     []byte
		keyDetails string
		validStart time.Time
		validEnd   time.Time
		hasValid   bool
	)
	err := d.readObject(depth, func(key string) error {
		switch key {
		case "baseUrl":
			var err error
			baseURL, err = d.readString()
			return err
		case "hashAlgorithm":
			var err error
			hashAlg, err = d.readString()
			return err
		case "logId":
			return d.readObject(depth+1, func(k string) error {
				if k != "keyId" {
					return fmt.Errorf("unknown logId field %q", k)
				}
				var err error
				logID, err = d.readBase64()
				return err
			})
		case "publicKey":
			return d.readObject(depth+1, func(k string) error {
				switch k {
				case "rawBytes":
					var err error
					rawKey, err = d.readBase64()
					return err
				case "keyDetails":
					var err error
					keyDetails, err = d.readString()
					return err
				case "validFor":
					hasValid = true
					var err error
					validStart, validEnd, err = parseTimeRange(d, depth+2)
					return err
				default:
					return fmt.Errorf("unknown publicKey field %q", k)
				}
			})
		case "checkpointKeyId":
			return d.skipValue(depth + 1)
		default:
			return fmt.Errorf("unknown transparency log field %q", key)
		}
	})
	if err != nil {
		return nil, err
	}
	if hashAlg != "SHA2_256" {
		return nil, fmt.Errorf("unsupported tlog hashAlgorithm %q", hashAlg)
	}
	if len(logID) == 0 || len(rawKey) == 0 {
		return nil, errors.New("tlog missing logId or publicKey")
	}
	if !hasValid || validStart.IsZero() {
		return nil, errors.New("tlog missing publicKey validFor start")
	}
	pubKey, err := parseTlogPublicKey(keyDetails, rawKey)
	if err != nil {
		return nil, err
	}
	return &TransparencyLog{
		BaseURL:           baseURL,
		ID:                logID,
		HashFunc:          crypto.SHA256,
		PublicKey:         pubKey,
		SignatureHashFunc: signatureHashForPublicKey(pubKey),
		ValidStart:        validStart,
		ValidEnd:          validEnd,
	}, nil
}

func parseTlogPublicKey(keyDetails string, raw []byte) (crypto.PublicKey, error) {
	switch keyDetails {
	case "PKIX_ECDSA_P256_SHA_256", "PKIX_ECDSA_P384_SHA_384", "PKIX_ECDSA_P521_SHA_512":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, err
		}
		ecKey, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("tlog key is not ECDSA")
		}
		return ecKey, nil
	case "PKIX_RSA_PKCS1V15_2048_SHA256", "PKIX_RSA_PKCS1V15_3072_SHA256", "PKIX_RSA_PKCS1V15_4096_SHA256":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, err
		}
		rsaKey, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("tlog key is not RSA")
		}
		return rsaKey, nil
	case "PKIX_ED25519":
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, err
		}
		edKey, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("tlog key is not Ed25519")
		}
		return edKey, nil
	case "PKCS1_RSA_PKCS1V5":
		return x509.ParsePKCS1PublicKey(raw)
	default:
		return nil, fmt.Errorf("unsupported tlog keyDetails %q", keyDetails)
	}
}

func signatureHashForPublicKey(pub crypto.PublicKey) crypto.Hash {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return crypto.SHA256
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return crypto.SHA256
		case elliptic.P384():
			return crypto.SHA384
		case elliptic.P521():
			return crypto.SHA512
		default:
			return crypto.SHA256
		}
	case ed25519.PublicKey:
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

func parseTimeRange(d *strictDecoder, depth int) (time.Time, time.Time, error) {
	var start, end time.Time
	err := d.readObject(depth, func(key string) error {
		switch key {
		case "start":
			s, err := d.readString()
			if err != nil {
				return err
			}
			t, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return err
			}
			start = t
			return nil
		case "end":
			s, err := d.readString()
			if err != nil {
				return err
			}
			t, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return err
			}
			end = t
			return nil
		default:
			return fmt.Errorf("unknown validFor field %q", key)
		}
	})
	return start, end, err
}

func parseCertAuthorityCommon(d *strictDecoder, depth int) (uri string, certs []*x509.Certificate, validStart, validEnd time.Time, err error) {
	err = d.readObject(depth, func(key string) error {
		switch key {
		case "subject":
			return d.skipValue(depth + 1)
		case "uri":
			var rerr error
			uri, rerr = d.readString()
			return rerr
		case "certChain":
			return d.readObject(depth+1, func(k string) error {
				if k != "certificates" {
					return fmt.Errorf("unknown certChain field %q", k)
				}
				return d.readArray(depth+2, 32, func(int) error {
					var raw []byte
					if cerr := d.readObject(depth+3, func(ck string) error {
						if ck != "rawBytes" {
							return fmt.Errorf("unknown certificate field %q", ck)
						}
						var rerr error
						raw, rerr = d.readBase64()
						return rerr
					}); cerr != nil {
						return cerr
					}
					c, cerr := x509.ParseCertificate(raw)
					if cerr != nil {
						return cerr
					}
					certs = append(certs, c)
					return nil
				})
			})
		case "validFor":
			var rerr error
			validStart, validEnd, rerr = parseTimeRange(d, depth+1)
			return rerr
		default:
			return fmt.Errorf("unknown certificateAuthority field %q", key)
		}
	})
	return uri, certs, validStart, validEnd, err
}

func parseFulcioCA(d *strictDecoder, depth int) (*FulcioCA, error) {
	uri, certs, start, end, err := parseCertAuthorityCommon(d, depth)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("certificateAuthority certChain is empty")
	}
	ca := &FulcioCA{
		URI:        uri,
		Root:       certs[len(certs)-1],
		ValidStart: start,
		ValidEnd:   end,
	}
	if len(certs) > 1 {
		ca.Intermediates = certs[:len(certs)-1]
	}
	return ca, nil
}

func parseTimestampAuthority(d *strictDecoder, depth int) (*TimestampAuthority, error) {
	uri, certs, start, end, err := parseCertAuthorityCommon(d, depth)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("timestampAuthority certChain is empty")
	}
	tsa := &TimestampAuthority{
		URI:        uri,
		ValidStart: start,
		ValidEnd:   end,
	}
	chainLen := len(certs)
	for i, c := range certs {
		switch {
		case i == 0 && !c.IsCA:
			tsa.Leaf = c
		case i < chainLen-1:
			tsa.Intermediates = append(tsa.Intermediates, c)
		case i == chainLen-1:
			tsa.Root = c
		}
	}
	if tsa.Root == nil {
		return nil, errors.New("timestampAuthority missing root certificate")
	}
	return tsa, nil
}
