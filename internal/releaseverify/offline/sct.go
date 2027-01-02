package offline

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var oidExtensionCTSCT = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

const (
	sctVersionV1                      uint8  = 0
	signatureTypeCertificateTimestamp uint8  = 0
	logEntryTypePrecert               uint16 = 1

	tlsHashSHA256 uint8 = 4
	tlsHashSHA384 uint8 = 5
	tlsHashSHA512 uint8 = 6

	tlsSigRSA   uint8 = 1
	tlsSigECDSA uint8 = 3
)

type signedCertificateTimestamp struct {
	version       uint8
	logID         [sha256.Size]byte
	timestamp     uint64
	extensions    []byte
	hashAlgorithm uint8
	sigAlgorithm  uint8
	signature     []byte
}

func verifyCertificateSCTs(chains [][]*x509.Certificate, threshold int, ctlogs map[string]*TransparencyLog) error {
	if len(chains) == 0 || len(chains[0]) == 0 || chains[0][0] == nil {
		return errors.New("no certificate chains for SCT verification")
	}
	leaf := chains[0][0]
	scts, err := parseSCTsFromCertificate(leaf)
	if err != nil {
		return err
	}
	if len(scts) == 0 {
		return errors.New("certificate contains no SCTs")
	}
	tbsCert, err := removeSCTListExtension(leaf.RawTBSCertificate)
	if err != nil {
		return err
	}

	verifiedLogs := make(map[string]bool)
	for _, sct := range scts {
		keyID := hex.EncodeToString(sct.logID[:])
		if verifiedLogs[keyID] {
			continue
		}
		key, ok := ctlogs[keyID]
		if !ok {
			continue
		}
		sctTime := sctTimestampToTime(sct.timestamp)
		if !key.ValidStart.IsZero() && sctTime.Before(key.ValidStart) {
			continue
		}
		if !key.ValidEnd.IsZero() && sctTime.After(key.ValidEnd) {
			continue
		}
		for _, chain := range chains {
			if len(chain) < 2 || chain[1] == nil {
				continue
			}
			issuerKeyHash := sha256.Sum256(chain[1].RawSubjectPublicKeyInfo)
			if err := verifySCTSignature(key.PublicKey, sct, issuerKeyHash, tbsCert); err == nil {
				verifiedLogs[keyID] = true
				break
			}
		}
	}
	if len(verifiedLogs) < threshold {
		return fmt.Errorf("verified %d SCTs, need %d", len(verifiedLogs), threshold)
	}
	return nil
}

func sctTimestampToTime(ts uint64) time.Time {
	secs := int64(ts / 1000)
	msecs := int64(ts % 1000)
	return time.Unix(secs, msecs*int64(time.Millisecond)).UTC()
}

func parseSCTsFromCertificate(cert *x509.Certificate) ([]*signedCertificateTimestamp, error) {
	var sctExtValue []byte
	found := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidExtensionCTSCT) {
			if found {
				return nil, errors.New("multiple SCT list extensions present")
			}
			sctExtValue = ext.Value
			found = true
		}
	}
	if !found {
		return nil, nil
	}
	return parseSCTExtensionValue(sctExtValue)
}

func parseSCTExtensionValue(sctExtValue []byte) ([]*signedCertificateTimestamp, error) {
	var rawSCTList []byte
	rest, err := asn1.Unmarshal(sctExtValue, &rawSCTList)
	if err != nil {
		return nil, fmt.Errorf("unmarshal SCT list extension: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after ASN.1 SCT list")
	}

	s := cryptobyte.String(rawSCTList)
	var list cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&list) || list.Empty() || !s.Empty() {
		return nil, errors.New("invalid TLS-encoded SCT list")
	}

	var scts []*signedCertificateTimestamp
	for !list.Empty() {
		var serialized cryptobyte.String
		if !list.ReadUint16LengthPrefixed(&serialized) || serialized.Empty() {
			return nil, errors.New("invalid serialized SCT in list")
		}
		sct, err := parseSCT(serialized)
		if err != nil {
			return nil, err
		}
		scts = append(scts, sct)
	}
	return scts, nil
}

func parseSCT(s cryptobyte.String) (*signedCertificateTimestamp, error) {
	var sct signedCertificateTimestamp
	if !s.ReadUint8(&sct.version) {
		return nil, errors.New("failed to read SCT version")
	}
	var logID []byte
	if !s.ReadBytes(&logID, sha256.Size) {
		return nil, errors.New("failed to read SCT logID")
	}
	copy(sct.logID[:], logID)
	if !s.ReadUint64(&sct.timestamp) {
		return nil, errors.New("failed to read SCT timestamp")
	}
	if !s.ReadUint16LengthPrefixed((*cryptobyte.String)(&sct.extensions)) {
		return nil, errors.New("failed to read SCT extensions")
	}
	if !s.ReadUint8(&sct.hashAlgorithm) || !s.ReadUint8(&sct.sigAlgorithm) {
		return nil, errors.New("failed to read SCT signature algorithm")
	}
	if !s.ReadUint16LengthPrefixed((*cryptobyte.String)(&sct.signature)) {
		return nil, errors.New("failed to read SCT signature")
	}
	if !s.Empty() {
		return nil, errors.New("trailing bytes in serialized SCT")
	}
	return &sct, nil
}

// removeSCTListExtension removes ONLY the RFC 6962 SCT list extension from a
// DER-encoded TBSCertificate while preserving all other fields verbatim.
func removeSCTListExtension(rawTBSCertificate []byte) ([]byte, error) {
	input := cryptobyte.String(rawTBSCertificate)
	var tbs cryptobyte.String
	if !input.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) || !input.Empty() {
		return nil, errors.New("invalid DER TBSCertificate")
	}

	extensionsTag := cryptobyte_asn1.Tag(3).ContextSpecific().Constructed()
	var b cryptobyte.Builder
	var foundSCTExt bool
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for !tbs.Empty() {
			var elem cryptobyte.String
			var tag cryptobyte_asn1.Tag
			if !tbs.ReadAnyASN1Element(&elem, &tag) {
				b.SetError(errors.New("failed to read TBSCertificate element"))
				return
			}
			if tag != extensionsTag {
				b.AddBytes(elem)
				continue
			}

			var extExplicit, extSeq cryptobyte.String
			if !elem.ReadASN1(&extExplicit, extensionsTag) || !elem.Empty() {
				b.SetError(errors.New("failed to read extensions tag"))
				return
			}
			if !extExplicit.ReadASN1(&extSeq, cryptobyte_asn1.SEQUENCE) || !extExplicit.Empty() {
				b.SetError(errors.New("failed to read extensions sequence"))
				return
			}

			var kept [][]byte
			for !extSeq.Empty() {
				var extElem, extBody cryptobyte.String
				if !extSeq.ReadASN1Element(&extElem, cryptobyte_asn1.SEQUENCE) {
					b.SetError(errors.New("failed to read extension element"))
					return
				}
				extCopy := extElem
				if !extCopy.ReadASN1(&extBody, cryptobyte_asn1.SEQUENCE) {
					b.SetError(errors.New("failed to read extension body"))
					return
				}
				var oid asn1.ObjectIdentifier
				if !extBody.ReadASN1ObjectIdentifier(&oid) {
					b.SetError(errors.New("failed to read extension OID"))
					return
				}
				if oid.Equal(oidExtensionCTSCT) {
					if foundSCTExt {
						b.SetError(errors.New("multiple SCT list extensions present"))
						return
					}
					foundSCTExt = true
					continue
				}
				kept = append(kept, extElem)
			}

			if len(kept) > 0 {
				b.AddASN1(extensionsTag, func(b *cryptobyte.Builder) {
					b.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
						for _, ext := range kept {
							b.AddBytes(ext)
						}
					})
				})
			}
		}
	})

	out, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	if !foundSCTExt {
		return nil, errors.New("no SCT list extension present")
	}
	return out, nil
}

func serializePrecertSCTInput(sct *signedCertificateTimestamp, issuerKeyHash [sha256.Size]byte, tbsCert []byte) ([]byte, error) {
	if sct.version != sctVersionV1 {
		return nil, fmt.Errorf("unsupported SCT version %d", sct.version)
	}
	if len(tbsCert) == 0 {
		return nil, errors.New("empty precertificate TBS")
	}
	var b cryptobyte.Builder
	b.AddUint8(sct.version)
	b.AddUint8(signatureTypeCertificateTimestamp)
	b.AddUint64(sct.timestamp)
	b.AddUint16(logEntryTypePrecert)
	b.AddBytes(issuerKeyHash[:])
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(tbsCert)
	})
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(sct.extensions)
	})
	return b.Bytes()
}

func verifySCTSignature(pub crypto.PublicKey, sct *signedCertificateTimestamp, issuerKeyHash [sha256.Size]byte, tbsCert []byte) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return errors.New("CT log RSA key < 2048 bits")
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return errors.New("CT log ECDSA key is not P-256")
		}
	default:
		return errors.New("unsupported CT log key type")
	}

	data, err := serializePrecertSCTInput(sct, issuerKeyHash, tbsCert)
	if err != nil {
		return err
	}

	var hashType crypto.Hash
	var digest []byte
	switch sct.hashAlgorithm {
	case tlsHashSHA256:
		hashType = crypto.SHA256
		sum := sha256.Sum256(data)
		digest = sum[:]
	case tlsHashSHA384:
		hashType = crypto.SHA384
		sum := sha512.Sum384(data)
		digest = sum[:]
	case tlsHashSHA512:
		hashType = crypto.SHA512
		sum := sha512.Sum512(data)
		digest = sum[:]
	default:
		return errors.New("unsupported SCT hash algorithm")
	}

	switch sct.sigAlgorithm {
	case tlsSigRSA:
		rsaKey, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("SCT signature algorithm mismatch (RSA)")
		}
		return rsa.VerifyPKCS1v15(rsaKey, hashType, digest, sct.signature)
	case tlsSigECDSA:
		ecKey, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("SCT signature algorithm mismatch (ECDSA)")
		}
		if !ecdsa.VerifyASN1(ecKey, digest, sct.signature) {
			return errors.New("invalid SCT ECDSA signature")
		}
		return nil
	default:
		return errors.New("unsupported SCT signature algorithm")
	}
}
