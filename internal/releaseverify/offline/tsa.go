package offline

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidSignedData         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfoContentType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}

	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}

	oidDigestSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidDigestSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDigestSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidDigestSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidECDSASHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSASHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}

	oidPublicKeyEC    = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidECDSAP256Curve = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidECDSAP384Curve = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidECDSAP521Curve = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidRSAEncryption  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSASHA1        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidRSASHA256      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidRSASHA384      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidRSASHA512      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidEd25519        = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidTSAPolicy      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2}
	oidTSAPolicyPQC   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2, 1}
	oidMLDSA44        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

type fatalTSAError struct {
	err error
}

func (e *fatalTSAError) Error() string { return e.err.Error() }
func (e *fatalTSAError) Unwrap() error { return e.err }

// verifySignedTimestamps verifies all RFC 3161 timestamps in the bundle against
// trusted TSAs, deduplicating verified authorities by URI and tolerating
// individual unauthenticated entries so long as the caller's observer timestamp
// threshold is met. Strict-policy errors on authenticated TSA tokens propagate
// fatally so they can never be masked by another timestamp.
func verifySignedTimestamps(trust *TrustedRoot, bundle *parsedBundle) ([]observerTimestamp, error) {
	if len(bundle.rfc3161Timestamps) > maxAllowedTimestamps {
		return nil, fmt.Errorf("too many RFC 3161 timestamps: %d", len(bundle.rfc3161Timestamps))
	}
	if len(bundle.rfc3161Timestamps) == 0 || len(trust.TimestampingAuthorities) == 0 {
		return nil, nil
	}

	var verified []observerTimestamp
	seenURI := make(map[string]bool)
	for _, rawTSR := range bundle.rfc3161Timestamps {
		ts, ok, fatalErr := verifyOneTimestampAgainstTSAs(rawTSR, bundle.dsse.signature, trust.TimestampingAuthorities)
		if fatalErr != nil {
			return nil, fatalErr
		}
		if !ok {
			continue
		}
		if seenURI[ts.uri] {
			continue
		}
		seenURI[ts.uri] = true
		verified = append(verified, ts)
	}
	return verified, nil
}

func verifyOneTimestampAgainstTSAs(rawTSR, signatureBytes []byte, tsas []*TimestampAuthority) (observerTimestamp, bool, error) {
	var (
		verifiedTS  observerTimestamp
		hasVerified bool
		fatalErr    error
	)
	for _, tsa := range tsas {
		genTime, err := verifyTimestampResponse(rawTSR, signatureBytes, tsa)
		if err == nil {
			if !hasVerified {
				verifiedTS = observerTimestamp{
					source: "TimestampAuthority",
					uri:    tsa.URI,
					ts:     genTime,
				}
				hasVerified = true
			}
			continue
		}
		var fe *fatalTSAError
		if errors.As(err, &fe) && fatalErr == nil {
			fatalErr = fe
		}
	}
	if fatalErr != nil {
		return observerTimestamp{}, false, fatalErr
	}
	return verifiedTS, hasVerified, nil
}

type tsrASN1 struct {
	Status         pkiStatusInfoASN1
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

type pkiStatusInfoASN1 struct {
	Status       int
	StatusString []string       `asn1:"optional,utf8"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

type tstInfoASN1 struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprintASN1
	SerialNumber   *big.Int
	GenTime        time.Time        `asn1:"generalized"`
	Accuracy       tstAccuracyASN1  `asn1:"optional"`
	Ordering       bool             `asn1:"optional,default:false"`
	Nonce          *big.Int         `asn1:"optional"`
	TSA            asn1.RawValue    `asn1:"optional,tag:0"`
	Extensions     []pkix.Extension `asn1:"optional,tag:1"`
}

type messageImprintASN1 struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type tstAccuracyASN1 struct {
	Seconds      int64 `asn1:"optional"`
	Milliseconds int64 `asn1:"optional,tag:0"`
	Microseconds int64 `asn1:"optional,tag:1"`
}

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type cmsSignedData struct {
	Version          int                        `asn1:"default:1"`
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo cmsContentInfo
	Certificates     asn1.RawValue          `asn1:"optional,tag:0"`
	CRLs             []pkix.CertificateList `asn1:"optional,tag:1"`
	SignerInfos      []cmsSignerInfo        `asn1:"set"`
}

type cmsSignerInfo struct {
	Version            int `asn1:"default:1"`
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type cmsIssuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type cmsAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

func verifyTimestampResponse(tsrBytes, artifactBytes []byte, tsa *TimestampAuthority) (time.Time, error) {
	if tsa == nil || tsa.Root == nil {
		return time.Time{}, errors.New("missing TSA root certificate")
	}

	var resp tsrASN1
	rest, err := asn1.Unmarshal(tsrBytes, &resp)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse TimeStampResp: %w", err)
	}
	if len(rest) != 0 {
		return time.Time{}, errors.New("trailing bytes in TimeStampResp")
	}
	if resp.Status.Status != 0 {
		return time.Time{}, fmt.Errorf("TimeStampResp status %d != 0", resp.Status.Status)
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return time.Time{}, errors.New("TimeStampResp missing token")
	}

	var ci cmsContentInfo
	rest, err = asn1.Unmarshal(resp.TimeStampToken.FullBytes, &ci)
	if err != nil || len(rest) != 0 {
		return time.Time{}, errors.New("invalid CMS ContentInfo")
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return time.Time{}, errors.New("CMS contentType is not signedData")
	}

	var sd cmsSignedData
	rest, err = asn1.Unmarshal(ci.Content.Bytes, &sd)
	if err != nil || len(rest) != 0 {
		return time.Time{}, errors.New("invalid CMS SignedData")
	}
	if !sd.EncapContentInfo.ContentType.Equal(oidTSTInfoContentType) {
		return time.Time{}, errors.New("CMS encapContentInfo is not id-ct-TSTInfo")
	}
	if len(sd.SignerInfos) != 1 {
		return time.Time{}, fmt.Errorf("CMS SignedData must have exactly 1 SignerInfo, got %d", len(sd.SignerInfos))
	}

	tstInfoBytes, err := extractEncapsulatedOctetString(sd.EncapContentInfo.Content.Bytes)
	if err != nil {
		return time.Time{}, err
	}

	var tst tstInfoASN1
	rest, err = asn1.Unmarshal(tstInfoBytes, &tst)
	if err != nil || len(rest) != 0 {
		return time.Time{}, errors.New("invalid TSTInfo")
	}
	if tst.Version != 1 {
		return time.Time{}, fmt.Errorf("unsupported TSTInfo version %d", tst.Version)
	}
	if tst.GenTime.IsZero() {
		return time.Time{}, errors.New("TSTInfo missing genTime")
	}

	imprintHash, err := strongHashFromOID(tst.MessageImprint.HashAlgorithm.Algorithm)
	if err != nil {
		return time.Time{}, fmt.Errorf("TSTInfo imprint hash: %w", err)
	}
	wantImprint, err := hashMessage(imprintHash, artifactBytes)
	if err != nil {
		return time.Time{}, err
	}
	if subtle.ConstantTimeCompare(tst.MessageImprint.HashedMessage, wantImprint) != 1 {
		return time.Time{}, errors.New("TSTInfo messageImprint mismatch")
	}

	genTime := tst.GenTime.UTC()
	if !tsa.ValidStart.IsZero() && genTime.Before(tsa.ValidStart) {
		return time.Time{}, errors.New("timestamp before TSA validity start")
	}
	if !tsa.ValidEnd.IsZero() && genTime.After(tsa.ValidEnd) {
		return time.Time{}, errors.New("timestamp after TSA validity end")
	}

	embeddedCerts, err := parseCMSCertificates(sd.Certificates.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	candidateCerts := embeddedCerts
	if len(candidateCerts) == 0 {
		if tsa.Leaf == nil {
			return time.Time{}, errors.New("no signer certificate in TSR or TSA trusted root")
		}
		candidateCerts = []*x509.Certificate{tsa.Leaf}
	}

	signer := sd.SignerInfos[0]
	if signer.Version != 1 {
		return time.Time{}, fmt.Errorf("unsupported CMS SignerInfo version %d", signer.Version)
	}
	signerDigestHash, err := strongHashFromOID(signer.DigestAlgorithm.Algorithm)
	if err != nil {
		return time.Time{}, fmt.Errorf("CMS signer digest algorithm: %w", err)
	}
	if signer.SignatureAlgorithm.Algorithm.Equal(oidECDSASHA1) || signer.SignatureAlgorithm.Algorithm.Equal(oidRSASHA1) {
		return time.Time{}, errors.New("weak SHA-1 CMS signature algorithm")
	}
	sigAlg, err := cmsSignatureAlgorithm(signer.SignatureAlgorithm, signer.DigestAlgorithm)
	if err != nil {
		return time.Time{}, err
	}

	signerCert, err := matchSignerCert(candidateCerts, signer.SID)
	if err != nil {
		return time.Time{}, err
	}
	if tsa.Leaf != nil && !tsa.Leaf.Equal(signerCert) {
		return time.Time{}, errors.New("TSR signer certificate does not match trusted TSA leaf certificate")
	}

	signedData := tstInfoBytes
	var exactSetDER, canonicalDER []byte
	var strictAttrErr error
	recordStrict := func(e error) {
		if e != nil && strictAttrErr == nil {
			strictAttrErr = e
		}
	}

	if len(signer.UnsignedAttrs.FullBytes) > 0 {
		recordStrict(validateUnsignedAttrs(signer.UnsignedAttrs))
	}

	if len(signer.SignedAttrs.FullBytes) > 0 {
		var attrs []cmsAttribute
		var strictErr error
		attrs, exactSetDER, canonicalDER, strictErr, err = parseSignedAttrs(signer.SignedAttrs)
		if err != nil {
			return time.Time{}, err
		}
		recordStrict(strictErr)

		mdValues, mdErr := findCMSAttrValues(attrs, oidAttrMessageDigest)
		if len(mdValues) == 0 {
			return time.Time{}, errors.New("CMS signedAttrs missing messageDigest")
		}
		recordStrict(mdErr)
		computed, err := hashMessage(signerDigestHash, tstInfoBytes)
		if err != nil {
			return time.Time{}, err
		}
		mdMatched := false
		for _, rawVal := range mdValues {
			var msgDigest []byte
			if rest, err := asn1.Unmarshal(rawVal, &msgDigest); err != nil || len(rest) != 0 {
				recordStrict(errors.New("malformed CMS messageDigest attribute"))
				continue
			}
			if subtle.ConstantTimeCompare(msgDigest, computed) == 1 {
				mdMatched = true
			} else {
				recordStrict(errors.New("mismatched CMS messageDigest attribute"))
			}
		}
		if !mdMatched {
			return time.Time{}, errors.New("CMS messageDigest mismatch")
		}

		ctValues, ctErr := findCMSAttrValues(attrs, oidAttrContentType)
		recordStrict(ctErr)
		for _, ctRaw := range ctValues {
			var ct asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(ctRaw, &ct); err != nil || len(rest) != 0 {
				recordStrict(errors.New("malformed CMS contentType attribute"))
			} else if !ct.Equal(oidTSTInfoContentType) {
				recordStrict(errors.New("CMS signedAttrs contentType mismatch"))
			}
		}

		stValues, stErr := findCMSAttrValues(attrs, oidAttrSigningTime)
		recordStrict(stErr)
		for _, stRaw := range stValues {
			var signingTime time.Time
			if rest, err := asn1.Unmarshal(stRaw, &signingTime); err != nil || len(rest) != 0 {
				recordStrict(errors.New("malformed CMS signingTime attribute"))
			} else if signingTime.Before(signerCert.NotBefore) || signingTime.After(signerCert.NotAfter) {
				recordStrict(errors.New("CMS signingTime outside TSA signer certificate validity"))
			}
		}

		signedData = exactSetDER
	}

	if sigAlg == x509.PureEd25519 {
		edPub, ok := signerCert.PublicKey.(ed25519.PublicKey)
		if !ok {
			return time.Time{}, errors.New("TSA signer key is not Ed25519")
		}
		if err := validateEd25519PublicKey(edPub); err != nil {
			return time.Time{}, err
		}
		if err := validateEd25519Signature(signer.Signature); err != nil {
			return time.Time{}, err
		}
	}
	if err := signerCert.CheckSignature(sigAlg, exactSetDEROrData(signedData, exactSetDER), signer.Signature); err != nil {
		if strictAttrErr == nil || len(canonicalDER) == 0 || bytes.Equal(exactSetDER, canonicalDER) {
			return time.Time{}, fmt.Errorf("CMS signature verification failed: %w", err)
		}
		if cerr := signerCert.CheckSignature(sigAlg, canonicalDER, signer.Signature); cerr != nil {
			return time.Time{}, fmt.Errorf("CMS signature verification failed: %w", err)
		}
	}

	roots := x509.NewCertPool()
	roots.AddCert(tsa.Root)
	intermediates := x509.NewCertPool()
	for _, c := range tsa.Intermediates {
		if c != nil {
			intermediates.AddCert(c)
		}
	}
	for _, c := range embeddedCerts {
		if c != nil {
			intermediates.AddCert(c)
		}
	}
	chains, err := signerCert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		CurrentTime:   genTime,
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("TSA certificate chain verification failed: %w", err)
	}

	if err := verifyTSAPolicyOID(tst.Policy, signerCert, chains); err != nil {
		return time.Time{}, &fatalTSAError{err: err}
	}

	if err := verifyTSALeafAndChain(signerCert, chains); err != nil {
		return time.Time{}, &fatalTSAError{err: err}
	}

	if strictAttrErr != nil {
		return time.Time{}, &fatalTSAError{err: strictAttrErr}
	}

	return genTime, nil
}

func exactSetDEROrData(signedData, exactSetDER []byte) []byte {
	if len(exactSetDER) > 0 {
		return exactSetDER
	}
	return signedData
}

func extractEncapsulatedOctetString(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty encapsulated TSTInfo")
	}
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &rv)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid encapsulated TSTInfo ASN.1")
	}
	if rv.Class != asn1.ClassUniversal || rv.Tag != asn1.TagOctetString {
		return nil, errors.New("encapsulated TSTInfo is not OCTET STRING")
	}
	if !rv.IsCompound {
		return rv.Bytes, nil
	}
	var out []byte
	inner := rv.Bytes
	for len(inner) > 0 {
		var chunk []byte
		inner, err = asn1.Unmarshal(inner, &chunk)
		if err != nil {
			return nil, errors.New("invalid constructed TSTInfo OCTET STRING")
		}
		out = append(out, chunk...)
	}
	return out, nil
}

func parseCMSCertificates(raw []byte) ([]*x509.Certificate, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	s := cryptobyte.String(raw)
	var certs []*x509.Certificate
	for !s.Empty() {
		var certDER cryptobyte.String
		if !s.ReadASN1Element(&certDER, cryptobyte_asn1.SEQUENCE) {
			return nil, errors.New("invalid CMS certificate sequence")
		}
		c, err := x509.ParseCertificate(certDER)
		if err != nil {
			return nil, fmt.Errorf("parse CMS certificate: %w", err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// matchSignerCert accepts only IssuerAndSerialNumber, matching digitorus/pkcs7.
func matchSignerCert(certs []*x509.Certificate, sid asn1.RawValue) (*x509.Certificate, error) {
	if sid.Class != asn1.ClassUniversal || sid.Tag != asn1.TagSequence {
		return nil, errors.New("unsupported CMS SignerIdentifier (IssuerAndSerialNumber required)")
	}
	var ias cmsIssuerAndSerial
	rest, err := asn1.Unmarshal(sid.FullBytes, &ias)
	if err != nil || len(rest) != 0 || ias.SerialNumber == nil {
		return nil, errors.New("invalid CMS IssuerAndSerialNumber")
	}
	for _, c := range certs {
		if bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) && c.SerialNumber.Cmp(ias.SerialNumber) == 0 {
			return c, nil
		}
	}
	return nil, errors.New("CMS signer certificate not found by IssuerAndSerialNumber")
}

func parseSignedAttrs(raw asn1.RawValue) (attrs []cmsAttribute, exactSetDER, canonicalDER []byte, strictErr, parseErr error) {
	if raw.Class != asn1.ClassContextSpecific || raw.Tag != 0 || !raw.IsCompound || len(raw.FullBytes) < 2 || raw.FullBytes[0] != 0xA0 || len(raw.Bytes) == 0 {
		return nil, nil, nil, nil, errors.New("invalid CMS signedAttrs wrapper")
	}

	seenOIDs := make(map[string]bool)
	skippedAttr := false
	s := cryptobyte.String(raw.Bytes)
	var prevElem []byte
	for !s.Empty() {
		var elem cryptobyte.String
		if !s.ReadASN1Element(&elem, cryptobyte_asn1.SEQUENCE) {
			return nil, nil, nil, nil, errors.New("malformed CMS signedAttrs element")
		}
		if prevElem != nil && bytes.Compare(prevElem, elem) >= 0 && strictErr == nil {
			strictErr = errors.New("non-canonical CMS signedAttrs DER SET ordering")
		}
		prevElem = elem

		seqCopy := elem
		var seqBody cryptobyte.String
		if !seqCopy.ReadASN1(&seqBody, cryptobyte_asn1.SEQUENCE) || !seqCopy.Empty() {
			return nil, nil, nil, nil, errors.New("malformed CMS signed attribute SEQUENCE")
		}
		var oid asn1.ObjectIdentifier
		if !seqBody.ReadASN1ObjectIdentifier(&oid) {
			return nil, nil, nil, nil, errors.New("malformed CMS signed attribute OID")
		}
		var valElem cryptobyte.String
		if !seqBody.ReadASN1Element(&valElem, cryptobyte_asn1.SET) {
			if strictErr == nil {
				strictErr = errors.New("CMS signed attribute missing SET value")
			}
			skippedAttr = true
			oidKey := oid.String()
			seenOIDs[oidKey] = true
			continue
		}
		if !seqBody.Empty() && strictErr == nil {
			strictErr = errors.New("trailing elements in CMS signed attribute SEQUENCE")
		}
		valCopy := valElem
		var valBody cryptobyte.String
		if !valCopy.ReadASN1(&valBody, cryptobyte_asn1.SET) || !valCopy.Empty() {
			return nil, nil, nil, nil, errors.New("CMS signed attribute value is not SET")
		}
		if valBody.Empty() && strictErr == nil {
			strictErr = errors.New("CMS signed attribute value is empty SET")
		}
		if derr := validateStrictDER(valElem, 0); derr != nil && strictErr == nil {
			strictErr = fmt.Errorf("non-canonical CMS signed attribute DER: %w", derr)
		}
		oidKey := oid.String()
		if seenOIDs[oidKey] && strictErr == nil {
			strictErr = fmt.Errorf("duplicate CMS signed attribute OID %s", oidKey)
		}
		seenOIDs[oidKey] = true

		attrs = append(attrs, cmsAttribute{
			Type: oid,
			Value: asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSet,
				IsCompound: true,
				Bytes:      valBody,
				FullBytes:  valElem,
			},
		})
	}
	if len(attrs) == 0 {
		return nil, nil, nil, nil, errors.New("empty CMS signedAttrs")
	}

	// Verify signature against original DER bytes with ONLY outer IMPLICIT [0]
	// tag (0xA0) rewritten to EXPLICIT SET (0x31) per RFC 5652 §5.4.
	exactSetDER = append([]byte(nil), raw.FullBytes...)
	exactSetDER[0] = 0x31

	// Also build sorted DER SET OF for checking whether an upstream-compatible
	// signature exists when a strictAttrErr is recorded (so strict errors on
	// authenticated TSA tokens propagate fatally instead of being masked).
	// Disable this fallback whenever any attribute was skipped, since
	// re-marshaling a reduced attrs slice could verify an unauthenticated
	// tampered attribute against a signature over the original subset.
	if strictErr != nil && !skippedAttr {
		encoded, err := asn1.Marshal(struct {
			A []cmsAttribute `asn1:"set"`
		}{A: attrs})
		if err == nil {
			var seq asn1.RawValue
			if rest, err := asn1.Unmarshal(encoded, &seq); err == nil && len(rest) == 0 {
				canonicalDER = seq.Bytes
			}
		}
		if len(canonicalDER) == 0 {
			canonicalDER = exactSetDER
		}
	}
	return attrs, exactSetDER, canonicalDER, strictErr, nil
}

func validateUnsignedAttrs(raw asn1.RawValue) error {
	if raw.Class != asn1.ClassContextSpecific || raw.Tag != 1 || !raw.IsCompound {
		return errors.New("invalid CMS unsignedAttrs wrapper")
	}
	if len(raw.Bytes) == 0 {
		return errors.New("present CMS unsignedAttrs must not be empty")
	}
	s := cryptobyte.String(raw.Bytes)
	for !s.Empty() {
		var seqBody cryptobyte.String
		if !s.ReadASN1(&seqBody, cryptobyte_asn1.SEQUENCE) {
			return errors.New("CMS unsigned attribute is not SEQUENCE")
		}
		var oid asn1.ObjectIdentifier
		if !seqBody.ReadASN1ObjectIdentifier(&oid) {
			return errors.New("CMS unsigned attribute missing OID")
		}
		var valElem cryptobyte.String
		if !seqBody.ReadASN1Element(&valElem, cryptobyte_asn1.SET) {
			return errors.New("CMS unsigned attribute missing SET value")
		}
		if !seqBody.Empty() {
			return errors.New("trailing elements in CMS unsigned attribute SEQUENCE")
		}
		valCopy := valElem
		var valBody cryptobyte.String
		if !valCopy.ReadASN1(&valBody, cryptobyte_asn1.SET) || !valCopy.Empty() || valBody.Empty() {
			return errors.New("CMS unsigned attribute value is not non-empty SET")
		}
		if err := validateStrictDER(valElem, 0); err != nil {
			return fmt.Errorf("non-canonical CMS unsigned attribute DER: %w", err)
		}
	}
	return nil
}

// findCMSAttrValues returns every value across all matching attributes and
// records any duplicate-OID or multi-value violation without dropping later
// candidates.
func findCMSAttrValues(attrs []cmsAttribute, oid asn1.ObjectIdentifier) (values [][]byte, attrErr error) {
	attrCount := 0
	for _, attr := range attrs {
		if !attr.Type.Equal(oid) {
			continue
		}
		attrCount++
		if attrCount > 1 && attrErr == nil {
			attrErr = fmt.Errorf("duplicate CMS signed attribute %s", oid)
		}
		rem := attr.Value.Bytes
		valCount := 0
		for len(rem) > 0 {
			var elem asn1.RawValue
			var err error
			rem, err = asn1.Unmarshal(rem, &elem)
			if err != nil {
				if attrErr == nil {
					attrErr = fmt.Errorf("malformed CMS signed attribute %s", oid)
				}
				break
			}
			valCount++
			if valCount > 1 && attrErr == nil {
				attrErr = fmt.Errorf("CMS signed attribute %s must contain a single value", oid)
			}
			values = append(values, elem.FullBytes)
		}
		if valCount == 0 && attrErr == nil {
			attrErr = fmt.Errorf("empty CMS signed attribute %s", oid)
		}
	}
	return values, attrErr
}

const maxDERValidationDepth = 16

func isUniversalPrimitiveOnlyTag(tag uint32) bool {
	switch tag {
	case 1, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 14, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30, 31, 32, 33, 34:
		return true
	default:
		return false
	}
}

func isUniversalConstructedOnlyTag(tag uint32) bool {
	switch tag {
	case 8, 11, 16, 17, 29:
		return true
	default:
		return false
	}
}

// validateStrictDER enforces definite-length minimal DER encoding, universal
// tag construction rules, complete consumption, primitive canonicality
// (BOOLEAN, INTEGER, NULL), and ascending DER SET element ordering up to
// maxDERValidationDepth.
func validateStrictDER(data []byte, depth int) error {
	if depth > maxDERValidationDepth {
		return errors.New("ASN.1 DER nesting depth exceeded")
	}
	if len(data) == 0 {
		return errors.New("empty DER input")
	}
	pos := 0
	for pos < len(data) {
		tagByte := data[pos]
		pos++
		tagClass := tagByte >> 6
		constructed := tagByte&0x20 != 0
		tagNum := uint32(tagByte & 0x1f)
		if tagNum == 0x1f {
			if pos >= len(data) {
				return errors.New("truncated high-tag-number DER tag")
			}
			if data[pos] == 0x80 {
				return errors.New("non-minimal DER high-tag-number encoding")
			}
			var high uint32
			count := 0
			for {
				if pos >= len(data) || count >= 4 {
					return errors.New("invalid DER high-tag-number")
				}
				b := data[pos]
				pos++
				count++
				high = (high << 7) | uint32(b&0x7f)
				if b&0x80 == 0 {
					break
				}
			}
			if high < 31 {
				return errors.New("non-minimal DER high-tag-number (< 31)")
			}
			tagNum = high
		}

		if tagClass == 0 {
			if tagNum == 0 || tagNum == 15 {
				return fmt.Errorf("forbidden universal ASN.1 tag %d in DER", tagNum)
			}
			if isUniversalPrimitiveOnlyTag(tagNum) && constructed {
				return fmt.Errorf("primitive-only universal ASN.1 tag %d must not be constructed", tagNum)
			}
			if isUniversalConstructedOnlyTag(tagNum) && !constructed {
				return fmt.Errorf("constructed-only universal ASN.1 tag %d must be constructed", tagNum)
			}
		}

		if pos >= len(data) {
			return errors.New("truncated DER length")
		}
		lenByte := data[pos]
		pos++
		if lenByte == 0x80 {
			return errors.New("indefinite DER length forbidden")
		}
		var valLen64 uint64
		if lenByte < 0x80 {
			valLen64 = uint64(lenByte)
		} else {
			numLenBytes := int(lenByte & 0x7f)
			if numLenBytes == 0 || numLenBytes > 4 || numLenBytes > len(data)-pos {
				return errors.New("invalid DER long-form length")
			}
			if data[pos] == 0x00 {
				return errors.New("non-minimal DER length leading zero")
			}
			for i := 0; i < numLenBytes; i++ {
				valLen64 = (valLen64 << 8) | uint64(data[pos+i])
			}
			pos += numLenBytes
			if valLen64 < 128 {
				return errors.New("non-minimal DER long-form length (< 128)")
			}
		}
		if valLen64 > uint64(len(data)-pos) {
			return errors.New("DER value exceeds remaining buffer")
		}
		valLen := int(valLen64)
		valBytes := data[pos : pos+valLen]
		pos += valLen

		if constructed {
			if len(valBytes) > 0 {
				if err := validateStrictDER(valBytes, depth+1); err != nil {
					return err
				}
				if tagByte == 0x31 {
					if err := validateDERSetOrder(valBytes); err != nil {
						return err
					}
				}
			}
		} else if tagClass == 0 {
			switch tagByte {
			case 0x01: // BOOLEAN
				if len(valBytes) != 1 || (valBytes[0] != 0x00 && valBytes[0] != 0xff) {
					return errors.New("non-canonical DER BOOLEAN")
				}
			case 0x02: // INTEGER
				if len(valBytes) == 0 {
					return errors.New("empty DER INTEGER")
				}
				if len(valBytes) > 1 {
					if (valBytes[0] == 0x00 && valBytes[1]&0x80 == 0) ||
						(valBytes[0] == 0xff && valBytes[1]&0x80 != 0) {
						return errors.New("non-minimal DER INTEGER")
					}
				}
			case 0x05: // NULL
				if len(valBytes) != 0 {
					return errors.New("non-empty DER NULL")
				}
			}
		}
	}
	return nil
}

func validateDERSetOrder(setBody []byte) error {
	s := cryptobyte.String(setBody)
	var prev []byte
	for !s.Empty() {
		var elem cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !s.ReadAnyASN1Element(&elem, &tag) {
			return errors.New("malformed DER SET element")
		}
		if prev != nil && bytes.Compare(prev, elem) > 0 {
			return errors.New("unsorted DER SET elements")
		}
		prev = elem
	}
	return nil
}

func strongHashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidDigestSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidDigestSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidDigestSHA512):
		return crypto.SHA512, nil
	case oid.Equal(oidDigestSHA1):
		return 0, errors.New("weak hash algorithm SHA-1")
	default:
		return 0, fmt.Errorf("unsupported hash OID %s", oid)
	}
}

func cmsSignatureAlgorithm(sigAlg, digestAlg pkix.AlgorithmIdentifier) (x509.SignatureAlgorithm, error) {
	alg := sigAlg.Algorithm
	switch {
	case alg.Equal(oidMLDSA44), alg.Equal(oidMLDSA65), alg.Equal(oidMLDSA87):
		return 0, errors.New("ML-DSA TSA signatures are not supported")
	case alg.Equal(oidECDSASHA256):
		return x509.ECDSAWithSHA256, nil
	case alg.Equal(oidECDSASHA384):
		return x509.ECDSAWithSHA384, nil
	case alg.Equal(oidECDSASHA512):
		return x509.ECDSAWithSHA512, nil
	case alg.Equal(oidPublicKeyEC):
		if !paramsAbsentOrNull(sigAlg.Parameters) {
			return 0, errors.New("id-ecPublicKey parameters must be absent or NULL")
		}
		return ecdsaSigAlgFromDigest(digestAlg.Algorithm)
	case alg.Equal(oidECDSAP256Curve), alg.Equal(oidECDSAP384Curve), alg.Equal(oidECDSAP521Curve):
		return ecdsaSigAlgFromDigest(digestAlg.Algorithm)
	case alg.Equal(oidRSAEncryption), alg.Equal(oidRSASHA256), alg.Equal(oidRSASHA384), alg.Equal(oidRSASHA512):
		switch {
		case digestAlg.Algorithm.Equal(oidDigestSHA256):
			return x509.SHA256WithRSA, nil
		case digestAlg.Algorithm.Equal(oidDigestSHA384):
			return x509.SHA384WithRSA, nil
		case digestAlg.Algorithm.Equal(oidDigestSHA512):
			return x509.SHA512WithRSA, nil
		default:
			return 0, errors.New("unsupported RSA digest algorithm")
		}
	case alg.Equal(oidEd25519):
		return x509.PureEd25519, nil
	default:
		return 0, fmt.Errorf("unsupported CMS signature algorithm %s", alg)
	}
}

func ecdsaSigAlgFromDigest(digestOID asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	switch {
	case digestOID.Equal(oidDigestSHA256):
		return x509.ECDSAWithSHA256, nil
	case digestOID.Equal(oidDigestSHA384):
		return x509.ECDSAWithSHA384, nil
	case digestOID.Equal(oidDigestSHA512):
		return x509.ECDSAWithSHA512, nil
	default:
		return 0, errors.New("unsupported ECDSA digest algorithm")
	}
}

func paramsAbsentOrNull(p asn1.RawValue) bool {
	if p.Class == 0 && p.Tag == 0 && !p.IsCompound && len(p.Bytes) == 0 && len(p.FullBytes) == 0 {
		return true
	}
	if len(p.FullBytes) != 0 {
		return len(p.FullBytes) == 2 && p.FullBytes[0] == 0x05 && p.FullBytes[1] == 0x00
	}
	return p.Class == 0 && p.Tag == asn1.TagNull && !p.IsCompound && len(p.Bytes) == 0
}

func verifyTSAPolicyOID(policyOID asn1.ObjectIdentifier, signerCert *x509.Certificate, chains [][]*x509.Certificate) error {
	checkCert := func(c *x509.Certificate) error {
		_, isMLDSA := c.PublicKey.(*mldsa.PublicKey)
		switch {
		case policyOID.Equal(oidTSAPolicy):
			if isMLDSA {
				return errors.New("TSA baseline policy OID does not allow ML-DSA")
			}
		case policyOID.Equal(oidTSAPolicyPQC):
			if !isMLDSA {
				return errors.New("TSA PQC policy OID requires ML-DSA certificate chain")
			}
		}
		return nil
	}
	if err := checkCert(signerCert); err != nil {
		return err
	}
	var lastErr error
	for _, chain := range chains {
		ok := true
		for i := 1; i < len(chain); i++ {
			if err := checkCert(chain[i]); err != nil {
				ok = false
				lastErr = err
				break
			}
		}
		if ok {
			return nil
		}
	}
	return lastErr
}

func verifyTSALeafAndChain(leaf *x509.Certificate, chains [][]*x509.Certificate) error {
	if leaf.IsCA {
		return errors.New("TSA signer certificate must not be a CA")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return errors.New("TSA signer certificate key usage must permit signing")
	}
	criticalEKU := false
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidExtKeyUsage) {
			criticalEKU = ext.Critical
			break
		}
	}
	if !criticalEKU {
		return errors.New("TSA signer certificate EKU must be critical")
	}
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) != 1 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping {
		return errors.New("TSA signer certificate must have solely id-kp-timeStamping EKU")
	}

	var lastErr error
	for _, chain := range chains {
		ok := true
		for i := 1; i < len(chain)-1; i++ {
			inter := chain[i]
			if len(inter.ExtKeyUsage) == 0 {
				continue
			}
			allows := false
			for _, eku := range inter.ExtKeyUsage {
				if eku == x509.ExtKeyUsageTimeStamping || eku == x509.ExtKeyUsageAny {
					allows = true
					break
				}
			}
			if !allows {
				ok = false
				lastErr = errors.New("TSA intermediate certificate EKU does not allow timestamping")
				break
			}
		}
		if ok {
			return nil
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return nil
}
