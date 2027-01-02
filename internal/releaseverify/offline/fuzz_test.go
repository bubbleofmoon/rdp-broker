package offline

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

func buildFuzzTSAFixture(tb testing.TB) (*TimestampAuthority, []byte, []byte) {
	tb.Helper()
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fuzz-tsa-root"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		tb.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		tb.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	ekuVal, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		tb.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "fuzz-tsa-leaf"},
		NotBefore:    now.Add(-12 * time.Hour),
		NotAfter:     now.Add(180 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{
			Id:       oidExtKeyUsage,
			Critical: true,
			Value:    ekuVal,
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootCert, &leafKey.PublicKey, rootKey)
	if err != nil {
		tb.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		tb.Fatal(err)
	}

	artifact := []byte("fuzz-artifact-signature")
	artifactHash := sha256.Sum256(artifact)
	tst := tstInfoASN1{
		Version: 1,
		Policy:  oidTSAPolicy,
		MessageImprint: messageImprintASN1{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
			HashedMessage: artifactHash[:],
		},
		SerialNumber: big.NewInt(42),
		GenTime:      now,
	}
	tstBytes, err := asn1.Marshal(tst)
	if err != nil {
		tb.Fatal(err)
	}
	tstDigest := sha256.Sum256(tstBytes)

	ctVal, _ := asn1.Marshal(oidTSTInfoContentType)
	mdVal, _ := asn1.Marshal(tstDigest[:])
	stVal, _ := asn1.Marshal(now)
	attrs := []cmsAttribute{
		{Type: oidAttrContentType, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctVal}},
		{Type: oidAttrMessageDigest, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdVal}},
		{Type: oidAttrSigningTime, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: stVal}},
	}
	encodedAttrs, err := asn1.Marshal(struct {
		A []cmsAttribute `asn1:"set"`
	}{A: attrs})
	if err != nil {
		tb.Fatal(err)
	}
	var seqAttrs asn1.RawValue
	if _, err := asn1.Unmarshal(encodedAttrs, &seqAttrs); err != nil {
		tb.Fatal(err)
	}
	var setAttrs asn1.RawValue
	if _, err := asn1.Unmarshal(seqAttrs.Bytes, &setAttrs); err != nil {
		tb.Fatal(err)
	}

	attrDigest := sha256.Sum256(seqAttrs.Bytes)
	sig, err := ecdsa.SignASN1(rand.Reader, leafKey, attrDigest[:])
	if err != nil {
		tb.Fatal(err)
	}

	iasBytes, err := asn1.Marshal(cmsIssuerAndSerial{
		Issuer:       asn1.RawValue{FullBytes: leafCert.RawIssuer},
		SerialNumber: leafCert.SerialNumber,
	})
	if err != nil {
		tb.Fatal(err)
	}
	encapOctet, err := asn1.Marshal(tstBytes)
	if err != nil {
		tb.Fatal(err)
	}
	sd := cmsSignedData{
		Version:          3,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{{Algorithm: oidDigestSHA256}},
		EncapContentInfo: cmsContentInfo{
			ContentType: oidTSTInfoContentType,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: encapOctet},
		},
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: leafCert.Raw},
		SignerInfos: []cmsSignerInfo{{
			Version:            1,
			SID:                asn1.RawValue{FullBytes: iasBytes},
			DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256},
			SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: setAttrs.Bytes},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256},
			Signature:          sig,
		}},
	}
	sdBytes, err := asn1.Marshal(sd)
	if err != nil {
		tb.Fatal(err)
	}
	tokenBytes, err := asn1.Marshal(cmsContentInfo{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdBytes},
	})
	if err != nil {
		tb.Fatal(err)
	}
	tsrBytes, err := asn1.Marshal(tsrASN1{
		Status:         pkiStatusInfoASN1{Status: 0},
		TimeStampToken: asn1.RawValue{FullBytes: tokenBytes},
	})
	if err != nil {
		tb.Fatal(err)
	}

	tsa := &TimestampAuthority{
		URI:        "https://fuzz-tsa.example.test",
		Leaf:       leafCert,
		Root:       rootCert,
		ValidStart: now.Add(-24 * time.Hour),
		ValidEnd:   now.Add(24 * time.Hour),
	}
	return tsa, artifact, tsrBytes
}

func TestFuzzTSASeedVerifies(t *testing.T) {
	tsa, artifact, seedTSR := buildFuzzTSAFixture(t)
	if _, err := verifyTimestampResponse(seedTSR, artifact, tsa); err != nil {
		t.Fatalf("fuzz TSA seed failed verification: %v", err)
	}
}

func TestEd25519CanonicalAndSmallOrderValidation(t *testing.T) {
	// All 8 canonical RFC 8032 small-order points must be rejected.
	smallOrderHex := []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
	}
	for _, h := range smallOrderHex {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateEd25519PublicKey(ed25519.PublicKey(b)); err == nil {
			t.Fatalf("accepted small-order Ed25519 key %s", h)
		}
	}

	// Non-canonical y >= p (2^255 - 19 = edff...7f) must be rejected.
	nonCanon, _ := hex.DecodeString("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	if err := validateEd25519PublicKey(ed25519.PublicKey(nonCanon)); err == nil {
		t.Fatal("accepted non-canonical Ed25519 point y == p")
	}

	// Non-canonical signature S >= L must be rejected.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateEd25519PublicKey(pub); err != nil {
		t.Fatalf("rejected valid Ed25519 key: %v", err)
	}
	sig := ed25519.Sign(priv, []byte("msg"))
	if err := validateEd25519Signature(sig); err != nil {
		t.Fatalf("rejected valid Ed25519 signature: %v", err)
	}
	badS := append([]byte(nil), sig...)
	for i := 32; i < 64; i++ {
		badS[i] = 0xff
	}
	if err := validateEd25519Signature(badS); err == nil {
		t.Fatal("accepted Ed25519 signature with S >= L")
	}
	badR := append([]byte(nil), sig...)
	copy(badR[:32], nonCanon)
	if err := validateEd25519Signature(badR); err == nil {
		t.Fatal("accepted Ed25519 signature with non-canonical R")
	}
}

func FuzzCompactBundleParse(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{},"dsseEnvelope":{}}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"} trailing`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_, _ = parseBundle(data)
	})
}

func FuzzCompactInclusionProof(f *testing.F) {
	h := sha256.Sum256([]byte("seed"))
	seed := make([]byte, 16+32+32)
	binary.BigEndian.PutUint64(seed[0:8], 0)
	binary.BigEndian.PutUint64(seed[8:16], 1)
	copy(seed[16:48], h[:])
	copy(seed[48:80], h[:])
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 80 || len(data) > 4096 {
			return
		}
		idx := binary.BigEndian.Uint64(data[0:8])
		size := binary.BigEndian.Uint64(data[8:16])
		leaf := data[16:48]
		root := data[48:80]
		rem := data[80:]
		var proof [][]byte
		for len(rem) >= 32 && len(proof) < 64 {
			proof = append(proof, rem[:32])
			rem = rem[32:]
		}
		_ = verifyInclusionProof(idx, size, leaf, proof, root)
		_, _ = parseSignedCheckpoint(string(data))
	})
}

func FuzzCompactSCT(f *testing.F) {
	f.Add([]byte{0x04, 0x04, 0x00, 0x02, 0x00, 0x00})
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		_, _ = parseSCTExtensionValue(data)
		_, _ = removeSCTListExtension(data)
	})
}

func FuzzCompactTSA(f *testing.F) {
	tsa, artifact, validSeed := buildFuzzTSAFixture(f)
	f.Add(validSeed)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		_, _ = verifyTimestampResponse(data, artifact, tsa)
	})
}
