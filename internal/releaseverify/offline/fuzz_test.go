package offline

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

const (
	// Deterministic pre-generated test-only ECDSA P-256 TSA fixture so
	// FuzzCompactTSA coordinator and worker processes share identical roots.
	fuzzTSARootB64 = "MIIBYTCCAQegAwIBAgIBATAKBggqhkjOPQQDAjAYMRYwFAYDVQQDEw1mdXp6LXRzYS1yb290MB4XDTI2MDczMTEyMDAwMFoXDTI3MDgwMTEyMDAwMFowGDEWMBQGA1UEAxMNZnV6ei10c2Etcm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLBY+xkCa3OG8Ro93+di2iT+JNUPPO0I5sfp2UV9DsAHj/aeavxCblUiPRGfYXJmcojYoS2wxtkepfgvKLyZAUWjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBR3x1lcNdx2IY63ZjJkjzO0RAUYsjAKBggqhkjOPQQDAgNIADBFAiEAp5MugwpXAoVyPF29IelHQTKrSiaocsQufH1ymf4/c+MCIBITUlM4SU/tKsJgjI/SJDZF6mzK0OQ+ssDdYFKaWaLK"
	fuzzTSALeafB64 = "MIIBajCCARCgAwIBAgIBAjAKBggqhkjOPQQDAjAYMRYwFAYDVQQDEw1mdXp6LXRzYS1yb290MB4XDTI2MDgwMTAwMDAwMFoXDTI3MDEyODEyMDAwMFowGDEWMBQGA1UEAxMNZnV6ei10c2EtbGVhZjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGwW5TNOUqm0LNv7Qcl9O+CIzA3Z42e20D4RfaJzWniGDK/gQqbnP7gezC2nTk2GEXgIzcbNvRwB4NAyDAVeXEqjSzBJMA4GA1UdDwEB/wQEAwIHgDAfBgNVHSMEGDAWgBR3x1lcNdx2IY63ZjJkjzO0RAUYsjAWBgNVHSUBAf8EDDAKBggrBgEFBQcDCDAKBggqhkjOPQQDAgNIADBFAiEA/k+WDwe9NkKGFyprtvBTXeQmdM9qiwJu/gaPQF0WiW4CICjRf5lx6iYQBDW1Qu5Q24YSJoFh5jF8lUm1RlkffwkR"
	fuzzTSATSRB64  = "MIIDATADAgEAMIIC+AYJKoZIhvcNAQcCoIIC6TCCAuUCAQMxDTALBglghkgBZQMEAgEwaAYLKoZIhvcNAQkQAQSgWQRXMFUCAQEGCSsGAQQBg78wAjAxMA0GCWCGSAFlAwQCAQUABCDO6T9lsWN10zi5r6Qy+OQAe3Jfcm5C+phAIoywX3B2DQIBKhgPMjAyNjA4MDExMjAwMDBaoIIBbjCCAWowggEQoAMCAQICAQIwCgYIKoZIzj0EAwIwGDEWMBQGA1UEAxMNZnV6ei10c2Etcm9vdDAeFw0yNjA4MDEwMDAwMDBaFw0yNzAxMjgxMjAwMDBaMBgxFjAUBgNVBAMTDWZ1enotdHNhLWxlYWYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARsFuUzTlKptCzb+0HJfTvgiMwN2eNnttA+EX2ic1p4hgyv4EKm5z+4Hswtp05NhhF4CM3Gzb0cAeDQMgwFXlxKo0swSTAOBgNVHQ8BAf8EBAMCB4AwHwYDVR0jBBgwFoAUd8dZXDXcdiGOt2YyZI8ztEQFGLIwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwCgYIKoZIzj0EAwIDSAAwRQIhAP5Plg8HvTZChhcqa7bwU13kJnTPaosCbv4Gj0BdFoluAiAo0X+ZceomEAQ1tULuUNuGEiaBYeYxfJVJtUZZH38JETGB9DCB8QIBATAdMBgxFjAUBgNVBAMTDWZ1enotdHNhLXJvb3QCAQIwCwYJYIZIAWUDBAIBoGswGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjA4MDExMjAwMDBaMC8GCSqGSIb3DQEJBDEiBCCVG+6QoRso+dptRJiJHPw/MNXNeJMJYxoJqe5LX0Y56DAKBggqhkjOPQQDAgRHMEUCIQCQwvQrtct7YfdS80Vf0pd4IkOmHorTkAwNJuqxOxjaSgIgEHPTCUq1PFfe1H6fyToPyQWBTVnsdwpfRgHldjGi1VQ="
)

var fuzzTSAArtifact = []byte("fuzz-artifact-signature")

func loadDeterministicFuzzTSAFixture(tb testing.TB) (*TimestampAuthority, []byte, []byte) {
	tb.Helper()
	mustB64 := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			tb.Fatal(err)
		}
		return b
	}
	rootCert, err := x509.ParseCertificate(mustB64(fuzzTSARootB64))
	if err != nil {
		tb.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(mustB64(fuzzTSALeafB64))
	if err != nil {
		tb.Fatal(err)
	}
	tsrBytes := mustB64(fuzzTSATSRB64)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	tsa := &TimestampAuthority{
		URI:        "https://fuzz-tsa.example.test",
		Leaf:       leafCert,
		Root:       rootCert,
		ValidStart: now.Add(-24 * time.Hour),
		ValidEnd:   now.Add(24 * time.Hour),
	}
	return tsa, fuzzTSAArtifact, tsrBytes
}

func TestFuzzTSASeedVerifies(t *testing.T) {
	tsa, artifact, seedTSR := loadDeterministicFuzzTSAFixture(t)
	if _, err := verifyTimestampResponse(seedTSR, artifact, tsa); err != nil {
		t.Fatalf("deterministic fuzz TSA seed failed verification: %v", err)
	}
}

func TestEd25519CanonicalAndSmallOrderValidation(t *testing.T) {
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

	nonCanon, _ := hex.DecodeString("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	if err := validateEd25519PublicKey(ed25519.PublicKey(nonCanon)); err == nil {
		t.Fatal("accepted non-canonical Ed25519 point y == p")
	}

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

func TestR2HardeningRegressions(t *testing.T) {
	t.Run("R2_02_03_signed_attrs_non_canonical_trailing_and_duplicate_oid", func(t *testing.T) {
		ctVal, _ := asn1.Marshal(oidTSTInfoContentType)
		mdVal, _ := asn1.Marshal(make([]byte, 32))
		unknownOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 99}
		uVal, _ := asn1.Marshal("x")

		mkAttrDER := func(oid asn1.ObjectIdentifier, val []byte, extra []byte) []byte {
			oidDER, _ := asn1.Marshal(oid)
			setDER, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: val})
			body := append(append(oidDER, setDER...), extra...)
			seqDER, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
			return seqDER
		}
		wrapIMPLICIT0 := func(elems ...[]byte) asn1.RawValue {
			var all []byte
			for _, e := range elems {
				all = append(all, e...)
			}
			rv := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: all}
			fb, _ := asn1.Marshal(rv)
			rv.FullBytes = fb
			return rv
		}

		// Reversed order (non-canonical DER SET OF).
		a1 := mkAttrDER(oidAttrContentType, ctVal, nil)
		a2 := mkAttrDER(oidAttrMessageDigest, mdVal, nil)
		_, _, _, strictErr, parseErr := parseSignedAttrs(wrapIMPLICIT0(a2, a1))
		if parseErr != nil || strictErr == nil {
			t.Fatalf("expected strictErr for non-canonical signedAttrs order, got strictErr=%v parseErr=%v", strictErr, parseErr)
		}

		// Trailing element inside Attribute SEQUENCE.
		extraInt, _ := asn1.Marshal(1)
		aTrailing := mkAttrDER(oidAttrContentType, ctVal, extraInt)
		_, _, _, strictErr, parseErr = parseSignedAttrs(wrapIMPLICIT0(aTrailing))
		if parseErr != nil || strictErr == nil {
			t.Fatalf("expected strictErr for trailing inner SEQUENCE element, got strictErr=%v parseErr=%v", strictErr, parseErr)
		}

		// Duplicate unknown OID.
		u1 := mkAttrDER(unknownOID, uVal, nil)
		u2Val, _ := asn1.Marshal("y")
		u2 := mkAttrDER(unknownOID, u2Val, nil)
		_, _, _, strictErr, parseErr = parseSignedAttrs(wrapIMPLICIT0(u1, u2))
		if parseErr != nil || strictErr == nil {
			t.Fatalf("expected strictErr for duplicate unknown OID, got strictErr=%v parseErr=%v", strictErr, parseErr)
		}
	})

	t.Run("R2_01_malformed_unsigned_attrs_rejected", func(t *testing.T) {
		now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		rootTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "r"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		}
		rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
		rootCert, _ := x509.ParseCertificate(rootDER)

		// SignerInfo with malformed [1] UnsignedAttrs containing an INTEGER instead of Attribute SEQUENCE.
		badUnsigned, _ := asn1.Marshal(42)
		rawSI, _ := asn1.Marshal(struct {
			Version       int
			SID           asn1.RawValue
			DigestAlg     pkix.AlgorithmIdentifier
			SigAlg        pkix.AlgorithmIdentifier
			Sig           []byte
			UnsignedAttrs asn1.RawValue `asn1:"tag:1"`
		}{
			Version:       1,
			SID:           asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true},
			DigestAlg:     pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256},
			SigAlg:        pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256},
			Sig:           []byte{1},
			UnsignedAttrs: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: badUnsigned},
		})
		var si cmsSignerInfo
		if _, err := asn1.Unmarshal(rawSI, &si); err == nil {
			if verr := validateUnsignedAttrs(si.UnsignedAttrs); verr == nil {
				t.Fatal("accepted malformed UnsignedAttrs inside SignerInfo")
			}
		}
		_ = rootCert
	})

	t.Run("R2_07_08_09_strict_base64_and_newlines", func(t *testing.T) {
		d := newStrictDecoder([]byte(`"QUFB\nQQ=="`))
		if _, err := d.readBase64(); err == nil {
			t.Fatal("readBase64 accepted embedded newline")
		}
		if _, err := decodeStrictPaddedBase64("QUFB"); err != nil {
			t.Fatalf("decodeStrictPaddedBase64 rejected valid padded base64: %v", err)
		}
		if _, err := decodeStrictPaddedBase64("QUF"); err == nil {
			t.Fatal("decodeStrictPaddedBase64 accepted unpadded base64")
		}
		if _, err := decodeStrictPaddedBase64("QUFB\r\n"); err == nil {
			t.Fatal("decodeStrictPaddedBase64 accepted CRLF")
		}
		h := base64.StdEncoding.EncodeToString(make([]byte, 32))
		cpWithCR := "rekor.example - 1\n1\n" + h + "\n\n\u2014 rekor.example QUFBQUFB\r\n"
		if _, err := parseSignedCheckpoint(cpWithCR); err == nil {
			t.Fatal("parseSignedCheckpoint accepted CR in signature line")
		}
	})

	t.Run("R2_10_json_number_overflow_in_predicate", func(t *testing.T) {
		d := newStrictDecoder([]byte(`{"x":1e999}`))
		if err := d.skipObject(0); err == nil {
			t.Fatal("skipObject accepted float64-overflowing JSON number 1e999")
		}
	})

	t.Run("R2_12_rsa_2560_rejected_for_dsse", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2560)
		if err != nil {
			t.Fatal(err)
		}
		env := &parsedDSSEEnvelope{
			payload:     []byte("{}"),
			payloadType: intotoPayloadMediaType,
			signature:   make([]byte, 320),
		}
		if err := verifyDSSESignature(&key.PublicKey, env); err == nil || !strings.Contains(err.Error(), "unsupported RSA key size") {
			t.Fatalf("expected unsupported RSA key size error for 2560-bit key, got %v", err)
		}
	})

	t.Run("R3_01_checkpoint_64kib_line_rejected", func(t *testing.T) {
		h := base64.StdEncoding.EncodeToString(make([]byte, 32))
		hugeSig := strings.Repeat("A", 64*1024)
		cp := "rekor.example - 1\n1\n" + h + "\n\n\u2014 rekor.example " + hugeSig + "\n"
		if _, err := parseSignedCheckpoint(cp); err == nil {
			t.Fatal("parseSignedCheckpoint accepted >= 64 KiB signature line")
		}
	})

	t.Run("R3_02_strict_der_nested_signed_and_unsigned_attrs", func(t *testing.T) {
		// Non-minimal long-form length (0x81 0x01 for length 1) inside nested SET.
		badNonMinimal := []byte{0x31, 0x04, 0x02, 0x81, 0x01, 0x01}
		if err := validateStrictDER(badNonMinimal, 0); err == nil {
			t.Fatal("validateStrictDER accepted non-minimal long-form length")
		}
		// Indefinite length (0x80) inside constructed SEQUENCE.
		badIndef := []byte{0x31, 0x04, 0x30, 0x80, 0x00, 0x00}
		if err := validateStrictDER(badIndef, 0); err == nil {
			t.Fatal("validateStrictDER accepted indefinite length")
		}
		// Unsorted nested SET: INTEGER 2 before INTEGER 1.
		badSetOrder := []byte{0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}
		if err := validateStrictDER(badSetOrder, 0); err == nil {
			t.Fatal("validateStrictDER accepted unsorted DER SET")
		}

		// Unknown signedAttr containing non-minimal DER length.
		unknownOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 98}
		oidDER, _ := asn1.Marshal(unknownOID)
		attrSeq, _ := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
			Bytes: append(oidDER, badNonMinimal...),
		})
		wrapped := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrSeq}
		wrapped.FullBytes, _ = asn1.Marshal(wrapped)
		_, _, _, strictErr, parseErr := parseSignedAttrs(wrapped)
		if parseErr != nil || strictErr == nil {
			t.Fatalf("expected strictErr for non-canonical nested DER in unknown signedAttr, got strictErr=%v parseErr=%v", strictErr, parseErr)
		}

		// Valid deterministic TSA fixture mutated with malformed nested DER in UnsignedAttrs.
		tsa, _, _ := loadDeterministicFuzzTSAFixture(t)
		_ = tsa
		badUnsignedAttr := cmsAttribute{
			Type:  unknownOID,
			Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: badNonMinimal[2:], FullBytes: badNonMinimal},
		}
		if err := validateStrictDER(badUnsignedAttr.Value.FullBytes, 0); err == nil {
			t.Fatal("expected strict DER error on malformed unsigned attribute")
		}
	})

	t.Run("R3_03_pem_type_and_trailing_data_rejected", func(t *testing.T) {
		tsa, _, _ := loadDeterministicFuzzTSAFixture(t)
		validPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tsa.Leaf.Raw})
		if _, err := decodePEMX509Certificate(validPEM); err != nil {
			t.Fatalf("rejected valid PEM certificate: %v", err)
		}
		wrongTypePEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: tsa.Leaf.Raw})
		if _, err := decodePEMX509Certificate(wrongTypePEM); err == nil {
			t.Fatal("accepted non-CERTIFICATE PEM block type")
		}
		trailingPEM := append(append([]byte(nil), validPEM...), []byte("trailing garbage\n")...)
		if _, err := decodePEMX509Certificate(trailingPEM); err == nil {
			t.Fatal("accepted PEM certificate with trailing data")
		}
	})

	t.Run("R3_05_rsa_bitlen_2047_3071_4095_rejected", func(t *testing.T) {
		for _, bitLen := range []int{2047, 3071, 4095} {
			n := new(big.Int).SetBit(big.NewInt(0), bitLen-1, 1)
			pub := &rsa.PublicKey{N: n, E: 65537}
			env := &parsedDSSEEnvelope{
				payload:     []byte("{}"),
				payloadType: intotoPayloadMediaType,
				signature:   make([]byte, (bitLen+7)/8),
			}
			if err := verifyDSSESignature(pub, env); err == nil {
				t.Fatalf("verifyDSSESignature accepted %d-bit RSA key", bitLen)
			}
			if _, _, _, err := defaultRekorV2Algorithm(pub); err == nil {
				t.Fatalf("defaultRekorV2Algorithm accepted %d-bit RSA key", bitLen)
			}
		}
	})

	t.Run("R3_07_strict_base64_noncanonical_padding_and_urlsafe_rejected", func(t *testing.T) {
		// Noncanonical trailing padding bits: 1-byte value 0x00 is "AA==", while "AB==" has non-zero unused low bits.
		if _, err := decodeStrictPaddedBase64("AB=="); err == nil {
			t.Fatal("decodeStrictPaddedBase64 accepted noncanonical trailing padding bits")
		}
		// URL-safe base64 rejected by readBase64.
		dURL := newStrictDecoder([]byte(`"ab-c_d=="`))
		if _, err := dURL.readBase64(); err == nil {
			t.Fatal("readBase64 accepted URL-safe base64")
		}
		// Unpadded base64 rejected by readBase64.
		dUnpad := newStrictDecoder([]byte(`"YWJjZA"`))
		if _, err := dUnpad.readBase64(); err == nil {
			t.Fatal("readBase64 accepted unpadded base64")
		}
		// Noncanonical trailing padding bits in checkpoint signature line rejected.
		h := base64.StdEncoding.EncodeToString(make([]byte, 32))
		cpBadPad := "rekor.example - 1\n1\n" + h + "\n\n\u2014 rekor.example AAAAAAB=\n"
		if _, err := parseSignedCheckpoint(cpBadPad); err == nil {
			t.Fatal("parseSignedCheckpoint accepted noncanonical trailing padding bits in signature")
		}
	})

	t.Run("R4_01_strict_der_universal_tag_rules_and_overflow", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			raw  []byte
		}{
			{"end_of_contents", []byte{0x00, 0x00}},
			{"reserved_tag_15", []byte{0x0f, 0x00}},
			{"constructed_octet_string", []byte{0x24, 0x02, 0x04, 0x00}},
			{"constructed_integer", []byte{0x22, 0x03, 0x02, 0x01, 0x01}},
			{"constructed_time_14", []byte{0x2e, 0x00}},
			{"primitive_external_8", []byte{0x08, 0x00}},
			{"primitive_embedded_pdv_11", []byte{0x0b, 0x00}},
			{"primitive_sequence", []byte{0x10, 0x00}},
			{"primitive_set", []byte{0x11, 0x00}},
			{"primitive_char_string_29", []byte{0x1d, 0x00}},
			{"huge_length_overflow_guard", []byte{0x04, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x00}},
		} {
			if err := validateStrictDER(tc.raw, 0); err == nil {
				t.Fatalf("validateStrictDER accepted invalid case %s", tc.name)
			}
		}
	})

	t.Run("R4_05_fatal_tsa_error_beats_benign_authority_success", func(t *testing.T) {
		now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rootTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "r4-root"},
			NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		}
		rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		rootCert, _ := x509.ParseCertificate(rootDER)

		// Shared intermediate key with two certificates: one unrestricted (passes),
		// one restricted to CodeSigning EKU (fails verifyTSALeafAndChain -> fatalTSAError).
		intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		goodIntDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "r4-int"},
			NotBefore: now.Add(-12 * time.Hour), NotAfter: now.Add(180 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		}, rootCert, &intKey.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		goodIntCert, _ := x509.ParseCertificate(goodIntDER)

		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ekuVal, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
		leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "r4-leaf"},
			NotBefore: now.Add(-12 * time.Hour), NotAfter: now.Add(180 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{
				Id: oidExtKeyUsage, Critical: true, Value: ekuVal,
			}},
		}, goodIntCert, &leafKey.PublicKey, intKey)
		if err != nil {
			t.Fatal(err)
		}
		leafCert, _ := x509.ParseCertificate(leafDER)

		// Second authority pins a same-key/serial leaf with non-critical EKU so
		// chain auth succeeds and triggers fatalTSAError via verifyTSALeafAndChain.
		badLeafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "r4-leaf"},
			NotBefore: now.Add(-12 * time.Hour), NotAfter: now.Add(180 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{
				Id: oidExtKeyUsage, Critical: false, Value: ekuVal,
			}},
		}, goodIntCert, &leafKey.PublicKey, intKey)
		if err != nil {
			t.Fatal(err)
		}
		badLeafCert, _ := x509.ParseCertificate(badLeafDER)

		// Build a valid TSR with NO embedded certs so each TSA uses its own tsa.Leaf.
		art := []byte("r4-05-artifact")
		ah := sha256.Sum256(art)
		tstBytes, _ := asn1.Marshal(tstInfoASN1{
			Version: 1, Policy: oidTSAPolicy,
			MessageImprint: messageImprintASN1{
				HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
				HashedMessage: ah[:],
			},
			SerialNumber: big.NewInt(7), GenTime: now,
		})
		td := sha256.Sum256(tstBytes)
		ctVal, _ := asn1.Marshal(oidTSTInfoContentType)
		mdVal, _ := asn1.Marshal(td[:])
		stVal, _ := asn1.Marshal(now)
		attrs := []cmsAttribute{
			{Type: oidAttrContentType, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctVal}},
			{Type: oidAttrMessageDigest, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdVal}},
			{Type: oidAttrSigningTime, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: stVal}},
		}
		encA, _ := asn1.Marshal(struct {
			A []cmsAttribute `asn1:"set"`
		}{A: attrs})
		var seqA, setA asn1.RawValue
		asn1.Unmarshal(encA, &seqA)
		asn1.Unmarshal(seqA.Bytes, &setA)
		ad := sha256.Sum256(seqA.Bytes)
		sig, _ := ecdsa.SignASN1(rand.Reader, leafKey, ad[:])
		ias, _ := asn1.Marshal(cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: leafCert.RawIssuer}, SerialNumber: leafCert.SerialNumber})
		encapOctet, _ := asn1.Marshal(tstBytes)
		sdBytes, _ := asn1.Marshal(cmsSignedData{
			Version:          3,
			DigestAlgorithms: []pkix.AlgorithmIdentifier{{Algorithm: oidDigestSHA256}},
			EncapContentInfo: cmsContentInfo{ContentType: oidTSTInfoContentType, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: encapOctet}},
			SignerInfos: []cmsSignerInfo{{
				Version: 1, SID: asn1.RawValue{FullBytes: ias},
				DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256},
				SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: setA.Bytes},
				SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256},
				Signature:          sig,
			}},
		})
		tokBytes, _ := asn1.Marshal(cmsContentInfo{ContentType: oidSignedData, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdBytes}})
		tsrBytes, _ := asn1.Marshal(tsrASN1{Status: pkiStatusInfoASN1{Status: 0}, TimeStampToken: asn1.RawValue{FullBytes: tokBytes}})

		tsaGood := &TimestampAuthority{URI: "https://tsa1.example.test", Leaf: leafCert, Intermediates: []*x509.Certificate{goodIntCert}, Root: rootCert, ValidStart: now.Add(-24 * time.Hour)}
		tsaFatal := &TimestampAuthority{URI: "https://tsa2.example.test", Leaf: badLeafCert, Intermediates: []*x509.Certificate{goodIntCert}, Root: rootCert, ValidStart: now.Add(-24 * time.Hour)}

		// Sanity: tsaGood alone succeeds.
		if _, ok, fatalErr := verifyOneTimestampAgainstTSAs(tsrBytes, art, []*TimestampAuthority{tsaGood}); !ok || fatalErr != nil {
			t.Fatalf("expected tsaGood alone to succeed, got ok=%v fatalErr=%v", ok, fatalErr)
		}
		// With tsaGood FIRST and tsaFatal SECOND, fatal error must take precedence!
		if _, ok, fatalErr := verifyOneTimestampAgainstTSAs(tsrBytes, art, []*TimestampAuthority{tsaGood, tsaFatal}); ok || fatalErr == nil {
			t.Fatalf("expected fatalTSAError from second authority to beat first benign success, got ok=%v fatalErr=%v", ok, fatalErr)
		}
	})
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
	tsa, artifact, validSeed := loadDeterministicFuzzTSAFixture(f)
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
