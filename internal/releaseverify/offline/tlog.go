package offline

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"time"
)

const maxExactJSONFloat64Int = int64(1) << 53

type observerTimestamp struct {
	source string
	uri    string
	ts     time.Time
}

func verifyTlogEntries(trust *TrustedRoot, bundle *parsedBundle) ([]observerTimestamp, error) {
	entries := bundle.tlogEntries
	if len(entries) > maxAllowedTlogEntries {
		return nil, fmt.Errorf("too many tlog entries: %d", len(entries))
	}
	for i := range entries {
		for j := i + 1; j < len(entries); j++ {
			if bytes.Equal(entries[i].logID, entries[j].logID) && entries[i].logIndex == entries[j].logIndex {
				return nil, errors.New("duplicate tlog entries")
			}
		}
	}

	leafCert := bundle.leafCert
	entitySig := bundle.dsse.signature
	payloadHash := sha256.Sum256(bundle.dsse.payload)

	verifiedLogs := make(map[string]bool)
	hasTSFromLog := make(map[string]bool)
	var timestamps []observerTimestamp

	for _, entry := range entries {
		isRekorV2, v1Fields, err := parseAndValidateTlogBody(entry)
		if err != nil {
			return nil, err
		}

		hasSET := len(entry.signedEntryTS) > 0
		hasProof := entry.inclusionProof != nil
		// Enforce exact IEEE-754 integer bounds fatally for EVERY present
		// Rekor v1 SET before unknown-log or skippable SET handling.
		if hasSET && !isRekorV2 {
			if entry.integratedTime <= 0 || entry.integratedTime > maxExactJSONFloat64Int {
				return nil, errors.New("SET integratedTime out of exact JSON integer range")
			}
			if entry.logIndex < 0 || entry.logIndex > maxExactJSONFloat64Int {
				return nil, errors.New("SET logIndex out of exact JSON integer range")
			}
		}

		logIDHex := hex.EncodeToString(entry.logID)
		tlog, ok := trust.RekorLogs[logIDHex]
		if !ok {
			continue
		}

		if !hasSET && !hasProof {
			return nil, errors.New("tlog entry missing both inclusion promise and inclusion proof")
		}
		if isRekorV2 && !hasProof {
			return nil, errors.New("rekor v2 entry missing inclusion proof")
		}

		if hasSET {
			if isRekorV2 {
				continue
			}
			if err := verifyRekorV1SET(entry, tlog, logIDHex); err != nil {
				// Match sigstore-go verify/tlog.go:106-112: skip entry whose SET cannot verify.
				continue
			}
		}

		if hasProof {
			if err := verifyTlogInclusionAndCheckpoint(entry, isRekorV2, tlog, bundle); err != nil {
				return nil, err
			}
		}

		if !isRekorV2 {
			if !bytes.Equal(v1Fields.signature, entitySig) {
				return nil, errors.New("tlog signature does not match DSSE signature")
			}
			if !bytes.Equal(v1Fields.certDER, leafCert.Raw) {
				return nil, errors.New("tlog certificate does not match bundle leaf certificate")
			}
			if !bytes.Equal(v1Fields.payloadHash, payloadHash[:]) {
				return nil, errors.New("tlog payload hash does not match DSSE payload")
			}
		}

		if entry.integratedTime > 0 {
			it := time.Unix(entry.integratedTime, 0).UTC()
			if it.Before(leafCert.NotBefore) || it.After(leafCert.NotAfter) {
				return nil, errors.New("tlog integrated time outside leaf certificate validity")
			}
		}

		verifiedLogs[logIDHex] = true
		// Inclusion proof alone NEVER authenticates integratedTime; only a verified SET does.
		if hasSET && !isRekorV2 && !hasTSFromLog[logIDHex] {
			hasTSFromLog[logIDHex] = true
			timestamps = append(timestamps, observerTimestamp{
				source: "Tlog",
				uri:    tlog.BaseURL,
				ts:     time.Unix(entry.integratedTime, 0).UTC(),
			})
		}
	}

	if len(verifiedLogs) < 1 {
		return nil, errors.New("no verified transparency log entries")
	}
	return timestamps, nil
}

type rekorV1Fields struct {
	signature   []byte
	certDER     []byte
	payloadHash []byte
}

func parseAndValidateTlogBody(entry *parsedTlogEntry) (isRekorV2 bool, fields rekorV1Fields, err error) {
	switch {
	case entry.kind == "dsse" && entry.version == "0.0.1":
		fields, err = parseRekorV1DSSEBody(entry.canonicalizedBody)
		return false, fields, err
	case entry.kind == "intoto" && entry.version == "0.0.2":
		fields, err = parseRekorV1IntotoBody(entry.canonicalizedBody)
		return false, fields, err
	case entry.kind == "hashedrekord" && entry.version == "0.0.2":
		err = validateRekorV2HashedRekordBody(entry.canonicalizedBody)
		return true, rekorV1Fields{}, err
	default:
		return false, rekorV1Fields{}, fmt.Errorf("unsupported tlog entry kind/version %s/%s", entry.kind, entry.version)
	}
}

func parseSHA256HashObj(d *strictDecoder, depth int) ([]byte, error) {
	var alg, val string
	err := d.readObject(depth, func(k string) error {
		switch k {
		case "algorithm":
			var rerr error
			alg, rerr = d.readString()
			return rerr
		case "value":
			var rerr error
			val, rerr = d.readString()
			return rerr
		default:
			return fmt.Errorf("unknown hash object field %q", k)
		}
	})
	if err != nil {
		return nil, err
	}
	if alg != "sha256" || len(val) != 64 {
		return nil, errors.New("invalid sha256 hash object")
	}
	digest, err := hex.DecodeString(val)
	if err != nil || len(digest) != sha256.Size {
		return nil, errors.New("invalid sha256 hex digest")
	}
	return digest, nil
}

func parseRekorV1DSSEBody(body []byte) (rekorV1Fields, error) {
	var (
		kind       string
		apiVersion string
		hasSpec    bool
		out        rekorV1Fields
	)
	d := newStrictDecoder(body)
	err := d.readObject(0, func(key string) error {
		switch key {
		case "kind":
			var rerr error
			kind, rerr = d.readString()
			return rerr
		case "apiVersion":
			var rerr error
			apiVersion, rerr = d.readString()
			return rerr
		case "spec":
			hasSpec = true
			return parseRekorV1DSSESpec(d, 1, &out)
		default:
			return fmt.Errorf("unknown rekor dsse body field %q", key)
		}
	})
	if err != nil {
		return rekorV1Fields{}, err
	}
	if err := d.expectEOF(); err != nil {
		return rekorV1Fields{}, err
	}
	if kind != "dsse" || apiVersion != "0.0.1" || !hasSpec {
		return rekorV1Fields{}, errors.New("rekor dsse v0.0.1 body mismatch")
	}
	return out, nil
}

func parseRekorV1DSSESpec(d *strictDecoder, depth int, out *rekorV1Fields) error {
	var (
		hasEnvelopeHash bool
		payloadDigest   []byte
		sigCount        int
	)
	err := d.readObject(depth, func(key string) error {
		switch key {
		case "envelopeHash":
			if _, err := parseSHA256HashObj(d, depth+1); err != nil {
				return fmt.Errorf("invalid envelopeHash: %w", err)
			}
			hasEnvelopeHash = true
			return nil
		case "payloadHash":
			var err error
			payloadDigest, err = parseSHA256HashObj(d, depth+1)
			return err
		case "proposedContent":
			return errors.New("canonicalized rekor dsse v0.0.1 entry must not contain proposedContent")
		case "signatures":
			return d.readArray(depth+1, 8, func(idx int) error {
				sigCount++
				var sigB64 string
				var verifierPEM []byte
				if err := d.readObject(depth+2, func(k string) error {
					switch k {
					case "signature":
						var rerr error
						sigB64, rerr = d.readString()
						return rerr
					case "verifier":
						var rerr error
						verifierPEM, rerr = d.readStrictPaddedBase64()
						return rerr
					default:
						return fmt.Errorf("unknown dsse signature item field %q", k)
					}
				}); err != nil {
					return err
				}
				if sigB64 == "" || len(verifierPEM) == 0 {
					return errors.New("empty signature or verifier in rekor dsse v0.0.1")
				}
				sigBytes, err := decodeStrictPaddedBase64(sigB64)
				if err != nil || len(sigBytes) == 0 {
					return errors.New("invalid base64 in dsse entry signature")
				}
				certDER, err := decodePEMCertificate(verifierPEM)
				if err != nil {
					return err
				}
				if idx == 0 {
					out.signature = sigBytes
					out.certDER = certDER
				}
				return nil
			})
		default:
			return fmt.Errorf("unknown rekor dsse spec field %q", key)
		}
	})
	if err != nil {
		return err
	}
	if !hasEnvelopeHash || len(payloadDigest) != sha256.Size || sigCount == 0 {
		return errors.New("incomplete rekor dsse v0.0.1 spec")
	}
	out.payloadHash = payloadDigest
	return nil
}

func parseRekorV1IntotoBody(body []byte) (rekorV1Fields, error) {
	var (
		kind       string
		apiVersion string
		hasSpec    bool
		out        rekorV1Fields
	)
	d := newStrictDecoder(body)
	err := d.readObject(0, func(key string) error {
		switch key {
		case "kind":
			var rerr error
			kind, rerr = d.readString()
			return rerr
		case "apiVersion":
			var rerr error
			apiVersion, rerr = d.readString()
			return rerr
		case "spec":
			hasSpec = true
			return parseRekorV1IntotoSpec(d, 1, &out)
		default:
			return fmt.Errorf("unknown rekor intoto body field %q", key)
		}
	})
	if err != nil {
		return rekorV1Fields{}, err
	}
	if err := d.expectEOF(); err != nil {
		return rekorV1Fields{}, err
	}
	if kind != "intoto" || apiVersion != "0.0.2" || !hasSpec {
		return rekorV1Fields{}, errors.New("rekor intoto v0.0.2 body mismatch")
	}
	return out, nil
}

func parseRekorV1IntotoSpec(d *strictDecoder, depth int, out *rekorV1Fields) error {
	var (
		hasContent      bool
		hasEnvelope     bool
		hasHash         bool
		payloadDigest   []byte
		envPayloadOuter []byte
		envPayloadType  string
		hasPayloadType  bool
		sigCount        int
		firstSig        []byte
		firstKeyID      string
		firstCert       *x509.Certificate
	)
	err := d.readObject(depth, func(key string) error {
		if key != "content" {
			return fmt.Errorf("unknown rekor intoto spec field %q", key)
		}
		hasContent = true
		return d.readObject(depth+1, func(ck string) error {
			switch ck {
			case "hash":
				if _, err := parseSHA256HashObj(d, depth+2); err != nil {
					return fmt.Errorf("invalid intoto content.hash: %w", err)
				}
				hasHash = true
				return nil
			case "payloadHash":
				var err error
				payloadDigest, err = parseSHA256HashObj(d, depth+2)
				return err
			case "envelope":
				hasEnvelope = true
				return d.readObject(depth+2, func(ek string) error {
					switch ek {
					case "payload":
						var rerr error
						envPayloadOuter, rerr = d.readStrictPaddedBase64()
						return rerr
					case "payloadType":
						var rerr error
						envPayloadType, rerr = d.readString()
						hasPayloadType = true
						return rerr
					case "signatures":
						return d.readArray(depth+3, 8, func(idx int) error {
							sigCount++
							var sigOuter, pubKeyPEM []byte
							var keyID string
							if err := d.readObject(depth+4, func(sk string) error {
								switch sk {
								case "sig":
									var rerr error
									sigOuter, rerr = d.readStrictPaddedBase64()
									return rerr
								case "publicKey":
									var rerr error
									pubKeyPEM, rerr = d.readStrictPaddedBase64()
									return rerr
								case "keyid":
									var rerr error
									keyID, rerr = d.readString()
									return rerr
								default:
									return fmt.Errorf("unknown intoto signature field %q", sk)
								}
							}); err != nil {
								return err
							}
							if len(sigOuter) == 0 || len(pubKeyPEM) == 0 {
								return errors.New("empty sig or publicKey in intoto v0.0.2")
							}
							// intoto v0.0.2 encodes sig as base64(base64(rawSig)) in JSON.
							sigBytes, err := decodeStrictPaddedBase64(string(sigOuter))
							if err != nil || len(sigBytes) == 0 {
								return errors.New("invalid inner base64 in intoto v0.0.2 signature")
							}
							cert, err := decodePEMX509Certificate(pubKeyPEM)
							if err != nil {
								return err
							}
							if idx == 0 {
								firstSig = sigBytes
								firstKeyID = keyID
								firstCert = cert
								out.signature = sigBytes
								out.certDER = cert.Raw
							}
							return nil
						})
					default:
						return fmt.Errorf("unknown intoto envelope field %q", ek)
					}
				})
			default:
				return fmt.Errorf("unknown intoto content field %q", ck)
			}
		})
	})
	if err != nil {
		return err
	}
	if !hasContent || !hasEnvelope || !hasHash || !hasPayloadType || envPayloadType == "" || sigCount == 0 {
		return errors.New("incomplete rekor intoto v0.0.2 spec")
	}
	if len(envPayloadOuter) > 0 {
		if sigCount != 1 {
			return errors.New("populated intoto v0.0.2 envelope must have exactly one signature")
		}
		decodedPayload, err := decodeStrictPaddedBase64(string(envPayloadOuter))
		if err != nil {
			return errors.New("invalid inner base64 in intoto v0.0.2 payload")
		}
		if firstKeyID != "" {
			wantKeyID, err := sshSHA256KeyID(firstCert.PublicKey)
			if err != nil || firstKeyID != wantKeyID {
				return errors.New("intoto v0.0.2 envelope keyid mismatch")
			}
		}
		pae := dssePAE(envPayloadType, decodedPayload)
		if err := verifyRawSignature(firstCert.PublicKey, crypto.SHA256, pae, firstSig); err != nil {
			return fmt.Errorf("intoto v0.0.2 envelope signature verification failed: %w", err)
		}
		sum := sha256.Sum256(decodedPayload)
		if len(payloadDigest) > 0 && !bytes.Equal(payloadDigest, sum[:]) {
			return errors.New("intoto v0.0.2 payloadHash does not match embedded envelope payload")
		}
		payloadDigest = sum[:]
	}
	if len(payloadDigest) != sha256.Size {
		return errors.New("missing payloadHash in rekor intoto v0.0.2")
	}
	out.payloadHash = payloadDigest
	return nil
}

func validRekorV2HashSize(alg string) (int, bool) {
	switch alg {
	case "SHA2_256":
		return sha256.Size, true
	case "SHA2_384":
		return sha512.Size384, true
	case "SHA2_512":
		return sha512.Size, true
	default:
		return 0, false
	}
}

func validRekorV2KeyDetails(kd string) bool {
	switch kd {
	case "PKIX_RSA_PKCS1V15_2048_SHA256",
		"PKIX_RSA_PKCS1V15_3072_SHA256",
		"PKIX_RSA_PKCS1V15_4096_SHA256",
		"PKIX_RSA_PSS_2048_SHA256",
		"PKIX_RSA_PSS_3072_SHA256",
		"PKIX_RSA_PSS_4096_SHA256",
		"PKIX_ECDSA_P256_SHA_256",
		"PKIX_ECDSA_P384_SHA_384",
		"PKIX_ECDSA_P384_SHA_256",
		"PKIX_ECDSA_P521_SHA_512",
		"PKIX_ECDSA_P521_SHA_256",
		"PKIX_ED25519",
		"PKIX_ED25519_PH":
		return true
	default:
		return false
	}
}

func validateRekorV2HashedRekordBody(body []byte) error {
	var (
		kind       string
		apiVersion string
		hasHR      bool
		hasData    bool
		hasSig     bool
		hasContent bool
		hasVerif   bool
	)
	d := newStrictDecoder(body)
	err := d.readObject(0, func(key string) error {
		switch key {
		case "kind":
			var rerr error
			kind, rerr = d.readString()
			return rerr
		case "apiVersion":
			var rerr error
			apiVersion, rerr = d.readString()
			return rerr
		case "spec":
			return d.readObject(1, func(sk string) error {
				if sk != "hashedRekordV002" {
					return fmt.Errorf("unsupported rekor v2 spec %q", sk)
				}
				hasHR = true
				return d.readObject(2, func(hk string) error {
					switch hk {
					case "data":
						hasData = true
						var alg string
						var dig []byte
						if err := d.readObject(3, func(dk string) error {
							switch dk {
							case "algorithm":
								var rerr error
								alg, rerr = d.readString()
								return rerr
							case "digest":
								var rerr error
								dig, rerr = d.readBase64()
								return rerr
							default:
								return fmt.Errorf("unknown rekor v2 data field %q", dk)
							}
						}); err != nil {
							return err
						}
						wantSize, ok := validRekorV2HashSize(alg)
						if !ok || len(dig) != wantSize {
							return errors.New("invalid rekor v2 data algorithm or digest length")
						}
						return nil
					case "signature":
						hasSig = true
						return d.readObject(3, func(sigk string) error {
							switch sigk {
							case "content":
								b, rerr := d.readBase64()
								hasContent = len(b) > 0
								return rerr
							case "verifier":
								var hasKeyDetails, hasVerifierMaterial bool
								if err := d.readObject(4, func(vk string) error {
									switch vk {
									case "keyDetails":
										s, rerr := d.readString()
										if rerr != nil {
											return rerr
										}
										if !validRekorV2KeyDetails(s) {
											return fmt.Errorf("unsupported rekor v2 keyDetails %q", s)
										}
										hasKeyDetails = true
										return nil
									case "x509Certificate", "publicKey":
										if hasVerifierMaterial {
											return errors.New("conflicting rekor v2 verifier fields")
										}
										hasVerifierMaterial = true
										isCert := vk == "x509Certificate"
										var raw []byte
										if err := d.readObject(5, func(ck string) error {
											if ck != "rawBytes" {
												return fmt.Errorf("unknown rekor v2 verifier material field %q", ck)
											}
											var rerr error
											raw, rerr = d.readBase64()
											return rerr
										}); err != nil {
											return err
										}
										if len(raw) == 0 {
											return errors.New("empty rekor v2 verifier rawBytes")
										}
										if isCert {
											if _, err := x509.ParseCertificate(raw); err != nil {
												return fmt.Errorf("invalid rekor v2 certificate: %w", err)
											}
										} else {
											if _, err := x509.ParsePKIXPublicKey(raw); err != nil {
												return fmt.Errorf("invalid rekor v2 public key: %w", err)
											}
										}
										return nil
									default:
										return fmt.Errorf("unknown rekor v2 verifier field %q", vk)
									}
								}); err != nil {
									return err
								}
								hasVerif = hasKeyDetails && hasVerifierMaterial
								return nil
							default:
								return fmt.Errorf("unknown rekor v2 signature field %q", sigk)
							}
						})
					default:
						return fmt.Errorf("unknown rekor v2 hashedRekordV002 field %q", hk)
					}
				})
			})
		default:
			return fmt.Errorf("unknown rekor v2 entry field %q", key)
		}
	})
	if err != nil {
		return err
	}
	if err := d.expectEOF(); err != nil {
		return err
	}
	if kind != "hashedrekord" || apiVersion != "0.0.2" || !hasHR || !hasData || !hasSig || !hasContent || !hasVerif {
		return errors.New("invalid rekor v2 hashedrekord v0.0.2 body")
	}
	return nil
}

func decodePEMCertificate(pemBytes []byte) ([]byte, error) {
	cert, err := decodePEMX509Certificate(pemBytes)
	if err != nil {
		return nil, err
	}
	return cert.Raw, nil
}

func decodePEMX509Certificate(pemBytes []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid PEM certificate in tlog entry")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse tlog certificate: %w", err)
	}
	return cert, nil
}

func verifyRekorV1SET(entry *parsedTlogEntry, tlog *TransparencyLog, logIDHex string) error {
	if entry.integratedTime <= 0 || entry.integratedTime > maxExactJSONFloat64Int {
		return errors.New("SET integratedTime out of exact JSON integer range")
	}
	if entry.logIndex < 0 || entry.logIndex > maxExactJSONFloat64Int {
		return errors.New("SET logIndex out of exact JSON integer range")
	}
	it := time.Unix(entry.integratedTime, 0).UTC()
	if tlog.ValidStart.IsZero() {
		return errors.New("tlog validity start not set")
	}
	if it.Before(tlog.ValidStart) || (!tlog.ValidEnd.IsZero() && it.After(tlog.ValidEnd)) {
		return errors.New("tlog key not valid at integratedTime")
	}

	// RFC 8785 canonical JSON of RekorPayload using outer 64-bit logIndex.
	// Bounding integers to <= 2^53 guarantees exact parity with IEEE-754
	// binary64 serialization in jsoncanonicalizer.Transform.
	bodyB64 := base64.StdEncoding.EncodeToString(entry.canonicalizedBody)
	canonical := fmt.Sprintf(`{"body":"%s","integratedTime":%d,"logID":"%s","logIndex":%d}`,
		bodyB64, entry.integratedTime, logIDHex, entry.logIndex)
	return verifyRawSignature(tlog.PublicKey, tlog.SignatureHashFunc, []byte(canonical), entry.signedEntryTS)
}

func verifyTlogInclusionAndCheckpoint(entry *parsedTlogEntry, isRekorV2 bool, tlog *TransparencyLog, bundle *parsedBundle) error {
	ip := entry.inclusionProof
	cp, err := parseSignedCheckpoint(ip.checkpoint)
	if err != nil {
		return err
	}
	v1STH := hasRekorV1STH(ip.checkpoint)

	if !isRekorV2 {
		if !v1STH {
			return errors.New("rekor v1 entry missing v1 STH checkpoint")
		}
		if err := verifyRekorV1Checkpoint(cp, tlog.PublicKey, tlog.SignatureHashFunc); err != nil {
			return err
		}
		if !bytes.Equal(ip.rootHash, cp.hash) {
			return errors.New("inclusion proof root hash does not match signed checkpoint")
		}
		if uint64(ip.treeSize) != cp.size {
			return errors.New("inclusion proof treeSize does not match signed checkpoint")
		}
		// Rekor v1 verifies inclusion using inclusionProof.logIndex (which can
		// differ from the sharded outer entry.logIndex!).
		leafHash := rfc6962HashLeaf(entry.canonicalizedBody)
		return verifyInclusionProof(uint64(ip.logIndex), uint64(ip.treeSize), leafHash, ip.hashes, ip.rootHash)
	}

	if v1STH {
		return errors.New("rekor v2 entry cannot use Rekor v1 STH checkpoint")
	}
	if tlog.BaseURL == "" {
		return errors.New("rekor v2 tlog missing baseUrl in trusted root")
	}
	u, err := url.Parse(tlog.BaseURL)
	if err != nil || u.Hostname() == "" {
		return errors.New("invalid rekor v2 baseUrl in trusted root")
	}
	if err := verifyRekorV2Checkpoint(cp, u.Hostname(), tlog.PublicKey, tlog.SignatureHashFunc); err != nil {
		return err
	}
	if !bytes.Equal(ip.rootHash, cp.hash) {
		return errors.New("rekor v2 inclusion proof rootHash does not match checkpoint")
	}
	if uint64(ip.treeSize) != cp.size {
		return errors.New("rekor v2 inclusion proof treeSize does not match checkpoint")
	}
	entryHash, err := reconstructRekorV2EntryHash(bundle)
	if err != nil {
		return err
	}
	// Match rekor-tiles/v2/pkg/verify/verify.go:VerifyLogEntryWithHash using entry.logIndex & cp.size/cp.hash.
	return verifyInclusionProof(uint64(entry.logIndex), cp.size, entryHash, ip.hashes, cp.hash)
}

// reconstructRekorV2EntryHash builds the exact canonical JSON of a Rekor v2
// hashedrekord v0.0.2 entry from authenticated bundle inputs and hashes it as
// an RFC 6962 leaf (matching rekor-tiles/v2/pkg/types/hashedrekord/hashedrekord.go:82-110
// and sigstore-go/pkg/verify/tlog.go:220-285).
func reconstructRekorV2EntryHash(bundle *parsedBundle) ([]byte, error) {
	keyDetails, protoHashAlg, hashFunc, err := defaultRekorV2Algorithm(bundle.leafCert.PublicKey)
	if err != nil {
		return nil, err
	}
	pae := dssePAE(bundle.dsse.payloadType, bundle.dsse.payload)
	digest, err := hashMessage(hashFunc, pae)
	if err != nil {
		return nil, err
	}

	digestB64 := base64.StdEncoding.EncodeToString(digest)
	sigB64 := base64.StdEncoding.EncodeToString(bundle.dsse.signature)
	certB64 := base64.StdEncoding.EncodeToString(bundle.leafCert.Raw)

	canonical := fmt.Sprintf(
		`{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{"data":{"algorithm":"%s","digest":"%s"},"signature":{"content":"%s","verifier":{"keyDetails":"%s","x509Certificate":{"rawBytes":"%s"}}}}}}`,
		protoHashAlg, digestB64, sigB64, keyDetails, certB64,
	)
	return rfc6962HashLeaf([]byte(canonical)), nil
}

func defaultRekorV2Algorithm(pub crypto.PublicKey) (keyDetails, protoHashAlg string, hf crypto.Hash, err error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "PKIX_ECDSA_P256_SHA_256", "SHA2_256", crypto.SHA256, nil
		case elliptic.P384():
			return "PKIX_ECDSA_P384_SHA_384", "SHA2_384", crypto.SHA384, nil
		case elliptic.P521():
			return "PKIX_ECDSA_P521_SHA_512", "SHA2_512", crypto.SHA512, nil
		default:
			return "", "", 0, errors.New("unsupported ECDSA curve for Rekor v2")
		}
	case ed25519.PublicKey:
		// sigstore-go calls GetDefaultAlgorithmDetails(pubKey, WithED25519ph()).
		if err := validateEd25519PublicKey(k); err != nil {
			return "", "", 0, err
		}
		return "PKIX_ED25519_PH", "SHA2_512", crypto.SHA512, nil
	case *rsa.PublicKey:
		switch k.N.BitLen() {
		case 2048:
			return "PKIX_RSA_PKCS1V15_2048_SHA256", "SHA2_256", crypto.SHA256, nil
		case 3072:
			return "PKIX_RSA_PKCS1V15_3072_SHA256", "SHA2_256", crypto.SHA256, nil
		case 4096:
			return "PKIX_RSA_PKCS1V15_4096_SHA256", "SHA2_256", crypto.SHA256, nil
		default:
			return "", "", 0, errors.New("unsupported RSA key size for Rekor v2")
		}
	default:
		return "", "", 0, fmt.Errorf("unsupported public key type %T for Rekor v2", pub)
	}
}
