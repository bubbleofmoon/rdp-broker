package offline

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
)

// Policy defines the exact GitHub Actions Fulcio identity claims enforced
// against the leaf signing certificate.
type Policy struct {
	SAN                        string
	Issuer                     string
	BuildSignerURI             string
	RunnerEnvironment          string
	SourceRepositoryURI        string
	SourceRepositoryRef        string
	SourceRepositoryIdentifier string
}

// VerifiedSubject represents one subject entry from the verified in-toto
// statement.
type VerifiedSubject struct {
	Name   string
	Digest map[string]string
}

// VerifiedStatement contains the authenticated in-toto statement metadata
// returned after full cryptographic verification succeeds.
type VerifiedStatement struct {
	PredicateType string
	Subjects      []VerifiedSubject
}

// Verify performs complete offline Sigstore Bundle v0.3 verification:
//   - strict Bundle v0.3 JSON parsing
//   - Rekor v1/v2 transparency log inclusion & checkpoint verification (>= 1 log)
//   - observer timestamp verification via Rekor v1 SET and/or RFC 3161 CMS TSA (>= 1)
//   - Fulcio certificate chain validation at every accepted observer timestamp
//   - RFC 6962 v1 precertificate SCT verification (>= 1 CT log)
//   - DSSE PAE signature verification against the leaf certificate key
//   - in-toto statement parsing & artifact digest binding
//   - Fulcio OIDC identity & SAN enforcement
func Verify(trust *TrustedRoot, policy Policy, manifest, evidence []byte) (*VerifiedStatement, error) {
	if trust == nil {
		return nil, errors.New("nil trusted root")
	}
	bundle, err := parseBundle(evidence)
	if err != nil {
		return nil, err
	}

	// 1. Transparency log verification (Rekor v1 SET/inclusion or Rekor v2 hashedrekord).
	tlogTimestamps, err := verifyTlogEntries(trust, bundle)
	if err != nil {
		return nil, err
	}

	// 2. Observer timestamps: verified Rekor v1 SETs + verified RFC 3161 TSAs (>= 1 total).
	tsaTimestamps, err := verifySignedTimestamps(trust, bundle)
	if err != nil {
		return nil, err
	}
	observerTimestamps := make([]observerTimestamp, 0, len(tlogTimestamps)+len(tsaTimestamps))
	observerTimestamps = append(observerTimestamps, tlogTimestamps...)
	observerTimestamps = append(observerTimestamps, tsaTimestamps...)
	if len(observerTimestamps) < 1 {
		return nil, errors.New("no verified observer timestamps")
	}

	// 3. Fulcio certificate chain verification at EVERY accepted observer timestamp.
	chains, summary, err := verifyLeafCertificateAtTimestamps(trust, bundle.leafCert, observerTimestamps)
	if err != nil {
		return nil, err
	}

	// 4. Embedded precertificate SCT verification (>= 1 CT log).
	if err := verifyCertificateSCTs(chains, 1, trust.CTLogs); err != nil {
		return nil, err
	}

	// 5. DSSE envelope signature verification over PAE.
	if err := verifyDSSESignature(bundle.leafCert.PublicKey, bundle.dsse); err != nil {
		return nil, err
	}

	// 6. Strict in-toto statement parsing and artifact digest verification.
	stmt, err := parseAndVerifyStatement(bundle.dsse.payload, manifest)
	if err != nil {
		return nil, err
	}

	// 7. Fulcio GitHub OIDC identity enforcement.
	if err := verifyFulcioIdentity(policy, summary); err != nil {
		return nil, err
	}

	return stmt, nil
}

func dssePAE(payloadType string, payload []byte) []byte {
	prefix := "DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " "
	out := make([]byte, len(prefix)+len(payload))
	copy(out, prefix)
	copy(out[len(prefix):], payload)
	return out
}

func verifyDSSESignature(pub crypto.PublicKey, env *parsedDSSEEnvelope) error {
	if _, ok := pub.(*mldsa.PublicKey); ok {
		return errors.New("ML-DSA keys are not supported")
	}
	pae := dssePAE(env.payloadType, env.payload)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return verifyRawSignature(k, crypto.SHA256, pae, env.signature)
		case elliptic.P384():
			if err := verifyRawSignature(k, crypto.SHA384, pae, env.signature); err == nil {
				return nil
			}
			// v0.3 compat fallback matching sigstore-go/pkg/verify/signature.go:196-210.
			return verifyRawSignature(k, crypto.SHA256, pae, env.signature)
		case elliptic.P521():
			if err := verifyRawSignature(k, crypto.SHA512, pae, env.signature); err == nil {
				return nil
			}
			return verifyRawSignature(k, crypto.SHA256, pae, env.signature)
		default:
			return errors.New("unsupported ECDSA curve")
		}
	case ed25519.PublicKey:
		// Pure Ed25519 for DSSE envelopes (sigstore-go/pkg/verify/signature.go:179-185).
		return verifyRawSignature(k, 0, pae, env.signature)
	case *rsa.PublicKey:
		return verifyRawSignature(k, crypto.SHA256, pae, env.signature)
	default:
		return fmt.Errorf("unsupported DSSE signing key type %T", pub)
	}
}

func parseAndVerifyStatement(payload, manifest []byte) (*VerifiedStatement, error) {
	stmt := &VerifiedStatement{}
	var stmtType string
	d := newStrictDecoder(payload)
	err := d.readObject(0, func(key string) error {
		switch key {
		case "_type":
			var rerr error
			stmtType, rerr = d.readString()
			return rerr
		case "predicateType":
			var rerr error
			stmt.PredicateType, rerr = d.readString()
			return rerr
		case "subject":
			return d.readArray(1, maxAllowedSubjects, func(int) error {
				subj, err := parseStatementSubject(d, 2)
				if err != nil {
					return err
				}
				stmt.Subjects = append(stmt.Subjects, subj)
				return nil
			})
		case "predicate":
			return d.skipValue(1)
		default:
			return fmt.Errorf("unknown in-toto statement field %q", key)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := d.expectEOF(); err != nil {
		return nil, err
	}
	if stmtType == "" || len(stmt.Subjects) == 0 {
		return nil, errors.New("invalid in-toto statement")
	}

	// Verify manifest digest matches at least one subject digest using a
	// supported SHA-2 hash algorithm (matching sigstore-go WithArtifact).
	sum256 := sha256.Sum256(manifest)
	sum384 := sha512.Sum384(manifest)
	sum512 := sha512.Sum512(manifest)
	matched := false
	for _, subj := range stmt.Subjects {
		for alg, hexDig := range subj.Digest {
			raw, err := hex.DecodeString(hexDig)
			if err != nil {
				continue
			}
			switch alg {
			case "sha256", "SHA2_256":
				if bytes.Equal(raw, sum256[:]) {
					matched = true
				}
			case "sha384", "SHA2_384":
				if bytes.Equal(raw, sum384[:]) {
					matched = true
				}
			case "sha512", "SHA2_512":
				if bytes.Equal(raw, sum512[:]) {
					matched = true
				}
			}
		}
	}
	if !matched {
		return nil, errors.New("manifest digest does not match any statement subject")
	}
	return stmt, nil
}

func parseStatementSubject(d *strictDecoder, depth int) (VerifiedSubject, error) {
	subj := VerifiedSubject{Digest: make(map[string]string)}
	err := d.readObject(depth, func(key string) error {
		switch key {
		case "name":
			var rerr error
			subj.Name, rerr = d.readString()
			return rerr
		case "digest":
			count := 0
			return d.readObject(depth+1, func(alg string) error {
				count++
				if count > maxAllowedSubjectDigests {
					return fmt.Errorf("subject exceeds %d digests", maxAllowedSubjectDigests)
				}
				val, rerr := d.readString()
				if rerr != nil {
					return rerr
				}
				subj.Digest[alg] = val
				return nil
			})
		case "uri", "downloadLocation", "mediaType", "annotations", "content":
			return d.skipValue(depth + 1)
		default:
			return fmt.Errorf("unknown in-toto subject field %q", key)
		}
	})
	return subj, err
}
