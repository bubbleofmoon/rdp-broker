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
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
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
	ManifestSubjectName        string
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

	tlogTimestamps, err := verifyTlogEntries(trust, bundle)
	if err != nil {
		return nil, err
	}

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

	chains, summary, err := verifyLeafCertificateAtTimestamps(trust, bundle.leafCert, observerTimestamps)
	if err != nil {
		return nil, err
	}

	if err := verifyCertificateSCTs(chains, 1, trust.CTLogs); err != nil {
		return nil, err
	}

	if err := verifyDSSESignature(bundle.leafCert.PublicKey, bundle.dsse); err != nil {
		return nil, err
	}

	stmt, err := parseAndVerifyStatement(bundle.dsse.payload, manifest, policy.ManifestSubjectName)
	if err != nil {
		return nil, err
	}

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
	if env.keyID != "" {
		wantKeyID, err := sshSHA256KeyID(pub)
		if err != nil || env.keyID != wantKeyID {
			return errors.New("DSSE signature keyid does not match signing key")
		}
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
		switch k.N.BitLen() {
		case 2048, 3072, 4096:
			return verifyRawSignature(k, crypto.SHA256, pae, env.signature)
		default:
			return errors.New("unsupported RSA key size")
		}
	default:
		return fmt.Errorf("unsupported DSSE signing key type %T", pub)
	}
}

// sshSHA256KeyID computes the OpenSSH SHA256 fingerprint matching
// go-securesystemslib/dsse.SHA256KeyID without importing golang.org/x/crypto/ssh.
func sshSHA256KeyID(pub crypto.PublicKey) (string, error) {
	var wire []byte
	appendSSHBytes := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		wire = append(wire, lenBuf[:]...)
		wire = append(wire, b...)
	}
	appendSSHMPInt := func(n *big.Int) {
		if n.Sign() == 0 {
			appendSSHBytes(nil)
			return
		}
		b := n.Bytes()
		if b[0]&0x80 != 0 {
			b = append([]byte{0x00}, b...)
		}
		appendSSHBytes(b)
	}

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var keyType, curveName string
		var coordLen int
		switch k.Curve {
		case elliptic.P256():
			keyType, curveName, coordLen = "ecdsa-sha2-nistp256", "nistp256", 32
		case elliptic.P384():
			keyType, curveName, coordLen = "ecdsa-sha2-nistp384", "nistp384", 48
		case elliptic.P521():
			keyType, curveName, coordLen = "ecdsa-sha2-nistp521", "nistp521", 66
		default:
			return "", errors.New("unsupported ECDSA curve for SSH keyid")
		}
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		k.X.FillBytes(uncompressed[1 : 1+coordLen])
		k.Y.FillBytes(uncompressed[1+coordLen:])
		appendSSHBytes([]byte(keyType))
		appendSSHBytes([]byte(curveName))
		appendSSHBytes(uncompressed)
	case ed25519.PublicKey:
		if err := validateEd25519PublicKey(k); err != nil {
			return "", err
		}
		appendSSHBytes([]byte("ssh-ed25519"))
		appendSSHBytes(k)
	case *rsa.PublicKey:
		appendSSHBytes([]byte("ssh-rsa"))
		appendSSHMPInt(big.NewInt(int64(k.E)))
		appendSSHMPInt(k.N)
	default:
		return "", fmt.Errorf("unsupported key type %T for SSH keyid", pub)
	}

	sum := sha256.Sum256(wire)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

func algStringToHash(alg string) (crypto.Hash, bool) {
	switch alg {
	case "sha256", "SHA2_256":
		return crypto.SHA256, true
	case "sha384", "SHA2_384":
		return crypto.SHA384, true
	case "sha512", "SHA2_512":
		return crypto.SHA512, true
	default:
		return 0, false
	}
}

func parseAndVerifyStatement(payload, manifest []byte, manifestSubjectName string) (*VerifiedStatement, error) {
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
			return d.skipObject(1)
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

	// Match sigstore-go/pkg/verify/signature.go:524-567 hash preference
	// (SHA-512 > SHA-384 > SHA-256) and additionally require every supported
	// digest present on a matching subject to agree with manifest.
	preferredOrder := []crypto.Hash{crypto.SHA512, crypto.SHA384, crypto.SHA256}
	chosen := make([]crypto.Hash, 0, len(preferredOrder))
	for _, subj := range stmt.Subjects {
		var subjHashes []crypto.Hash
		for alg := range subj.Digest {
			if hf, ok := algStringToHash(alg); ok {
				subjHashes = append(subjHashes, hf)
			}
		}
		covered := false
		for _, hf := range subjHashes {
			if slices.Contains(chosen, hf) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		for _, pref := range preferredOrder {
			if slices.Contains(subjHashes, pref) {
				chosen = append(chosen, pref)
				break
			}
		}
	}
	if len(chosen) == 0 {
		return nil, errors.New("no supported digest algorithms in statement")
	}

	sum256 := sha256.Sum256(manifest)
	sum384 := sha512.Sum384(manifest)
	sum512 := sha512.Sum512(manifest)
	wantDigest := map[crypto.Hash][]byte{
		crypto.SHA256: sum256[:],
		crypto.SHA384: sum384[:],
		crypto.SHA512: sum512[:],
	}

	matched := false
	for _, subj := range stmt.Subjects {
		subjMatchedChosen := false
		subjHasConflict := false
		for alg, hexDig := range subj.Digest {
			hf, ok := algStringToHash(alg)
			if !ok {
				continue
			}
			raw, err := hex.DecodeString(hexDig)
			if err != nil {
				subjHasConflict = true
				continue
			}
			eq := bytes.Equal(raw, wantDigest[hf])
			if eq && slices.Contains(chosen, hf) {
				subjMatchedChosen = true
			} else if !eq {
				subjHasConflict = true
			}
		}
		if manifestSubjectName != "" && subj.Name == manifestSubjectName && subjHasConflict {
			return nil, errors.New("manifest subject contains conflicting or malformed digest")
		}
		if subjMatchedChosen && !subjHasConflict {
			matched = true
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
		case "uri", "downloadLocation", "mediaType":
			_, rerr := d.readString()
			return rerr
		case "content":
			_, rerr := d.readBase64()
			return rerr
		case "annotations":
			return d.skipObject(depth + 1)
		default:
			return fmt.Errorf("unknown in-toto subject field %q", key)
		}
	})
	return subj, err
}
