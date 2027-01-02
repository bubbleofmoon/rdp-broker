//go:build !compactverify

package releaseverify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/sigstore-go/pkg/root"
	"golang.org/x/crypto/cryptobyte"

	"github.com/bubbleofmoon/rdp-broker/internal/releaseverify/offline"
)

func verifyBothBackends(t *testing.T, trustJSON []byte, repo, tag string, manifest, evidence []byte) (sigstoreErr, compactErr error) {
	t.Helper()
	policy, err := validateInputsAndBuildPolicy(repo, tag, manifest, evidence)
	if err != nil {
		return err, err
	}

	sgRoot, err := root.NewTrustedRootFromJSON(trustJSON)
	if err != nil {
		t.Fatalf("parse sigstore trusted root: %v", err)
	}
	if stmt, err := verifyWithSigstore(sgRoot, policy, manifest, evidence); err != nil {
		sigstoreErr = err
	} else {
		sigstoreErr = checkStatementPolicy(stmt, manifest)
	}

	offRoot, err := offline.ParseTrustedRoot(trustJSON)
	if err != nil {
		t.Fatalf("parse offline trusted root: %v", err)
	}
	if stmt, err := offline.Verify(offRoot, offline.Policy{
		SAN:                        policy.san,
		Issuer:                     policy.issuer,
		BuildSignerURI:             policy.buildSignerURI,
		RunnerEnvironment:          policy.runnerEnvironment,
		SourceRepositoryURI:        policy.sourceRepositoryURI,
		SourceRepositoryRef:        policy.sourceRepositoryRef,
		SourceRepositoryIdentifier: policy.sourceRepositoryIdentifier,
		ManifestSubjectName:        manifestName,
	}, manifest, evidence); err != nil {
		compactErr = err
	} else {
		subjects := make([]verifiedSubject, 0, len(stmt.Subjects))
		for _, s := range stmt.Subjects {
			subjects = append(subjects, verifiedSubject{name: s.Name, digest: s.Digest})
		}
		compactErr = checkStatementPolicy(&verifiedStatement{
			predicateType: stmt.PredicateType,
			subjects:      subjects,
		}, manifest)
	}

	if sigstoreErr != nil && compactErr == nil {
		t.Fatalf("SAFETY VIOLATION: offline accepted bundle that sigstore-go rejected (%v)", sigstoreErr)
	}
	return sigstoreErr, compactErr
}

type syntheticPKI struct {
	fulcioRootKey  *ecdsa.PrivateKey
	fulcioRootCert *x509.Certificate
	fulcioIntKey   *ecdsa.PrivateKey
	fulcioIntCert  *x509.Certificate

	ctLogKey *ecdsa.PrivateKey
	ctLogID  [32]byte

	rekorV1Key *ecdsa.PrivateKey
	rekorV1ID  [32]byte

	rekorV2Pub  ed25519.PublicKey
	rekorV2Priv ed25519.PrivateKey
	rekorV2ID   [32]byte
	rekorV2Host string

	tsaRootKey   *ecdsa.PrivateKey
	tsaRootCert  *x509.Certificate
	tsaLeafKey   *ecdsa.PrivateKey
	tsaLeafCert  *x509.Certificate
	tsaLeaf2Key  *ecdsa.PrivateKey
	tsaLeaf2Cert *x509.Certificate

	baseTime  time.Time
	trustJSON []byte
}

func newSyntheticPKI(t *testing.T) *syntheticPKI {
	t.Helper()
	base := time.Now().UTC().Truncate(time.Second)

	fulcioRootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fulcioRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"test-fulcio"}, CommonName: "test-fulcio-root"},
		NotBefore:             base.Add(-24 * time.Hour),
		NotAfter:              base.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	fulcioRootDER, err := x509.CreateCertificate(rand.Reader, fulcioRootTmpl, fulcioRootTmpl, &fulcioRootKey.PublicKey, fulcioRootKey)
	if err != nil {
		t.Fatal(err)
	}
	fulcioRootCert, err := x509.ParseCertificate(fulcioRootDER)
	if err != nil {
		t.Fatal(err)
	}

	fulcioIntKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fulcioIntTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{Organization: []string{"test-fulcio"}, CommonName: "test-fulcio-int"},
		NotBefore:             base.Add(-12 * time.Hour),
		NotAfter:              base.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	fulcioIntDER, err := x509.CreateCertificate(rand.Reader, fulcioIntTmpl, fulcioRootCert, &fulcioIntKey.PublicKey, fulcioRootKey)
	if err != nil {
		t.Fatal(err)
	}
	fulcioIntCert, err := x509.ParseCertificate(fulcioIntDER)
	if err != nil {
		t.Fatal(err)
	}

	ctLogKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctPubDER, err := x509.MarshalPKIXPublicKey(&ctLogKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ctLogID := sha256.Sum256(ctPubDER)

	rekorV1Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r1PubDER, err := x509.MarshalPKIXPublicKey(&rekorV1Key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rekorV1ID := sha256.Sum256(r1PubDER)

	rekorV2Pub, rekorV2Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r2PubDER, err := x509.MarshalPKIXPublicKey(rekorV2Pub)
	if err != nil {
		t.Fatal(err)
	}
	rekorV2ID := sha256.Sum256(r2PubDER)
	rekorV2Host := "rekor-v2.example.test"

	tsaRootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tsaRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{Organization: []string{"test-tsa"}, CommonName: "test-tsa-root"},
		NotBefore:             base.Add(-24 * time.Hour),
		NotAfter:              base.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	tsaRootDER, err := x509.CreateCertificate(rand.Reader, tsaRootTmpl, tsaRootTmpl, &tsaRootKey.PublicKey, tsaRootKey)
	if err != nil {
		t.Fatal(err)
	}
	tsaRootCert, err := x509.ParseCertificate(tsaRootDER)
	if err != nil {
		t.Fatal(err)
	}

	makeTSALeaf := func(serial int64, cn string, criticalEKU bool, ekus []asn1.ObjectIdentifier) (*ecdsa.PrivateKey, *x509.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ekuVal, err := asn1.Marshal(ekus)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{Organization: []string{"test-tsa"}, CommonName: cn},
			NotBefore:    base.Add(-12 * time.Hour),
			NotAfter:     base.Add(180 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtraExtensions: []pkix.Extension{{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 37},
				Critical: criticalEKU,
				Value:    ekuVal,
			}},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tsaRootCert, &k.PublicKey, tsaRootKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return k, c
	}

	oidEKUTimeStamping := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	tsaLeafKey, tsaLeafCert := makeTSALeaf(101, "test-tsa-leaf", true, []asn1.ObjectIdentifier{oidEKUTimeStamping})
	tsaLeaf2Key, tsaLeaf2Cert := makeTSALeaf(102, "test-tsa-leaf-bad-eku", false, []asn1.ObjectIdentifier{oidEKUTimeStamping})

	p := &syntheticPKI{
		fulcioRootKey:  fulcioRootKey,
		fulcioRootCert: fulcioRootCert,
		fulcioIntKey:   fulcioIntKey,
		fulcioIntCert:  fulcioIntCert,
		ctLogKey:       ctLogKey,
		ctLogID:        ctLogID,
		rekorV1Key:     rekorV1Key,
		rekorV1ID:      rekorV1ID,
		rekorV2Pub:     rekorV2Pub,
		rekorV2Priv:    rekorV2Priv,
		rekorV2ID:      rekorV2ID,
		rekorV2Host:    rekorV2Host,
		tsaRootKey:     tsaRootKey,
		tsaRootCert:    tsaRootCert,
		tsaLeafKey:     tsaLeafKey,
		tsaLeafCert:    tsaLeafCert,
		tsaLeaf2Key:    tsaLeaf2Key,
		tsaLeaf2Cert:   tsaLeaf2Cert,
		baseTime:       base,
	}

	trustObj := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs": []map[string]any{
			{
				"baseUrl":       "https://rekor-v1.example.test",
				"hashAlgorithm": "SHA2_256",
				"publicKey": map[string]any{
					"rawBytes":   base64.StdEncoding.EncodeToString(r1PubDER),
					"keyDetails": "PKIX_ECDSA_P256_SHA_256",
					"validFor":   map[string]any{"start": base.Add(-24 * time.Hour).Format(time.RFC3339)},
				},
				"logId": map[string]any{"keyId": base64.StdEncoding.EncodeToString(rekorV1ID[:])},
			},
			{
				"baseUrl":       "https://" + rekorV2Host,
				"hashAlgorithm": "SHA2_256",
				"publicKey": map[string]any{
					"rawBytes":   base64.StdEncoding.EncodeToString(r2PubDER),
					"keyDetails": "PKIX_ED25519",
					"validFor":   map[string]any{"start": base.Add(-24 * time.Hour).Format(time.RFC3339)},
				},
				"logId": map[string]any{"keyId": base64.StdEncoding.EncodeToString(rekorV2ID[:])},
			},
		},
		"certificateAuthorities": []map[string]any{
			{
				"subject": map[string]any{"organization": "test-fulcio", "commonName": "test-fulcio-root"},
				"uri":     "https://fulcio.example.test",
				"certChain": map[string]any{
					"certificates": []map[string]any{
						{"rawBytes": base64.StdEncoding.EncodeToString(fulcioIntCert.Raw)},
						{"rawBytes": base64.StdEncoding.EncodeToString(fulcioRootCert.Raw)},
					},
				},
				"validFor": map[string]any{"start": base.Add(-24 * time.Hour).Format(time.RFC3339)},
			},
		},
		"ctlogs": []map[string]any{
			{
				"baseUrl":       "https://ctfe.example.test",
				"hashAlgorithm": "SHA2_256",
				"publicKey": map[string]any{
					"rawBytes":   base64.StdEncoding.EncodeToString(ctPubDER),
					"keyDetails": "PKIX_ECDSA_P256_SHA_256",
					"validFor": map[string]any{
						"start": base.Add(-24 * time.Hour).Format(time.RFC3339),
						"end":   base.Add(24 * time.Hour).Format(time.RFC3339),
					},
				},
				"logId": map[string]any{"keyId": base64.StdEncoding.EncodeToString(ctLogID[:])},
			},
		},
		"timestampAuthorities": []map[string]any{
			{
				"subject": map[string]any{"organization": "test-tsa", "commonName": "test-tsa-root"},
				"uri":     "https://tsa.example.test/api/v1/timestamp",
				"certChain": map[string]any{
					"certificates": []map[string]any{
						{"rawBytes": base64.StdEncoding.EncodeToString(tsaLeafCert.Raw)},
						{"rawBytes": base64.StdEncoding.EncodeToString(tsaRootCert.Raw)},
					},
				},
				"validFor": map[string]any{"start": base.Add(-24 * time.Hour).Format(time.RFC3339)},
			},
		},
	}
	raw, err := json.Marshal(trustObj)
	if err != nil {
		t.Fatal(err)
	}
	p.trustJSON = raw
	return p
}

type synthSpec struct {
	repo                        string
	tag                         string
	workflowPath                string
	runnerEnv                   string
	repoID                      string
	predicateType               string
	subjects                    []map[string]any
	sctTime                     time.Time
	leafNotBefore               time.Time
	leafNotAfter                time.Time
	useRekorV2                  bool
	rekorV2OriginOverride       string
	includeSET                  bool
	setTime                     time.Time
	tsaTimes                    []time.Time
	extraInvalidTSA             bool
	badTSAEKU                   bool
	badTSAImprint               bool
	duplicateTlog               bool
	useCertChainV03             bool
	dsseKeyID                   string
	useMatchingDSSEKeyID        bool
	predicateOverride           any
	outerLogIndexOverride       int64
	omitEnvelopeHash            bool
	mixProposedContent          bool
	useIntotoV002               bool
	intotoMissingPType          bool
	intotoOmitPayload           bool
	intotoMultiSig              bool
	rekorV2BadKeyDetails        bool
	rekorV2BadHashAlg           bool
	rekorV2BadSigFirst          bool
	rekorV2SmallOrderR          bool
	useSKITSA                   bool
	badSignedAttrsTSR           bool
	dupMsgDigestTSR             bool
	outOfWindowSignTime         bool
	pqcPolicyTSR                bool
	mismatchThenMatchMDTSR      bool
	emptyUnknownSignedAttr      bool
	unsignedTrailingElemTSR     bool
	unsignedConstructedOct      bool
	unsignedEmptyPresent        bool
	unknownWrongTagAttr         bool
	tamperedUnknownWrongTagAttr bool
	alsoValidTSATime            *time.Time
}

func (p *syntheticPKI) defaultSpec(manifest []byte) synthSpec {
	sum := sha256.Sum256(manifest)
	return synthSpec{
		repo:          "bubbleofmoon/rdp-broker",
		tag:           "v1.2.3",
		workflowPath:  ".github/workflows/release.yml",
		runnerEnv:     "github-hosted",
		repoID:        "1478851666",
		predicateType: "https://slsa.dev/provenance/v1",
		subjects: []map[string]any{
			{"name": "SHA256SUMS.txt", "digest": map[string]any{"sha256": hex.EncodeToString(sum[:])}},
		},
		sctTime:       p.baseTime,
		leafNotBefore: p.baseTime.Add(-2 * time.Minute),
		leafNotAfter:  p.baseTime.Add(8 * time.Minute),
		includeSET:    true,
		setTime:       p.baseTime.Add(1 * time.Minute),
	}
}

func derStringExt(t *testing.T, oid asn1.ObjectIdentifier, val string) pkix.Extension {
	t.Helper()
	b, err := asn1.MarshalWithParams(val, "utf8")
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oid, Value: b}
}

func (p *syntheticPKI) issueLeafCertWithSCT(t *testing.T, spec synthSpec) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	source := "https://github.com/" + spec.repo
	ref := "refs/tags/" + spec.tag
	san := source + "/" + spec.workflowPath + "@" + ref

	sanVal, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(san)}})
	if err != nil {
		t.Fatal(err)
	}
	exts := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: sanVal},
		derStringExt(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, "https://token.actions.githubusercontent.com"),
		derStringExt(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}, san),
		derStringExt(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}, spec.runnerEnv),
		derStringExt(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}, source),
		derStringExt(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}, ref),
		derStringExt(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}, spec.repoID),
	}

	serial := big.NewInt(time.Now().UnixNano())
	preTmpl := &x509.Certificate{
		SerialNumber:    serial,
		NotBefore:       spec.leafNotBefore,
		NotAfter:        spec.leafNotAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: exts,
	}
	preDER, err := x509.CreateCertificate(rand.Reader, preTmpl, p.fulcioIntCert, &leafKey.PublicKey, p.fulcioIntKey)
	if err != nil {
		t.Fatal(err)
	}
	preCert, err := x509.ParseCertificate(preDER)
	if err != nil {
		t.Fatal(err)
	}

	sctTS := uint64(spec.sctTime.UnixMilli())
	issuerHash := sha256.Sum256(p.fulcioIntCert.RawSubjectPublicKeyInfo)
	var inputB cryptobyte.Builder
	inputB.AddUint8(0) // v1
	inputB.AddUint8(0) // certificate_timestamp
	inputB.AddUint64(sctTS)
	inputB.AddUint16(1) // precert_entry
	inputB.AddBytes(issuerHash[:])
	inputB.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(preCert.RawTBSCertificate) })
	inputB.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {})
	sctInput, err := inputB.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	sctDigest := sha256.Sum256(sctInput)
	sctSig, err := ecdsa.SignASN1(rand.Reader, p.ctLogKey, sctDigest[:])
	if err != nil {
		t.Fatal(err)
	}

	var sctB cryptobyte.Builder
	sctB.AddUint8(0)
	sctB.AddBytes(p.ctLogID[:])
	sctB.AddUint64(sctTS)
	sctB.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {})
	sctB.AddUint8(4) // SHA-256
	sctB.AddUint8(3) // ECDSA
	sctB.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sctSig) })
	sctSerialized, err := sctB.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	var listB cryptobyte.Builder
	listB.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sctSerialized) })
	})
	rawSCTList, err := listB.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	sctExtDER, err := asn1.Marshal(rawSCTList)
	if err != nil {
		t.Fatal(err)
	}

	finalTmpl := *preTmpl
	finalTmpl.ExtraExtensions = append(append([]pkix.Extension{}, exts...), pkix.Extension{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
		Value: sctExtDER,
	})
	finalDER, err := x509.CreateCertificate(rand.Reader, &finalTmpl, p.fulcioIntCert, &leafKey.PublicKey, p.fulcioIntKey)
	if err != nil {
		t.Fatal(err)
	}
	finalCert, err := x509.ParseCertificate(finalDER)
	if err != nil {
		t.Fatal(err)
	}
	return leafKey, finalCert
}

func makeMerkleTree4(leafIdx int, targetLeaf []byte) (rootHash []byte, proof [][]byte) {
	hashLeaf := func(b []byte) []byte {
		h := sha256.New()
		h.Write([]byte{0})
		h.Write(b)
		return h.Sum(nil)
	}
	hashNode := func(l, r []byte) []byte {
		h := sha256.New()
		h.Write([]byte{1})
		h.Write(l)
		h.Write(r)
		return h.Sum(nil)
	}
	leaves := make([][]byte, 4)
	for i := range leaves {
		if i == leafIdx {
			leaves[i] = targetLeaf
		} else {
			leaves[i] = hashLeaf([]byte(fmt.Sprintf("dummy-leaf-%d", i)))
		}
	}
	n01 := hashNode(leaves[0], leaves[1])
	n23 := hashNode(leaves[2], leaves[3])
	root := hashNode(n01, n23)
	switch leafIdx {
	case 0:
		return root, [][]byte{leaves[1], n23}
	case 1:
		return root, [][]byte{leaves[0], n23}
	case 2:
		return root, [][]byte{leaves[3], n01}
	default:
		return root, [][]byte{leaves[2], n01}
	}
}

func (p *syntheticPKI) buildTSR(t *testing.T, sigBytes []byte, genTime time.Time, leafCert *x509.Certificate, leafKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	h := sha256.Sum256(sigBytes)
	ts := &timestamp.Timestamp{
		HashAlgorithm:     crypto.SHA256,
		HashedMessage:     h[:],
		Time:              genTime.UTC(),
		Policy:            asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
		AddTSACertificate: true,
	}
	raw, err := ts.CreateResponseWithOpts(leafCert, leafKey, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type customTSROpts struct {
	useSKI                      bool
	badSigningTime              bool
	dupMessageDigest            bool
	mismatchThenMatchMD         bool
	emptyUnknownAttr            bool
	outOfWindowSignTime         bool
	pqcPolicy                   bool
	unsignedTrailingElem        bool
	unsignedConstructed         bool
	unsignedEmptyPresent        bool
	unknownWrongTagAttr         bool
	tamperedUnknownWrongTagAttr bool
}

func (p *syntheticPKI) buildCustomTSR(t *testing.T, sigBytes []byte, genTime time.Time, leafCert *x509.Certificate, leafKey *ecdsa.PrivateKey, copts customTSROpts) []byte {
	t.Helper()
	type tstInfo struct {
		Version        int
		Policy         asn1.ObjectIdentifier
		MessageImprint struct {
			HashAlgorithm pkix.AlgorithmIdentifier
			HashedMessage []byte
		}
		SerialNumber *big.Int
		GenTime      time.Time `asn1:"generalized"`
	}
	type attr struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"set"`
	}
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	type signerInfo struct {
		Version            int
		SID                asn1.RawValue
		DigestAlgorithm    pkix.AlgorithmIdentifier
		SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          []byte
		UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
	}
	type signedData struct {
		Version          int
		DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
		EncapContentInfo contentInfo
		Certificates     asn1.RawValue `asn1:"optional,tag:0"`
		SignerInfos      []signerInfo  `asn1:"set"`
	}
	type tsr struct {
		Status struct {
			Status int
		}
		Token asn1.RawValue `asn1:"optional"`
	}

	oidSHA256 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSASHA256 := asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSignedData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}

	h := sha256.Sum256(sigBytes)
	policyOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2}
	if copts.pqcPolicy {
		policyOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2, 1}
	}
	ti := tstInfo{
		Version:      1,
		Policy:       policyOID,
		SerialNumber: big.NewInt(99),
		GenTime:      genTime.UTC(),
	}
	ti.MessageImprint.HashAlgorithm = pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}
	ti.MessageImprint.HashedMessage = h[:]
	tstBytes, err := asn1.Marshal(ti)
	if err != nil {
		t.Fatal(err)
	}
	tstDigest := sha256.Sum256(tstBytes)

	ctVal, _ := asn1.Marshal(oidTSTInfo)
	mdVal, _ := asn1.Marshal(tstDigest[:])
	var stVal []byte
	switch {
	case copts.badSigningTime:
		stVal, _ = asn1.Marshal("not-a-timestamp")
	case copts.outOfWindowSignTime:
		stVal, _ = asn1.Marshal(leafCert.NotAfter.Add(48 * time.Hour).UTC())
	default:
		stVal, _ = asn1.Marshal(genTime.UTC())
	}
	attrs := []attr{
		{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctVal}},
		{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdVal}},
		{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}, Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: stVal}},
	}
	if copts.dupMessageDigest {
		attrs = append(attrs, attr{
			Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4},
			Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdVal},
		})
	}
	if copts.mismatchThenMatchMD {
		// Put a mismatching messageDigest FIRST (sorts lexicographically before
		// valid mdVal when filled with 0x00, or build raw unsorted order).
		badMDVal, _ := asn1.Marshal(make([]byte, 32))
		attrs = append([]attr{{
			Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4},
			Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: badMDVal},
		}}, attrs...)
	}
	if copts.emptyUnknownAttr {
		attrs = append(attrs, attr{
			Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 97},
			Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: nil},
		})
	}
	encAttrs, err := asn1.Marshal(struct {
		A []attr `asn1:"set"`
	}{A: attrs})
	if err != nil {
		t.Fatal(err)
	}
	var seqAttrs, setAttrs asn1.RawValue
	if _, err := asn1.Unmarshal(encAttrs, &seqAttrs); err != nil {
		t.Fatal(err)
	}
	if _, err := asn1.Unmarshal(seqAttrs.Bytes, &setAttrs); err != nil {
		t.Fatal(err)
	}
	signedSetBytes := seqAttrs.Bytes
	signedTag0Bytes := setAttrs.Bytes
	if copts.unknownWrongTagAttr {
		// Insert an unknown signed attribute whose value is an INTEGER instead of a SET,
		// sorted in canonical DER SET order so the missing-SET rule itself triggers.
		badOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 94})
		badVal, _ := asn1.Marshal(7)
		badAttrSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(badOID, badVal...)})
		rawAttrs := make([]asn1.RawValue, 0, len(attrs)+1)
		for _, a := range attrs {
			b, _ := asn1.Marshal(a)
			rawAttrs = append(rawAttrs, asn1.RawValue{FullBytes: b})
		}
		rawAttrs = append(rawAttrs, asn1.RawValue{FullBytes: badAttrSeq})
		sortedEnc, err := asn1.Marshal(struct {
			A []asn1.RawValue `asn1:"set"`
		}{A: rawAttrs})
		if err != nil {
			t.Fatal(err)
		}
		var sSeq, sSet asn1.RawValue
		if _, err := asn1.Unmarshal(sortedEnc, &sSeq); err != nil {
			t.Fatal(err)
		}
		if _, err := asn1.Unmarshal(sSeq.Bytes, &sSet); err != nil {
			t.Fatal(err)
		}
		signedSetBytes = sSeq.Bytes
		signedTag0Bytes = sSet.Bytes
	}
	attrDigest := sha256.Sum256(signedSetBytes)
	sig, err := ecdsa.SignASN1(rand.Reader, leafKey, attrDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	if copts.tamperedUnknownWrongTagAttr {
		// Tamper AFTER signing: inject a malformed unknown signed attribute (INTEGER
		// instead of SET) into the transmitted SignedAttrs so exactSetDER fails
		// signature verification while the reduced attrs slice without it matches sig.
		badOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 94})
		badVal, _ := asn1.Marshal(7)
		badAttrSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(badOID, badVal...)})
		rawAttrs := make([]asn1.RawValue, 0, len(attrs)+1)
		for _, a := range attrs {
			b, _ := asn1.Marshal(a)
			rawAttrs = append(rawAttrs, asn1.RawValue{FullBytes: b})
		}
		rawAttrs = append(rawAttrs, asn1.RawValue{FullBytes: badAttrSeq})
		sortedEnc, err := asn1.Marshal(struct {
			A []asn1.RawValue `asn1:"set"`
		}{A: rawAttrs})
		if err != nil {
			t.Fatal(err)
		}
		var sSeq, sSet asn1.RawValue
		if _, err := asn1.Unmarshal(sortedEnc, &sSeq); err != nil {
			t.Fatal(err)
		}
		if _, err := asn1.Unmarshal(sSeq.Bytes, &sSet); err != nil {
			t.Fatal(err)
		}
		signedTag0Bytes = sSet.Bytes
	}

	var sid asn1.RawValue
	siVer := 1
	if copts.useSKI {
		siVer = 3
		ski := leafCert.SubjectKeyId
		if len(ski) == 0 {
			sum := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
			ski = sum[:20]
		}
		sid = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ski}
	} else {
		ias, err := asn1.Marshal(struct {
			Issuer asn1.RawValue
			Serial *big.Int
		}{Issuer: asn1.RawValue{FullBytes: leafCert.RawIssuer}, Serial: leafCert.SerialNumber})
		if err != nil {
			t.Fatal(err)
		}
		sid = asn1.RawValue{FullBytes: ias}
	}

	encapOctet, err := asn1.Marshal(tstBytes)
	if err != nil {
		t.Fatal(err)
	}
	var unsignedAttrs asn1.RawValue
	switch {
	case copts.unsignedTrailingElem:
		uOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 96})
		uVal, _ := asn1.Marshal("ok")
		uSet, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: uVal})
		uExtra, _ := asn1.Marshal(1)
		uSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(append(uOID, uSet...), uExtra...)})
		unsignedAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: uSeq}
	case copts.unsignedConstructed:
		uOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 95})
		constructedOct := []byte{0x24, 0x03, 0x04, 0x01, 0x41}
		uSet, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: constructedOct})
		uSeq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(uOID, uSet...)})
		unsignedAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: uSeq}
	case copts.unsignedEmptyPresent:
		unsignedAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: nil}
	}

	sd := signedData{
		Version:          3,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{{Algorithm: oidSHA256}},
		EncapContentInfo: contentInfo{
			ContentType: oidTSTInfo,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: encapOctet},
		},
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: leafCert.Raw},
		SignerInfos: []signerInfo{{
			Version:            siVer,
			SID:                sid,
			DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: oidSHA256},
			SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedTag0Bytes},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256},
			Signature:          sig,
			UnsignedAttrs:      unsignedAttrs,
		}},
	}
	sdBytes, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	tokBytes, err := asn1.Marshal(contentInfo{
		ContentType: oidSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdBytes},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(tsr{Token: asn1.RawValue{FullBytes: tokBytes}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (p *syntheticPKI) buildSKITSR(t *testing.T, sigBytes []byte, genTime time.Time, leafCert *x509.Certificate, leafKey *ecdsa.PrivateKey) []byte {
	return p.buildCustomTSR(t, sigBytes, genTime, leafCert, leafKey, customTSROpts{useSKI: true})
}

func (p *syntheticPKI) buildMalformedSigningTimeTSR(t *testing.T, sigBytes []byte, genTime time.Time, leafCert *x509.Certificate, leafKey *ecdsa.PrivateKey) []byte {
	return p.buildCustomTSR(t, sigBytes, genTime, leafCert, leafKey, customTSROpts{badSigningTime: true})
}

func (p *syntheticPKI) buildBundle(t *testing.T, spec synthSpec) []byte {
	t.Helper()
	leafKey, leafCert := p.issueLeafCertWithSCT(t, spec)

	predicateVal := any(map[string]any{"buildDefinition": map[string]any{"buildType": "https://actions.github.io/buildtypes/workflow/v1"}})
	if spec.predicateOverride != nil {
		predicateVal = spec.predicateOverride
	}
	stmtObj := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       spec.subjects,
		"predicateType": spec.predicateType,
		"predicate":     predicateVal,
	}
	payloadBytes, err := json.Marshal(stmtObj)
	if err != nil {
		t.Fatal(err)
	}
	payloadType := "application/vnd.in-toto+json"
	pae := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payloadBytes)) + string(payloadBytes)
	paeHash := sha256.Sum256([]byte(pae))
	dsseSig, err := ecdsa.SignASN1(rand.Reader, leafKey, paeHash[:])
	if err != nil {
		t.Fatal(err)
	}

	var tlogEntry map[string]any
	if !spec.useRekorV2 {
		payloadHash := sha256.Sum256(payloadBytes)
		envHash := sha256.Sum256(append(append([]byte{}, payloadBytes...), dsseSig...))
		leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafCert.Raw})
		var bodyObj map[string]any
		entryKind, entryVersion := "dsse", "0.0.1"
		if spec.useIntotoV002 {
			entryKind, entryVersion = "intoto", "0.0.2"
			sigs := []map[string]any{{
				"sig":       base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(dsseSig))),
				"publicKey": base64.StdEncoding.EncodeToString(leafPEM),
			}}
			if spec.intotoMultiSig {
				sigs = append(sigs, map[string]any{
					"sig":       base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(dsseSig))),
					"publicKey": base64.StdEncoding.EncodeToString(leafPEM),
				})
			}
			envMap := map[string]any{
				"signatures": sigs,
			}
			if !spec.intotoOmitPayload {
				envMap["payload"] = base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(payloadBytes)))
			}
			if !spec.intotoMissingPType {
				envMap["payloadType"] = payloadType
			}
			bodyObj = map[string]any{
				"apiVersion": "0.0.2",
				"kind":       "intoto",
				"spec": map[string]any{
					"content": map[string]any{
						"hash":        map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(envHash[:])},
						"payloadHash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(payloadHash[:])},
						"envelope":    envMap,
					},
				},
			}
		} else {
			specMap := map[string]any{
				"payloadHash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(payloadHash[:])},
				"signatures": []map[string]any{
					{
						"signature": base64.StdEncoding.EncodeToString(dsseSig),
						"verifier":  base64.StdEncoding.EncodeToString(leafPEM),
					},
				},
			}
			if !spec.omitEnvelopeHash {
				specMap["envelopeHash"] = map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(envHash[:])}
			}
			if spec.mixProposedContent {
				specMap["proposedContent"] = map[string]any{
					"envelope":  "{}",
					"verifiers": []string{base64.StdEncoding.EncodeToString(leafPEM)},
				}
			}
			bodyObj = map[string]any{
				"apiVersion": "0.0.1",
				"kind":       "dsse",
				"spec":       specMap,
			}
		}
		bodyBytes, err := json.Marshal(bodyObj)
		if err != nil {
			t.Fatal(err)
		}

		lh := sha256.New()
		lh.Write([]byte{0})
		lh.Write(bodyBytes)
		proofIdx := 3
		rootHash, proofHashes := makeMerkleTree4(proofIdx, lh.Sum(nil))
		outerLogIndex := int64(5000000123)
		if spec.outerLogIndexOverride != 0 {
			outerLogIndex = spec.outerLogIndexOverride
		}

		noteText := fmt.Sprintf("rekor-v1.example.test - 999888777\n4\n%s\n", base64.StdEncoding.EncodeToString(rootHash))
		cpHash := sha256.Sum256([]byte(noteText))
		cpSig, err := ecdsa.SignASN1(rand.Reader, p.rekorV1Key, cpHash[:])
		if err != nil {
			t.Fatal(err)
		}
		r1PubDER, _ := x509.MarshalPKIXPublicKey(&p.rekorV1Key.PublicKey)
		r1KeyHash := sha256.Sum256(r1PubDER)
		sigLineRaw := append(append([]byte{}, r1KeyHash[:4]...), cpSig...)
		cpEnvelope := fmt.Sprintf("%s\n\u2014 rekor-v1.example.test %s\n", noteText, base64.StdEncoding.EncodeToString(sigLineRaw))

		proofB64 := make([]string, len(proofHashes))
		for i, h := range proofHashes {
			proofB64[i] = base64.StdEncoding.EncodeToString(h)
		}

		tlogEntry = map[string]any{
			"logIndex":    fmt.Sprintf("%d", outerLogIndex),
			"logId":       map[string]any{"keyId": base64.StdEncoding.EncodeToString(p.rekorV1ID[:])},
			"kindVersion": map[string]any{"kind": entryKind, "version": entryVersion},
			"inclusionProof": map[string]any{
				"logIndex":   fmt.Sprintf("%d", proofIdx),
				"rootHash":   base64.StdEncoding.EncodeToString(rootHash),
				"treeSize":   "4",
				"hashes":     proofB64,
				"checkpoint": map[string]any{"envelope": cpEnvelope},
			},
			"canonicalizedBody": base64.StdEncoding.EncodeToString(bodyBytes),
		}
		if spec.includeSET {
			it := spec.setTime.Unix()
			tlogEntry["integratedTime"] = fmt.Sprintf("%d", it)
			canonicalSET := fmt.Sprintf(`{"body":"%s","integratedTime":%d,"logID":"%s","logIndex":%d}`,
				base64.StdEncoding.EncodeToString(bodyBytes), it, hex.EncodeToString(p.rekorV1ID[:]), outerLogIndex)
			setDigest := sha256.Sum256([]byte(canonicalSET))
			setSig, err := ecdsa.SignASN1(rand.Reader, p.rekorV1Key, setDigest[:])
			if err != nil {
				t.Fatal(err)
			}
			tlogEntry["inclusionPromise"] = map[string]any{
				"signedEntryTimestamp": base64.StdEncoding.EncodeToString(setSig),
			}
		}
	} else {
		hashAlg := "SHA2_256"
		if spec.rekorV2BadHashAlg {
			hashAlg = "HASH_ALGORITHM_UNSPECIFIED"
		}
		keyDet := "PKIX_ECDSA_P256_SHA_256"
		if spec.rekorV2BadKeyDetails {
			keyDet = "PUBLIC_KEY_DETAILS_UNSPECIFIED"
		}
		canonicalEntry := fmt.Sprintf(
			`{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{"data":{"algorithm":"%s","digest":"%s"},"signature":{"content":"%s","verifier":{"keyDetails":"%s","x509Certificate":{"rawBytes":"%s"}}}}}}`,
			hashAlg,
			base64.StdEncoding.EncodeToString(paeHash[:]),
			base64.StdEncoding.EncodeToString(dsseSig),
			keyDet,
			base64.StdEncoding.EncodeToString(leafCert.Raw),
		)
		lh := sha256.New()
		lh.Write([]byte{0})
		lh.Write([]byte(canonicalEntry))
		leafIdx := 2
		rootHash, proofHashes := makeMerkleTree4(leafIdx, lh.Sum(nil))

		origin := p.rekorV2Host
		if spec.rekorV2OriginOverride != "" {
			origin = spec.rekorV2OriginOverride
		}
		noteText := fmt.Sprintf("%s\n4\n%s\n", origin, base64.StdEncoding.EncodeToString(rootHash))
		edSig := ed25519.Sign(p.rekorV2Priv, []byte(noteText))
		if spec.rekorV2SmallOrderR {
			// Replace R with small-order identity point 0x01 || 0x00*31.
			edSig[0] = 0x01
			for i := 1; i < 32; i++ {
				edSig[i] = 0x00
			}
		}
		kh := sha256.New()
		kh.Write([]byte(origin))
		kh.Write([]byte("\n"))
		kh.Write([]byte{1})
		kh.Write(p.rekorV2Pub)
		khSum := kh.Sum(nil)
		var h4 [4]byte
		binary.BigEndian.PutUint32(h4[:], binary.BigEndian.Uint32(khSum[:4]))
		sigLineRaw := append(h4[:], edSig...)
		var cpEnvelope string
		if spec.rekorV2BadSigFirst {
			badSig := append([]byte(nil), edSig...)
			badSig[0] ^= 0xff
			badLineRaw := append(h4[:], badSig...)
			cpEnvelope = fmt.Sprintf("%s\n\u2014 %s %s\n\u2014 %s %s\n",
				noteText,
				origin, base64.StdEncoding.EncodeToString(badLineRaw),
				origin, base64.StdEncoding.EncodeToString(sigLineRaw))
		} else {
			cpEnvelope = fmt.Sprintf("%s\n\u2014 %s %s\n", noteText, origin, base64.StdEncoding.EncodeToString(sigLineRaw))
		}

		proofB64 := make([]string, len(proofHashes))
		for i, h := range proofHashes {
			proofB64[i] = base64.StdEncoding.EncodeToString(h)
		}
		tlogEntry = map[string]any{
			"logIndex":    fmt.Sprintf("%d", leafIdx),
			"logId":       map[string]any{"keyId": base64.StdEncoding.EncodeToString(p.rekorV2ID[:])},
			"kindVersion": map[string]any{"kind": "hashedrekord", "version": "0.0.2"},
			"inclusionProof": map[string]any{
				"logIndex":   fmt.Sprintf("%d", leafIdx),
				"rootHash":   base64.StdEncoding.EncodeToString(rootHash),
				"treeSize":   "4",
				"hashes":     proofB64,
				"checkpoint": map[string]any{"envelope": cpEnvelope},
			},
			"canonicalizedBody": base64.StdEncoding.EncodeToString([]byte(canonicalEntry)),
		}
	}

	tlogEntries := []map[string]any{tlogEntry}
	if spec.duplicateTlog {
		tlogEntries = append(tlogEntries, tlogEntry)
	}

	var tsaEntries []map[string]any
	if spec.extraInvalidTSA {
		tsaEntries = append(tsaEntries, map[string]any{
			"signedTimestamp": base64.StdEncoding.EncodeToString([]byte{0x30, 0x03, 0x02, 0x01, 0x02}),
		})
	}
	for _, tsTime := range spec.tsaTimes {
		cert, key := p.tsaLeafCert, p.tsaLeafKey
		if spec.badTSAEKU {
			cert, key = p.tsaLeaf2Cert, p.tsaLeaf2Key
		}
		targetSig := dsseSig
		if spec.badTSAImprint {
			targetSig = []byte("wrong-signature-bytes")
		}
		var tsr []byte
		switch {
		case spec.useSKITSA:
			tsr = p.buildSKITSR(t, targetSig, tsTime, cert, key)
		case spec.badSignedAttrsTSR:
			tsr = p.buildMalformedSigningTimeTSR(t, targetSig, tsTime, cert, key)
		case spec.dupMsgDigestTSR:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{dupMessageDigest: true})
		case spec.outOfWindowSignTime:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{outOfWindowSignTime: true})
		case spec.pqcPolicyTSR:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{pqcPolicy: true})
		case spec.mismatchThenMatchMDTSR:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{mismatchThenMatchMD: true})
		case spec.emptyUnknownSignedAttr:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{emptyUnknownAttr: true})
		case spec.unsignedTrailingElemTSR:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{unsignedTrailingElem: true})
		case spec.unsignedConstructedOct:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{unsignedConstructed: true})
		case spec.unsignedEmptyPresent:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{unsignedEmptyPresent: true})
		case spec.unknownWrongTagAttr:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{unknownWrongTagAttr: true})
		case spec.tamperedUnknownWrongTagAttr:
			tsr = p.buildCustomTSR(t, targetSig, tsTime, cert, key, customTSROpts{tamperedUnknownWrongTagAttr: true})
		default:
			tsr = p.buildTSR(t, targetSig, tsTime, cert, key)
		}
		tsaEntries = append(tsaEntries, map[string]any{
			"signedTimestamp": base64.StdEncoding.EncodeToString(tsr),
		})
	}
	if spec.alsoValidTSATime != nil {
		validTSR := p.buildTSR(t, dsseSig, *spec.alsoValidTSATime, p.tsaLeafCert, p.tsaLeafKey)
		tsaEntries = append(tsaEntries, map[string]any{
			"signedTimestamp": base64.StdEncoding.EncodeToString(validTSR),
		})
	}

	vm := map[string]any{
		"tlogEntries":               tlogEntries,
		"timestampVerificationData": map[string]any{},
	}
	if len(tsaEntries) > 0 {
		vm["timestampVerificationData"] = map[string]any{
			"rfc3161Timestamps": tsaEntries,
		}
	}
	if spec.useCertChainV03 {
		vm["x509CertificateChain"] = map[string]any{
			"certificates": []map[string]any{
				{"rawBytes": base64.StdEncoding.EncodeToString(leafCert.Raw)},
			},
		}
	} else {
		vm["certificate"] = map[string]any{
			"rawBytes": base64.StdEncoding.EncodeToString(leafCert.Raw),
		}
	}

	sigObj := map[string]any{
		"sig": base64.StdEncoding.EncodeToString(dsseSig),
	}
	if spec.useMatchingDSSEKeyID {
		kid, err := dsse.SHA256KeyID(leafCert.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		sigObj["keyid"] = kid
	} else if spec.dsseKeyID != "" {
		sigObj["keyid"] = spec.dsseKeyID
	}

	bundleObj := map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": vm,
		"dsseEnvelope": map[string]any{
			"payload":     base64.StdEncoding.EncodeToString(payloadBytes),
			"payloadType": payloadType,
			"signatures":  []map[string]any{sigObj},
		},
	}
	raw, err := json.Marshal(bundleObj)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDifferentialProductionV062Bundle(t *testing.T) {
	dir := filepath.Join("testdata", "v0.6.2")
	manifest, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS.txt"))
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS.txt.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}
	sgErr, offErr := verifyBothBackends(t, trustedRoot, "bubbleofmoon/rdp-broker", "v0.6.2", manifest, evidence)
	if sgErr != nil || offErr != nil {
		t.Fatalf("v0.6.2 production bundle failed: sigstore=%v offline=%v", sgErr, offErr)
	}
}

func TestDifferentialSyntheticAndNegativeFixtures(t *testing.T) {
	pki := newSyntheticPKI(t)
	manifest := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  rdp-broker-windows-amd64.exe\n")
	manifestHash := hex.EncodeToString(func() []byte { s := sha256.Sum256(manifest); return s[:] }())

	t.Run("positive_rekor_v1_outer_gt_2p32_ne_proof_index", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to accept: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("positive_rekor_v2_hashedrekord_and_rfc3161_tsa", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.useRekorV2 = true
		spec.includeSET = false
		spec.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to accept Rekor v2 + TSA: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("positive_mixed_invalid_and_valid_tsa_timestamps", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.useRekorV2 = true
		spec.includeSET = false
		spec.extraInvalidTSA = true
		spec.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to tolerate invalid TSA when another valid TSA meets threshold: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("positive_multi_subject_slsa_v1_with_12_subjects", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.subjects = []map[string]any{
			{"name": "SHA256SUMS.txt", "digest": map[string]any{"sha256": manifestHash}},
		}
		for i := 0; i < 11; i++ {
			d := sha256.Sum256([]byte(fmt.Sprintf("dist-artifact-%d", i)))
			spec.subjects = append(spec.subjects, map[string]any{
				"name":   fmt.Sprintf("dist/rdp-broker-asset-%d", i),
				"digest": map[string]any{"sha256": hex.EncodeToString(d[:])},
			})
		}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to accept 12-subject SLSA v1: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("positive_third_party_repo_without_official_repo_id", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.repo = "example-org/custom-fork"
		spec.repoID = "999999999"
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to accept non-official repo with different repoID: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("positive_matching_dsse_keyid", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.useMatchingDSSEKeyID = true
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to accept matching DSSE keyid: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("positive_rekor_v1_intoto_v002", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.useIntotoV002 = true
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to accept intoto v0.0.2: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("positive_rekor_v1_set_logindex_at_2p53_boundary", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.outerLogIndexOverride = int64(1) << 53
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("expected both to accept SET logIndex == 2^53: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	negativeCases := []struct {
		name   string
		mutate func(*synthSpec)
		repo   string
		tag    string
		alter  func([]byte) []byte
	}{
		{
			name:   "wrong_workflow",
			mutate: func(s *synthSpec) { s.workflowPath = ".github/workflows/ci.yml" },
		},
		{
			name: "wrong_tag",
			tag:  "v1.2.4",
		},
		{
			name:   "wrong_repo_id_for_official_repo",
			mutate: func(s *synthSpec) { s.repoID = "9999999999" },
		},
		{
			name:   "wrong_runner_environment",
			mutate: func(s *synthSpec) { s.runnerEnv = "self-hosted" },
		},
		{
			name:   "wrong_predicate_type",
			mutate: func(s *synthSpec) { s.predicateType = "https://slsa.dev/provenance/v0.2" },
		},
		{
			name: "duplicate_SHA256SUMS_subject",
			mutate: func(s *synthSpec) {
				s.subjects = append(s.subjects, map[string]any{
					"name":   "SHA256SUMS.txt",
					"digest": map[string]any{"sha256": manifestHash},
				})
			},
		},
		{
			name: "missing_SHA256SUMS_subject",
			mutate: func(s *synthSpec) {
				s.subjects = []map[string]any{
					{"name": "OTHER.txt", "digest": map[string]any{"sha256": manifestHash}},
				}
			},
		},
		{
			name: "wrong_manifest_digest",
			mutate: func(s *synthSpec) {
				s.subjects = []map[string]any{
					{"name": "SHA256SUMS.txt", "digest": map[string]any{"sha256": strings.Repeat("a", 64)}},
				}
			},
		},
		{
			name:   "expired_out_of_window_sct",
			mutate: func(s *synthSpec) { s.sctTime = pki.baseTime.Add(48 * time.Hour) },
		},
		{
			name: "second_observer_timestamp_outside_leaf_cert_validity",
			mutate: func(s *synthSpec) {
				// SET is valid at baseTime+1m, while TSA is valid at baseTime+30m (after leaf NotAfter at +8m).
				s.tsaTimes = []time.Time{pki.baseTime.Add(30 * time.Minute)}
			},
		},
		{
			name: "invalid_tsa_non_critical_eku",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.badTSAEKU = true
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name: "wrong_tsa_message_imprint",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.badTSAImprint = true
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name: "rekor_v2_without_observer_timestamp",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.tsaTimes = nil
			},
		},
		{
			name: "wrong_rekor_v2_checkpoint_origin",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.rekorV2OriginOverride = "evil-log.example.test"
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name: "rekor_v2_invalid_sig_before_valid_sig_from_same_signer",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.rekorV2BadSigFirst = true
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name: "rekor_v2_small_order_ed25519_sig_r",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.rekorV2SmallOrderR = true
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name:   "mismatched_dsse_keyid",
			mutate: func(s *synthSpec) { s.dsseKeyID = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
		},
		{
			name: "valid_sha256_but_invalid_sha512_on_manifest_subject",
			mutate: func(s *synthSpec) {
				s.subjects = []map[string]any{
					{
						"name": "SHA256SUMS.txt",
						"digest": map[string]any{
							"sha256": manifestHash,
							"sha512": strings.Repeat("b", 128),
						},
					},
				}
			},
		},
		{
			name: "cms_tsa_subject_key_identifier_rejected",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.useSKITSA = true
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name:   "rekor_v1_dsse_missing_envelope_hash",
			mutate: func(s *synthSpec) { s.omitEnvelopeHash = true },
		},
		{
			name:   "rekor_v1_dsse_mixed_proposed_content",
			mutate: func(s *synthSpec) { s.mixProposedContent = true },
		},
		{
			name: "rekor_v1_intoto_v002_missing_payload_type",
			mutate: func(s *synthSpec) {
				s.useIntotoV002 = true
				s.intotoMissingPType = true
			},
		},
		{
			name: "rekor_v1_intoto_v002_omitted_payload_missing_payload_type",
			mutate: func(s *synthSpec) {
				s.useIntotoV002 = true
				s.intotoOmitPayload = true
				s.intotoMissingPType = true
			},
		},
		{
			name: "rekor_v2_hashedrekord_invalid_key_details",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.rekorV2BadKeyDetails = true
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name: "rekor_v2_hashedrekord_invalid_hash_alg",
			mutate: func(s *synthSpec) {
				s.useRekorV2 = true
				s.includeSET = false
				s.rekorV2BadHashAlg = true
				s.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
			},
		},
		{
			name:   "malformed_intoto_predicate_non_object",
			mutate: func(s *synthSpec) { s.predicateOverride = "not-a-json-object" },
		},
		{
			name:   "malformed_intoto_predicate_array",
			mutate: func(s *synthSpec) { s.predicateOverride = []any{1, 2, 3} },
		},
		{
			name: "leading_zero_int64_string",
			alter: func(b []byte) []byte {
				return []byte(strings.Replace(string(b), `"treeSize":"4"`, `"treeSize":"04"`, 1))
			},
		},
		{
			name: "leading_zeros_log_index",
			alter: func(b []byte) []byte {
				return []byte(strings.Replace(string(b), `"logIndex":"3"`, `"logIndex":"0003"`, 1))
			},
		},
		{
			name: "lone_utf16_surrogate_in_json",
			alter: func(b []byte) []byte {
				return []byte(strings.Replace(string(b), `"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"`,
					`"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json\uD800"`, 1))
			},
		},
		{
			name: "raw_invalid_utf8_byte_in_json",
			alter: func(b []byte) []byte {
				return append(bytes.Replace(b, []byte(`"v0.3+json"`), []byte{'"', 'v', 0xff, '"'}, 1), 0xff)
			},
		},
		{
			name:   "duplicate_tlog_entries",
			mutate: func(s *synthSpec) { s.duplicateTlog = true },
		},
		{
			name:   "v03_bundle_using_x509CertificateChain",
			mutate: func(s *synthSpec) { s.useCertChainV03 = true },
		},
		{
			name:  "trailing_json_tokens",
			alter: func(b []byte) []byte { return append(b, []byte(` {"trailing":true}`)...) },
		},
		{
			name: "oversized_subjects_gt_1024",
			mutate: func(s *synthSpec) {
				for i := 0; i < 1025; i++ {
					s.subjects = append(s.subjects, map[string]any{
						"name":   fmt.Sprintf("item-%d", i),
						"digest": map[string]any{"sha256": manifestHash},
					})
				}
			},
		},
	}

	for _, tc := range negativeCases {
		t.Run("negative_"+tc.name, func(t *testing.T) {
			spec := pki.defaultSpec(manifest)
			if tc.mutate != nil {
				tc.mutate(&spec)
			}
			b := pki.buildBundle(t, spec)
			if tc.alter != nil {
				b = tc.alter(b)
			}
			repo := spec.repo
			if tc.repo != "" {
				repo = tc.repo
			}
			tag := spec.tag
			if tc.tag != "" {
				tag = tc.tag
			}
			sgErr, offErr := verifyBothBackends(t, pki.trustJSON, repo, tag, manifest, b)
			if sgErr == nil || offErr == nil {
				t.Fatalf("expected BOTH backends to reject %s: sigstore=%v offline=%v", tc.name, sgErr, offErr)
			}
		})
	}

	t.Run("strict_duplicate_json_keys", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		b := pki.buildBundle(t, spec)
		dup := strings.Replace(string(b), `"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",`,
			`"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",`, 1)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, []byte(dup))
		if offErr == nil {
			t.Fatal("offline must reject duplicate JSON object keys")
		}
		t.Logf("duplicate JSON key: sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_oversized_tlog_and_tsa_arrays", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		b := pki.buildBundle(t, spec)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		vm := m["verificationMaterial"].(map[string]any)
		origEntry := vm["tlogEntries"].([]any)[0]
		many := make([]any, 33)
		for i := range many {
			many[i] = origEntry
		}
		vm["tlogEntries"] = many
		overTlog, _ := json.Marshal(m)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, overTlog)
		if sgErr == nil || offErr == nil {
			t.Fatalf("expected both to reject 33 tlogEntries: sigstore=%v offline=%v", sgErr, offErr)
		}

		vm["tlogEntries"] = []any{origEntry}
		tsas := make([]any, 33)
		for i := range tsas {
			tsas[i] = map[string]any{"signedTimestamp": "AAAA"}
		}
		vm["timestampVerificationData"] = map[string]any{"rfc3161Timestamps": tsas}
		overTSA, _ := json.Marshal(m)
		sgErr, offErr = verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, overTSA)
		if sgErr == nil || offErr == nil {
			t.Fatalf("expected both to reject 33 timestamps: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("strict_rejects_bundle_v02_media_type", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		b := pki.buildBundle(t, spec)
		v02 := strings.Replace(string(b),
			"application/vnd.dev.sigstore.bundle.v0.3+json",
			"application/vnd.dev.sigstore.bundle+json;version=0.2", 1)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, []byte(v02))
		if offErr == nil {
			t.Fatal("offline must reject non-v0.3 bundle mediaType")
		}
		t.Logf("bundle v0.2 (intentional stricter rejection): sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_rejects_rekor_v1_set_logindex_gt_2p53", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.outerLogIndexOverride = (int64(1) << 53) + 1
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if offErr == nil {
			t.Fatal("offline must reject SET logIndex > 2^53")
		}
		t.Logf("SET logIndex > 2^53: sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_rejects_malformed_cms_signing_time_attr", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.useRekorV2 = true
		spec.includeSET = false
		spec.badSignedAttrsTSR = true
		spec.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if offErr == nil {
			t.Fatal("offline must reject malformed CMS signingTime attribute")
		}
		t.Logf("malformed CMS signingTime (intentional stricter rejection vs digitorus/pkcs7): sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_R2_04_malformed_cms_signing_time_not_masked_by_valid_SET", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.includeSET = true
		spec.badSignedAttrsTSR = true
		spec.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if offErr == nil {
			t.Fatal("offline must propagate malformed signingTime on authenticated TSA fatally even when a valid SET is present")
		}
		t.Logf("malformed CMS signingTime + valid SET: sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_R2_06_intoto_v002_populated_multi_sig_rejected", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.useIntotoV002 = true
		spec.intotoMultiSig = true
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if offErr == nil {
			t.Fatal("offline must reject populated intoto v0.0.2 envelope with multiple signatures")
		}
		t.Logf("multi-sig intoto v0.0.2: sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_R2_10_predicate_float_overflow_rejected", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.predicateOverride = map[string]any{"huge": json.Number("1e999")}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr == nil || offErr == nil {
			t.Fatalf("expected both to reject 1e999 in predicate: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("strict_R2_11_conflicting_sha512_on_manifest_subject_not_masked_by_other_subject", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		sum512 := sha512SumHex(manifest)
		spec.subjects = []map[string]any{
			{
				"name":   "other-copy.txt",
				"digest": map[string]any{"sha256": manifestHash, "sha512": sum512},
			},
			{
				"name":   "SHA256SUMS.txt",
				"digest": map[string]any{"sha256": manifestHash, "sha512": strings.Repeat("c", 128)},
			},
		}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if offErr == nil {
			t.Fatal("offline must reject conflicting SHA-512 on SHA256SUMS.txt even when another subject matches")
		}
		t.Logf("conflicting SHA256SUMS.txt sha512 + other matching subject: sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_R2_13_set_logindex_gt_2p53_fatal_even_with_second_valid_entry", func(t *testing.T) {
		spec1 := pki.defaultSpec(manifest)
		spec1.outerLogIndexOverride = (int64(1) << 53) + 1
		b1 := pki.buildBundle(t, spec1)

		var m map[string]any
		if err := json.Unmarshal(b1, &m); err != nil {
			t.Fatal(err)
		}
		vm := m["verificationMaterial"].(map[string]any)
		origEntry := vm["tlogEntries"].([]any)[0].(map[string]any)
		// Clone entry with a valid outer index & valid SET alongside the >2^53 entry.
		second := make(map[string]any, len(origEntry))
		for k, v := range origEntry {
			second[k] = v
		}
		second["logIndex"] = "100"
		bodyB64 := second["canonicalizedBody"].(string)
		itStr := second["integratedTime"].(string)
		canonicalSET := fmt.Sprintf(`{"body":"%s","integratedTime":%s,"logID":"%s","logIndex":100}`,
			bodyB64, itStr, hex.EncodeToString(pki.rekorV1ID[:]))
		setDigest := sha256.Sum256([]byte(canonicalSET))
		setSig, err := ecdsa.SignASN1(rand.Reader, pki.rekorV1Key, setDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		second["inclusionPromise"] = map[string]any{
			"signedEntryTimestamp": base64.StdEncoding.EncodeToString(setSig),
		}
		vm["tlogEntries"] = []any{origEntry, second}
		combined, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec1.repo, spec1.tag, manifest, combined)
		if offErr == nil {
			t.Fatal("offline must reject SET logIndex > 2^53 fatally even with a second valid entry")
		}
		t.Logf("SET logIndex > 2^53 + second valid entry: sigstore=%v offline=%v", sgErr, offErr)
	})

	t.Run("strict_R3_04_authenticated_tsa_strict_failures_not_masked_by_valid_SET", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			wantSubstr string
			mutate     func(*synthSpec)
		}{
			{"duplicate_messageDigest", "", func(s *synthSpec) { s.dupMsgDigestTSR = true }},
			{"mismatch_then_match_messageDigest", "duplicate CMS signed attribute", func(s *synthSpec) { s.mismatchThenMatchMDTSR = true }},
			{"empty_unknown_signed_attr_set", "empty SET", func(s *synthSpec) { s.emptyUnknownSignedAttr = true }},
			{"out_of_validity_signingTime", "signingTime outside", func(s *synthSpec) { s.outOfWindowSignTime = true }},
			{"post_chain_pqc_policy_mismatch", "PQC policy OID", func(s *synthSpec) { s.pqcPolicyTSR = true }},
			{"unsigned_attr_trailing_sequence_elem", "trailing elements", func(s *synthSpec) {
				s.unsignedTrailingElemTSR = true
				ts := pki.baseTime.Add(3 * time.Minute)
				s.alsoValidTSATime = &ts
			}},
			{"unsigned_attr_constructed_octet_string", "primitive-only universal ASN.1 tag 4", func(s *synthSpec) {
				s.unsignedConstructedOct = true
				ts := pki.baseTime.Add(3 * time.Minute)
				s.alsoValidTSATime = &ts
			}},
			{"unsigned_attr_present_empty", "present CMS unsignedAttrs must not be empty", func(s *synthSpec) {
				s.unsignedEmptyPresent = true
				ts := pki.baseTime.Add(3 * time.Minute)
				s.alsoValidTSATime = &ts
			}},
			{"unknown_signed_attr_wrong_tag", "CMS signed attribute missing SET value", func(s *synthSpec) {
				s.unknownWrongTagAttr = true
				ts := pki.baseTime.Add(3 * time.Minute)
				s.alsoValidTSATime = &ts
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				spec := pki.defaultSpec(manifest)
				spec.includeSET = true
				spec.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
				tc.mutate(&spec)
				b := pki.buildBundle(t, spec)
				sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
				if offErr == nil {
					t.Fatalf("offline must reject authenticated TSA %s fatally even alongside a valid SET", tc.name)
				}
				if tc.wantSubstr != "" && !strings.Contains(offErr.Error(), tc.wantSubstr) {
					t.Fatalf("offline error for %s = %q, want substring %q", tc.name, offErr.Error(), tc.wantSubstr)
				}
				t.Logf("TSA %s + valid SET: sigstore=%v offline=%v", tc.name, sgErr, offErr)
			})
		}
	})

	t.Run("positive_tampered_unknown_signed_attr_not_spuriously_fatal_with_valid_SET", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		spec.includeSET = true
		spec.tamperedUnknownWrongTagAttr = true
		spec.tsaTimes = []time.Time{pki.baseTime.Add(2 * time.Minute)}
		b := pki.buildBundle(t, spec)
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, b)
		if sgErr != nil || offErr != nil {
			t.Fatalf("unauthenticated tampered TSA attr must not spuriously fail when valid SET is present: sigstore=%v offline=%v", sgErr, offErr)
		}
	})

	t.Run("strict_R3_06_unknown_log_id_set_logindex_gt_2p53_fatal_with_valid_entry", func(t *testing.T) {
		spec := pki.defaultSpec(manifest)
		b := pki.buildBundle(t, spec)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		vm := m["verificationMaterial"].(map[string]any)
		validEntry := vm["tlogEntries"].([]any)[0].(map[string]any)
		unknownOver := make(map[string]any, len(validEntry))
		for k, v := range validEntry {
			unknownOver[k] = v
		}
		unknownOver["logId"] = map[string]any{"keyId": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32))}
		unknownOver["logIndex"] = fmt.Sprintf("%d", (int64(1)<<53)+1)
		vm["tlogEntries"] = []any{unknownOver, validEntry}
		combined, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		sgErr, offErr := verifyBothBackends(t, pki.trustJSON, spec.repo, spec.tag, manifest, combined)
		if offErr == nil {
			t.Fatal("offline must reject unknown-log SET with logIndex > 2^53 fatally before skipping unknown log")
		}
		t.Logf("unknown-log SET > 2^53 + valid entry: sigstore=%v offline=%v", sgErr, offErr)
	})
}

func sha512SumHex(b []byte) string {
	h := crypto.SHA512.New()
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
