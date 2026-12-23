// Package releaseverify verifies a GitHub Actions release offline. The
// installed application and the Windows and Mac installers use the same policy.
package releaseverify

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	manifestName = "SHA256SUMS.txt"
	bundleName   = manifestName + ".sigstore.json"
	maxBytes     = 1 << 20
)

// Public Sigstore production trust material, authenticated via TUF. See
// README.md for the source and rotation procedure. A release cannot supply
// or replace the roots used to verify itself.
//
//go:embed trusted_root.json
var trustedRoot []byte

var (
	repository = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	stableTag  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
)

// VerifyFiles reads fixed filenames in the installer's private staging directory.
func VerifyFiles(repo, tag string) error {
	manifest, err := securefile.ReadRegularFileNoFollow(manifestName, maxBytes)
	if err != nil {
		return err
	}
	evidence, err := securefile.ReadRegularFileNoFollow(bundleName, maxBytes)
	if err != nil {
		return err
	}
	return Verify(repo, tag, manifest, evidence)
}

// Verify authenticates the original manifest bytes before callers parse them.
// Keep errors independent of arbitrary strings in untrusted certificates.
func Verify(repo, tag string, manifest, evidence []byte) error {
	if len(manifest) == 0 || len(manifest) > maxBytes || len(evidence) == 0 || len(evidence) > maxBytes {
		return errors.New("invalid release metadata size")
	}
	owner, name, _ := strings.Cut(repo, "/")
	if !repository.MatchString(repo) || owner == "." || owner == ".." || name == "." || name == ".." || !stableTag.MatchString(tag) {
		return errors.New("invalid release repository or tag")
	}
	var signed bundle.Bundle
	if err := signed.UnmarshalJSON(evidence); err != nil {
		return errors.New("invalid Sigstore release bundle")
	}
	trust, err := root.NewTrustedRootFromJSON(trustedRoot)
	if err != nil {
		return errors.New("invalid embedded Sigstore trust material")
	}
	v, err := verify.NewVerifier(trust, verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	identity, err := releaseIdentity(repo, tag)
	if err != nil {
		return err
	}
	result, err := v.Verify(&signed, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(manifest)), verify.WithCertificateIdentity(identity)))
	if err != nil {
		return errors.New("release signature, publisher or tag could not be verified")
	}
	if result.Statement == nil || result.Statement.GetPredicateType() != "https://slsa.dev/provenance/v1" {
		return errors.New("expected SLSA v1 release provenance")
	}

	// WithArtifact checks a digest against all subjects in the statement.
	// Only a single, explicitly named checksum manifest is acceptable.
	want := sha256.Sum256(manifest)
	found := false
	for _, subject := range result.Statement.GetSubject() {
		if subject.GetName() == manifestName {
			if found || subject.GetDigest()["sha256"] != hex.EncodeToString(want[:]) {
				return errors.New("ambiguous or mismatched signed release manifest")
			}
			found = true
		}
	}
	if !found {
		return errors.New("release attestation does not name the checksum manifest")
	}
	return nil
}

func releaseIdentity(repo, tag string) (verify.CertificateIdentity, error) {
	source := "https://github.com/" + repo
	ref := "refs/tags/" + tag
	workflow := source + "/.github/workflows/release.yml@" + ref
	san, err := verify.NewSANMatcher(workflow, "")
	if err != nil {
		return verify.CertificateIdentity{}, err
	}
	issuer, err := verify.NewIssuerMatcher("https://token.actions.githubusercontent.com", "")
	if err != nil {
		return verify.CertificateIdentity{}, err
	}
	claims := certificate.Extensions{
		BuildSignerURI:      workflow,
		RunnerEnvironment:   "github-hosted",
		SourceRepositoryURI: source,
		SourceRepositoryRef: ref,
	}
	if repo == "bubbleofmoon/rdp-broker" {
		// Bind the official publisher even if the repository slug is reused.
		claims.SourceRepositoryIdentifier = "1478851666"
	}
	return verify.NewCertificateIdentity(san, issuer, claims)
}
