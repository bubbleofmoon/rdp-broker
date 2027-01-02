//go:build !compactverify

package releaseverify

import (
	"bytes"
	"errors"
	"sync"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

var embeddedSigstoreRoot = sync.OnceValues(func() (*root.TrustedRoot, error) {
	return root.NewTrustedRootFromJSON(trustedRoot)
})

func verifyBundleEmbedded(policy releasePolicy, manifest, evidence []byte) (*verifiedStatement, error) {
	trust, err := embeddedSigstoreRoot()
	if err != nil {
		return nil, errors.New("invalid embedded Sigstore trust material")
	}
	return verifyWithSigstore(trust, policy, manifest, evidence)
}

func verifyWithSigstore(trust *root.TrustedRoot, policy releasePolicy, manifest, evidence []byte) (*verifiedStatement, error) {
	var signed bundle.Bundle
	if err := signed.UnmarshalJSON(evidence); err != nil {
		return nil, errors.New("invalid Sigstore release bundle")
	}
	v, err := verify.NewVerifier(trust,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1),
	)
	if err != nil {
		return nil, err
	}
	identity, err := sigstoreIdentity(policy)
	if err != nil {
		return nil, err
	}
	result, err := v.Verify(&signed, verify.NewPolicy(
		verify.WithArtifact(bytes.NewReader(manifest)),
		verify.WithCertificateIdentity(identity),
	))
	if err != nil {
		return nil, errors.New("release signature, publisher or tag could not be verified")
	}
	if result.Statement == nil {
		return nil, errors.New("expected SLSA v1 release provenance")
	}
	subjects := make([]verifiedSubject, 0, len(result.Statement.GetSubject()))
	for _, s := range result.Statement.GetSubject() {
		subjects = append(subjects, verifiedSubject{
			name:   s.GetName(),
			digest: s.GetDigest(),
		})
	}
	return &verifiedStatement{
		predicateType: result.Statement.GetPredicateType(),
		subjects:      subjects,
	}, nil
}

func sigstoreIdentity(policy releasePolicy) (verify.CertificateIdentity, error) {
	san, err := verify.NewSANMatcher(policy.san, "")
	if err != nil {
		return verify.CertificateIdentity{}, err
	}
	issuer, err := verify.NewIssuerMatcher(policy.issuer, "")
	if err != nil {
		return verify.CertificateIdentity{}, err
	}
	claims := certificate.Extensions{
		BuildSignerURI:             policy.buildSignerURI,
		RunnerEnvironment:          policy.runnerEnvironment,
		SourceRepositoryURI:        policy.sourceRepositoryURI,
		SourceRepositoryRef:        policy.sourceRepositoryRef,
		SourceRepositoryIdentifier: policy.sourceRepositoryIdentifier,
	}
	return verify.NewCertificateIdentity(san, issuer, claims)
}
