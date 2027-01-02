//go:build compactverify

package releaseverify

import (
	"errors"
	"sync"

	"github.com/bubbleofmoon/rdp-broker/internal/releaseverify/offline"
)

var embeddedCompactRoot = sync.OnceValues(func() (*offline.TrustedRoot, error) {
	return offline.ParseTrustedRoot(trustedRoot)
})

func verifyBundleEmbedded(policy releasePolicy, manifest, evidence []byte) (*verifiedStatement, error) {
	trust, err := embeddedCompactRoot()
	if err != nil {
		return nil, errors.New("invalid embedded Sigstore trust material")
	}
	return verifyWithCompact(trust, policy, manifest, evidence)
}

func verifyWithCompact(trust *offline.TrustedRoot, policy releasePolicy, manifest, evidence []byte) (*verifiedStatement, error) {
	stmt, err := offline.Verify(trust, offline.Policy{
		SAN:                        policy.san,
		Issuer:                     policy.issuer,
		BuildSignerURI:             policy.buildSignerURI,
		RunnerEnvironment:          policy.runnerEnvironment,
		SourceRepositoryURI:        policy.sourceRepositoryURI,
		SourceRepositoryRef:        policy.sourceRepositoryRef,
		SourceRepositoryIdentifier: policy.sourceRepositoryIdentifier,
		ManifestSubjectName:        manifestName,
	}, manifest, evidence)
	if err != nil {
		return nil, errors.New("release signature, publisher or tag could not be verified")
	}
	subjects := make([]verifiedSubject, 0, len(stmt.Subjects))
	for _, s := range stmt.Subjects {
		subjects = append(subjects, verifiedSubject{
			name:   s.Name,
			digest: s.Digest,
		})
	}
	return &verifiedStatement{
		predicateType: stmt.PredicateType,
		subjects:      subjects,
	}, nil
}
