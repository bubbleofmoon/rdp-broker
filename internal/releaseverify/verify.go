// Package releaseverify verifies a GitHub Actions release offline. The
// installed application and the Windows and Mac installers use the same policy.
package releaseverify

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	manifestName      = "SHA256SUMS.txt"
	bundleName        = manifestName + ".sigstore.json"
	maxBytes          = 1 << 20
	slsaPredicateType = "https://slsa.dev/provenance/v1"
	githubOIDCIssuer  = "https://token.actions.githubusercontent.com"
	officialRepo      = "bubbleofmoon/rdp-broker"
	officialRepoID    = "1478851666"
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

type releasePolicy struct {
	san                        string
	issuer                     string
	buildSignerURI             string
	runnerEnvironment          string
	sourceRepositoryURI        string
	sourceRepositoryRef        string
	sourceRepositoryIdentifier string
}

type verifiedSubject struct {
	name   string
	digest map[string]string
}

type verifiedStatement struct {
	predicateType string
	subjects      []verifiedSubject
}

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
	policy, err := validateInputsAndBuildPolicy(repo, tag, manifest, evidence)
	if err != nil {
		return err
	}
	stmt, err := verifyBundleEmbedded(policy, manifest, evidence)
	if err != nil {
		return err
	}
	return checkStatementPolicy(stmt, manifest)
}

func validateInputsAndBuildPolicy(repo, tag string, manifest, evidence []byte) (releasePolicy, error) {
	if len(manifest) == 0 || len(manifest) > maxBytes || len(evidence) == 0 || len(evidence) > maxBytes {
		return releasePolicy{}, errors.New("invalid release metadata size")
	}
	owner, name, _ := strings.Cut(repo, "/")
	if !repository.MatchString(repo) || owner == "." || owner == ".." || name == "." || name == ".." || !stableTag.MatchString(tag) {
		return releasePolicy{}, errors.New("invalid release repository or tag")
	}
	source := "https://github.com/" + repo
	ref := "refs/tags/" + tag
	workflow := source + "/.github/workflows/release.yml@" + ref
	p := releasePolicy{
		san:                 workflow,
		issuer:              githubOIDCIssuer,
		buildSignerURI:      workflow,
		runnerEnvironment:   "github-hosted",
		sourceRepositoryURI: source,
		sourceRepositoryRef: ref,
	}
	if repo == officialRepo {
		// Bind the official publisher even if the repository slug is reused.
		p.sourceRepositoryIdentifier = officialRepoID
	}
	return p, nil
}

func checkStatementPolicy(stmt *verifiedStatement, manifest []byte) error {
	if stmt == nil || stmt.predicateType != slsaPredicateType {
		return errors.New("expected SLSA v1 release provenance")
	}

	// Only a single, explicitly named checksum manifest is acceptable while
	// permitting additional differently-named subjects (e.g. dist/* binaries).
	want := sha256.Sum256(manifest)
	wantHex := hex.EncodeToString(want[:])
	found := false
	for _, subject := range stmt.subjects {
		if subject.name == manifestName {
			if found || subject.digest["sha256"] != wantHex {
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
