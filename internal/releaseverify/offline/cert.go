package offline

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

var (
	oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

	// Fulcio OIDs matching sigstore-go/pkg/fulcio/certificate/extensions.go.
	oidFulcioIssuerV1         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidFulcioGHWorkflowTrig   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 2}
	oidFulcioGHWorkflowSHA    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 3}
	oidFulcioGHWorkflowName   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 4}
	oidFulcioGHWorkflowRepo   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 5}
	oidFulcioGHWorkflowRef    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 6}
	oidFulcioOtherName        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 7}
	oidFulcioIssuerV2         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidFulcioBuildSignerURI   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}
	oidFulcioBuildSignerDig   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 10}
	oidFulcioRunnerEnv        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	oidFulcioSourceRepoURI    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidFulcioSourceRepoDig    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}
	oidFulcioSourceRepoRef    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
	oidFulcioSourceRepoID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}
	oidFulcioSourceOwnerURI   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 16}
	oidFulcioSourceOwnerID    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 17}
	oidFulcioBuildConfigURI   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 18}
	oidFulcioBuildConfigDig   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 19}
	oidFulcioBuildTrigger     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 20}
	oidFulcioRunInvocationURI = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 21}
	oidFulcioSourceRepoVis    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 22}
)

type fulcioSummary struct {
	san                        string
	issuer                     string
	buildSignerURI             string
	runnerEnvironment          string
	sourceRepositoryURI        string
	sourceRepositoryRef        string
	sourceRepositoryIdentifier string
}

type otherNameASN1 struct {
	ID    asn1.ObjectIdentifier
	Value string `asn1:"utf8,explicit,tag:0"`
}

func verifyLeafCertificateAtTimestamps(trust *TrustedRoot, leaf *x509.Certificate, timestamps []observerTimestamp) ([][]*x509.Certificate, fulcioSummary, error) {
	summary, err := summarizeFulcioCertificate(leaf)
	if err != nil {
		return nil, fulcioSummary{}, err
	}

	// Go crypto/x509 marks OtherName SAN extensions as unhandled critical
	// extensions. Strip only SANOID after summarizing, matching
	// sigstore-go/pkg/verify/signed_entity.go:623-633.
	if len(leaf.UnhandledCriticalExtensions) > 0 {
		var remaining []asn1.ObjectIdentifier
		for _, oid := range leaf.UnhandledCriticalExtensions {
			if !oid.Equal(oidSAN) {
				remaining = append(remaining, oid)
			}
		}
		leaf.UnhandledCriticalExtensions = remaining
	}

	var chains [][]*x509.Certificate
	for _, ts := range timestamps {
		var verifiedChains [][]*x509.Certificate
		for _, ca := range trust.CertificateAuthorities {
			c, err := verifyLeafWithCA(leaf, ca, ts.ts)
			if err == nil {
				verifiedChains = c
				break
			}
		}
		if len(verifiedChains) == 0 {
			return nil, fulcioSummary{}, errors.New("leaf certificate chain verification failed at observer timestamp")
		}
		chains = verifiedChains
	}
	return chains, summary, nil
}

func verifyLeafWithCA(leaf *x509.Certificate, ca *FulcioCA, ts time.Time) ([][]*x509.Certificate, error) {
	if ca == nil || ca.Root == nil {
		return nil, errors.New("nil Fulcio CA root")
	}
	if !ca.ValidStart.IsZero() && ts.Before(ca.ValidStart) {
		return nil, errors.New("observer timestamp before CA validity start")
	}
	if !ca.ValidEnd.IsZero() && ts.After(ca.ValidEnd) {
		return nil, errors.New("observer timestamp after CA validity end")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Root)
	intermediates := x509.NewCertPool()
	for _, c := range ca.Intermediates {
		intermediates.AddCert(c)
	}
	return leaf.Verify(x509.VerifyOptions{
		CurrentTime:   ts,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	})
}

func summarizeFulcioCertificate(cert *x509.Certificate) (fulcioSummary, error) {
	var out fulcioSummary
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidFulcioIssuerV1):
			out.issuer = string(ext.Value)
		case ext.Id.Equal(oidFulcioGHWorkflowTrig),
			ext.Id.Equal(oidFulcioGHWorkflowSHA),
			ext.Id.Equal(oidFulcioGHWorkflowName),
			ext.Id.Equal(oidFulcioGHWorkflowRepo),
			ext.Id.Equal(oidFulcioGHWorkflowRef):
			// Deprecated v1 raw string extensions (accepted verbatim).
		case ext.Id.Equal(oidFulcioIssuerV2):
			if err := parseDERString(ext.Value, &out.issuer); err != nil {
				return fulcioSummary{}, err
			}
		case ext.Id.Equal(oidFulcioBuildSignerURI):
			if err := parseDERString(ext.Value, &out.buildSignerURI); err != nil {
				return fulcioSummary{}, err
			}
		case ext.Id.Equal(oidFulcioRunnerEnv):
			if err := parseDERString(ext.Value, &out.runnerEnvironment); err != nil {
				return fulcioSummary{}, err
			}
		case ext.Id.Equal(oidFulcioSourceRepoURI):
			if err := parseDERString(ext.Value, &out.sourceRepositoryURI); err != nil {
				return fulcioSummary{}, err
			}
		case ext.Id.Equal(oidFulcioSourceRepoRef):
			if err := parseDERString(ext.Value, &out.sourceRepositoryRef); err != nil {
				return fulcioSummary{}, err
			}
		case ext.Id.Equal(oidFulcioSourceRepoID):
			if err := parseDERString(ext.Value, &out.sourceRepositoryIdentifier); err != nil {
				return fulcioSummary{}, err
			}
		case ext.Id.Equal(oidFulcioBuildSignerDig),
			ext.Id.Equal(oidFulcioSourceRepoDig),
			ext.Id.Equal(oidFulcioSourceOwnerURI),
			ext.Id.Equal(oidFulcioSourceOwnerID),
			ext.Id.Equal(oidFulcioBuildConfigURI),
			ext.Id.Equal(oidFulcioBuildConfigDig),
			ext.Id.Equal(oidFulcioBuildTrigger),
			ext.Id.Equal(oidFulcioRunInvocationURI),
			ext.Id.Equal(oidFulcioSourceRepoVis):
			var ignored string
			if err := parseDERString(ext.Value, &ignored); err != nil {
				return fulcioSummary{}, err
			}
		}
	}

	switch {
	case len(cert.URIs) > 0:
		out.san = cert.URIs[0].String()
	case len(cert.EmailAddresses) > 0:
		out.san = cert.EmailAddresses[0]
	}
	if out.san == "" {
		out.san, _ = unmarshalOtherNameSAN(cert.Extensions)
	}
	if out.san == "" {
		return fulcioSummary{}, errors.New("no Subject Alternative Name in Fulcio certificate")
	}
	return out, nil
}

func parseDERString(val []byte, out *string) error {
	rest, err := asn1.Unmarshal(val, out)
	if err != nil {
		return fmt.Errorf("unmarshal Fulcio DER string: %w", err)
	}
	if len(rest) != 0 {
		return errors.New("trailing bytes in Fulcio DER string")
	}
	return nil
}

func unmarshalOtherNameSAN(exts []pkix.Extension) (string, error) {
	var names []string
	for _, e := range exts {
		if !e.Id.Equal(oidSAN) {
			continue
		}
		var seq asn1.RawValue
		rest, err := asn1.Unmarshal(e.Value, &seq)
		if err != nil || len(rest) != 0 {
			return "", errors.New("invalid SAN extension")
		}
		if !seq.IsCompound || seq.Tag != asn1.TagSequence || seq.Class != asn1.ClassUniversal {
			return "", errors.New("bad SAN sequence")
		}
		inner := seq.Bytes
		for len(inner) > 0 {
			var elem asn1.RawValue
			inner, err = asn1.Unmarshal(inner, &elem)
			if err != nil {
				return "", err
			}
			if elem.Tag != 0 {
				continue
			}
			var other otherNameASN1
			if _, err := asn1.UnmarshalWithParams(elem.FullBytes, &other, "tag:0"); err != nil {
				return "", err
			}
			if !other.ID.Equal(oidFulcioOtherName) {
				return "", errors.New("unexpected OtherName OID")
			}
			names = append(names, other.Value)
		}
	}
	if len(names) != 1 {
		return "", errors.New("expected exactly one OtherName SAN")
	}
	return names[0], nil
}

func verifyFulcioIdentity(policy Policy, actual fulcioSummary) error {
	if policy.SAN == "" || policy.Issuer == "" {
		return errors.New("policy must specify SAN and Issuer")
	}
	if actual.san != policy.SAN {
		return errors.New("certificate SAN mismatch")
	}
	if actual.issuer != policy.Issuer {
		return errors.New("certificate issuer mismatch")
	}
	if policy.BuildSignerURI != "" && actual.buildSignerURI != policy.BuildSignerURI {
		return errors.New("certificate BuildSignerURI mismatch")
	}
	if policy.RunnerEnvironment != "" && actual.runnerEnvironment != policy.RunnerEnvironment {
		return errors.New("certificate RunnerEnvironment mismatch")
	}
	if policy.SourceRepositoryURI != "" && actual.sourceRepositoryURI != policy.SourceRepositoryURI {
		return errors.New("certificate SourceRepositoryURI mismatch")
	}
	if policy.SourceRepositoryRef != "" && actual.sourceRepositoryRef != policy.SourceRepositoryRef {
		return errors.New("certificate SourceRepositoryRef mismatch")
	}
	if policy.SourceRepositoryIdentifier != "" && actual.sourceRepositoryIdentifier != policy.SourceRepositoryIdentifier {
		return errors.New("certificate SourceRepositoryIdentifier mismatch")
	}
	return nil
}
