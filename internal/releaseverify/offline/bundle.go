package offline

import (
	"crypto/x509"
	"errors"
	"fmt"
)

const (
	bundleMediaTypeV03     = "application/vnd.dev.sigstore.bundle.v0.3+json"
	bundleMediaTypeV03Alt  = "application/vnd.dev.sigstore.bundle+json;version=0.3"
	intotoPayloadMediaType = "application/vnd.in-toto+json"

	maxAllowedTlogEntries    = 32
	maxAllowedTimestamps     = 32
	maxAllowedSubjects       = 1024
	maxAllowedSubjectDigests = 32
	maxAllowedProofHashes    = 64
)

type parsedBundle struct {
	mediaType         string
	leafCert          *x509.Certificate
	tlogEntries       []*parsedTlogEntry
	rfc3161Timestamps [][]byte
	dsse              *parsedDSSEEnvelope
}

type parsedTlogEntry struct {
	logIndex          int64
	logID             []byte
	kind              string
	version           string
	integratedTime    int64
	hasIntegratedTime bool
	signedEntryTS     []byte
	inclusionProof    *parsedInclusionProof
	canonicalizedBody []byte
}

type parsedInclusionProof struct {
	logIndex   int64
	rootHash   []byte
	treeSize   int64
	hashes     [][]byte
	checkpoint string
}

type parsedDSSEEnvelope struct {
	payload     []byte
	payloadType string
	signature   []byte
	keyID       string
}

func parseBundle(data []byte) (*parsedBundle, error) {
	b := &parsedBundle{}
	var (
		hasVerificationMaterial bool
		hasContent              bool
	)
	d := newStrictDecoder(data)
	err := d.readObject(0, func(key string) error {
		switch key {
		case "mediaType":
			var err error
			b.mediaType, err = d.readString()
			return err
		case "verificationMaterial":
			hasVerificationMaterial = true
			return parseVerificationMaterial(d, 1, b)
		case "dsseEnvelope":
			if hasContent {
				return errors.New("conflicting bundle content fields")
			}
			hasContent = true
			env, err := parseDSSEEnvelope(d, 1)
			if err != nil {
				return err
			}
			b.dsse = env
			return nil
		case "messageSignature":
			return errors.New("messageSignature bundles are not supported for release provenance")
		default:
			return fmt.Errorf("unknown bundle field %q", key)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := d.expectEOF(); err != nil {
		return nil, err
	}
	if b.mediaType != bundleMediaTypeV03 && b.mediaType != bundleMediaTypeV03Alt {
		return nil, fmt.Errorf("unsupported bundle mediaType %q", b.mediaType)
	}
	if !hasVerificationMaterial || b.leafCert == nil {
		return nil, errors.New("missing verification material certificate")
	}
	if !hasContent || b.dsse == nil {
		return nil, errors.New("missing dsseEnvelope")
	}
	// Bundle v0.3 requires inclusion proof whenever tlog entries are present
	// (matching sigstore-go pkg/bundle/bundle.go:114-120).
	if len(b.tlogEntries) > 0 {
		hasProof := false
		for _, e := range b.tlogEntries {
			if e.inclusionProof != nil {
				hasProof = true
				break
			}
		}
		if !hasProof {
			return nil, errors.New("inclusion proof missing in v0.3 bundle")
		}
	}
	return b, nil
}

func parseVerificationMaterial(d *strictDecoder, depth int, b *parsedBundle) error {
	var hasCertContent bool
	return d.readObject(depth, func(key string) error {
		switch key {
		case "certificate":
			if hasCertContent {
				return errors.New("conflicting verificationMaterial content")
			}
			hasCertContent = true
			var raw []byte
			if err := d.readObject(depth+1, func(k string) error {
				if k != "rawBytes" {
					return fmt.Errorf("unknown certificate field %q", k)
				}
				var rerr error
				raw, rerr = d.readBase64()
				return rerr
			}); err != nil {
				return err
			}
			if len(raw) == 0 {
				return errors.New("empty certificate rawBytes")
			}
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("parse leaf certificate: %w", err)
			}
			b.leafCert = cert
			return nil
		case "x509CertificateChain":
			return errors.New("x509CertificateChain is not permitted in Sigstore bundle v0.3")
		case "publicKey":
			return errors.New("publicKey verificationMaterial is not supported for Fulcio release verification")
		case "tlogEntries":
			return d.readArray(depth+1, maxAllowedTlogEntries, func(int) error {
				entry, err := parseTlogEntry(d, depth+2)
				if err != nil {
					return err
				}
				b.tlogEntries = append(b.tlogEntries, entry)
				return nil
			})
		case "timestampVerificationData":
			return d.readObject(depth+1, func(k string) error {
				if k != "rfc3161Timestamps" {
					return fmt.Errorf("unknown timestampVerificationData field %q", k)
				}
				return d.readArray(depth+2, maxAllowedTimestamps, func(int) error {
					var rawTS []byte
					if err := d.readObject(depth+3, func(tk string) error {
						if tk != "signedTimestamp" {
							return fmt.Errorf("unknown rfc3161Timestamp field %q", tk)
						}
						var rerr error
						rawTS, rerr = d.readBase64()
						return rerr
					}); err != nil {
						return err
					}
					b.rfc3161Timestamps = append(b.rfc3161Timestamps, rawTS)
					return nil
				})
			})
		default:
			return fmt.Errorf("unknown verificationMaterial field %q", key)
		}
	})
}

func parseTlogEntry(d *strictDecoder, depth int) (*parsedTlogEntry, error) {
	e := &parsedTlogEntry{}
	var hasLogID, hasKindVersion, hasCanonicalBody bool
	err := d.readObject(depth, func(key string) error {
		switch key {
		case "logIndex":
			n, err := d.readExactInt64()
			if err != nil {
				return err
			}
			e.logIndex = n
			return nil
		case "logId":
			hasLogID = true
			return d.readObject(depth+1, func(k string) error {
				if k != "keyId" {
					return fmt.Errorf("unknown logId field %q", k)
				}
				var rerr error
				e.logID, rerr = d.readBase64()
				return rerr
			})
		case "kindVersion":
			hasKindVersion = true
			return d.readObject(depth+1, func(k string) error {
				switch k {
				case "kind":
					var rerr error
					e.kind, rerr = d.readString()
					return rerr
				case "version":
					var rerr error
					e.version, rerr = d.readString()
					return rerr
				default:
					return fmt.Errorf("unknown kindVersion field %q", k)
				}
			})
		case "integratedTime":
			n, err := d.readExactInt64()
			if err != nil {
				return err
			}
			e.integratedTime = n
			e.hasIntegratedTime = true
			return nil
		case "inclusionPromise":
			return d.readObject(depth+1, func(k string) error {
				if k != "signedEntryTimestamp" {
					return fmt.Errorf("unknown inclusionPromise field %q", k)
				}
				var rerr error
				e.signedEntryTS, rerr = d.readBase64()
				return rerr
			})
		case "inclusionProof":
			ip, err := parseInclusionProof(d, depth+1)
			if err != nil {
				return err
			}
			e.inclusionProof = ip
			return nil
		case "canonicalizedBody":
			hasCanonicalBody = true
			var rerr error
			e.canonicalizedBody, rerr = d.readBase64()
			return rerr
		default:
			return fmt.Errorf("unknown tlogEntry field %q", key)
		}
	})
	if err != nil {
		return nil, err
	}
	if e.logIndex < 0 || !hasLogID || len(e.logID) == 0 || !hasKindVersion || !hasCanonicalBody || len(e.canonicalizedBody) == 0 {
		return nil, errors.New("tlog entry missing required fields")
	}
	if e.integratedTime < 0 {
		return nil, errors.New("negative integratedTime")
	}
	return e, nil
}

func parseInclusionProof(d *strictDecoder, depth int) (*parsedInclusionProof, error) {
	ip := &parsedInclusionProof{}
	var hasCheckpoint bool
	err := d.readObject(depth, func(key string) error {
		switch key {
		case "logIndex":
			n, err := d.readExactInt64()
			if err != nil {
				return err
			}
			ip.logIndex = n
			return nil
		case "rootHash":
			var rerr error
			ip.rootHash, rerr = d.readBase64()
			return rerr
		case "treeSize":
			n, err := d.readExactInt64()
			if err != nil {
				return err
			}
			ip.treeSize = n
			return nil
		case "hashes":
			return d.readArray(depth+1, maxAllowedProofHashes, func(int) error {
				h, err := d.readBase64()
				if err != nil {
					return err
				}
				ip.hashes = append(ip.hashes, h)
				return nil
			})
		case "checkpoint":
			hasCheckpoint = true
			return d.readObject(depth+1, func(k string) error {
				if k != "envelope" {
					return fmt.Errorf("unknown checkpoint field %q", k)
				}
				var rerr error
				ip.checkpoint, rerr = d.readString()
				return rerr
			})
		default:
			return fmt.Errorf("unknown inclusionProof field %q", key)
		}
	})
	if err != nil {
		return nil, err
	}
	if ip.logIndex < 0 || ip.treeSize <= 0 || len(ip.rootHash) == 0 || !hasCheckpoint || ip.checkpoint == "" {
		return nil, errors.New("invalid inclusionProof")
	}
	return ip, nil
}

func parseDSSEEnvelope(d *strictDecoder, depth int) (*parsedDSSEEnvelope, error) {
	env := &parsedDSSEEnvelope{}
	var (
		hasPayload bool
		sigCount   int
	)
	err := d.readObject(depth, func(key string) error {
		switch key {
		case "payload":
			hasPayload = true
			var rerr error
			env.payload, rerr = d.readBase64()
			return rerr
		case "payloadType":
			var rerr error
			env.payloadType, rerr = d.readString()
			return rerr
		case "signatures":
			return d.readArray(depth+1, 8, func(int) error {
				sigCount++
				var sig []byte
				var keyID string
				if err := d.readObject(depth+2, func(k string) error {
					switch k {
					case "sig":
						var rerr error
						sig, rerr = d.readBase64()
						return rerr
					case "keyid":
						var rerr error
						keyID, rerr = d.readString()
						return rerr
					default:
						return fmt.Errorf("unknown dsse signature field %q", k)
					}
				}); err != nil {
					return err
				}
				if sigCount == 1 {
					env.signature = sig
					env.keyID = keyID
				}
				return nil
			})
		default:
			return fmt.Errorf("unknown dsseEnvelope field %q", key)
		}
	})
	if err != nil {
		return nil, err
	}
	if !hasPayload || len(env.payload) == 0 {
		return nil, errors.New("missing dsseEnvelope payload")
	}
	if env.payloadType != intotoPayloadMediaType {
		return nil, fmt.Errorf("unsupported dsse payloadType %q", env.payloadType)
	}
	// A DSSE envelope in a Sigstore bundle MUST contain exactly one signature
	// (matching sigstore-go pkg/verify/signature.go:235-242).
	if sigCount != 1 || len(env.signature) == 0 {
		return nil, errors.New("dsseEnvelope must contain exactly one non-empty signature")
	}
	return env, nil
}
