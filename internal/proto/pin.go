package proto

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// CertPin is the SHA-256 digest of a server leaf TLS certificate's DER encoding.
type CertPin [32]byte

// CertPinFromDER computes the leaf certificate pin from DER-encoded bytes.
func CertPinFromDER(leafDER []byte) CertPin {
	return CertPin(sha256.Sum256(leafDER))
}

// String implements fmt.Stringer using the canonical sha256:<hex> format.
func (p CertPin) String() string {
	return "sha256:" + hex.EncodeToString(p[:])
}

// Hex returns the lowercase 64-character hexadecimal SHA-256 leaf cert pin.
func (p CertPin) Hex() string {
	return hex.EncodeToString(p[:])
}

// ParseCertPin parses a single SHA-256 certificate pin string with an optional
// case-insensitive "sha256:" prefix and 64 hexadecimal characters.
func ParseCertPin(s string) (CertPin, error) {
	var pin CertPin
	trimmed := strings.TrimSpace(s)
	const prefix = "sha256:"
	if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
		trimmed = trimmed[len(prefix):]
	}
	if len(trimmed) != sha256.Size*2 {
		return pin, fmt.Errorf("invalid cert pin %q: expected 64 hex chars", s)
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil {
		return pin, fmt.Errorf("invalid cert pin %q: %w", s, err)
	}
	copy(pin[:], raw)
	return pin, nil
}

// ParseCertPins parses a comma-separated list of certificate pins. An empty or
// whitespace-only input returns (nil, nil); non-empty inputs reject empty segments.
func ParseCertPins(csv string) ([]CertPin, error) {
	trimmed := strings.TrimSpace(csv)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	pins := make([]CertPin, 0, len(parts))
	for _, part := range parts {
		pin, err := ParseCertPin(part)
		if err != nil {
			return nil, err
		}
		pins = append(pins, pin)
	}
	return pins, nil
}

// MatchCertPin reports whether leafDER's SHA-256 digest matches any pin in
// allowed using constant-time digest comparison. Empty DER or empty allowed
// slices always return false.
func MatchCertPin(leafDER []byte, allowed []CertPin) bool {
	if len(leafDER) == 0 || len(allowed) == 0 {
		return false
	}
	got := CertPinFromDER(leafDER)
	matched := 0
	for i := range allowed {
		matched |= subtle.ConstantTimeCompare(got[:], allowed[i][:])
	}
	return matched == 1
}

// VerifyPeerCertPin returns a tls.Config.VerifyPeerCertificate callback that
// enforces a constant-time SHA-256 leaf certificate pin match against allowed.
func VerifyPeerCertPin(allowed ...CertPin) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	pins := append([]CertPin(nil), allowed...)
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("server presented no TLS certificates")
		}
		presented := CertPinFromDER(rawCerts[0])
		if !MatchCertPin(rawCerts[0], pins) {
			return &CertPinMismatchError{
				Presented:  presented,
				Configured: pins,
			}
		}
		return nil
	}
}
