package offline

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	rfc6962LeafPrefix    = 0x00
	rfc6962NodePrefix    = 0x01
	maxNoteSignatures    = 100
	maxCheckpointLineLen = 64 * 1024
)

var treeIDSuffixRegex = regexp.MustCompile(`.* - [0-9]+$`)

func rfc6962HashLeaf(leaf []byte) []byte {
	h := sha256.New()
	h.Write([]byte{rfc6962LeafPrefix})
	h.Write(leaf)
	return h.Sum(nil)
}

func rfc6962HashChildren(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{rfc6962NodePrefix})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// verifyInclusionProof verifies an RFC 6962 Merkle inclusion proof for a
// pre-hashed 32-byte leafHash at index in a tree of size against rootHash.
func verifyInclusionProof(index, size uint64, leafHash []byte, proof [][]byte, rootHash []byte) error {
	if size == 0 || index >= size {
		return fmt.Errorf("merkle index %d out of range for tree size %d", index, size)
	}
	if len(leafHash) != sha256.Size || len(rootHash) != sha256.Size {
		return errors.New("invalid merkle hash length")
	}
	inner := bits.Len64(index ^ (size - 1))
	border := bits.OnesCount64(index >> uint(inner))
	if len(proof) != inner+border {
		return fmt.Errorf("wrong merkle proof length %d, want %d", len(proof), inner+border)
	}
	for _, h := range proof {
		if len(h) != sha256.Size {
			return errors.New("invalid merkle proof node length")
		}
	}

	cur := leafHash
	for i := 0; i < inner; i++ {
		if (index>>uint(i))&1 == 0 {
			cur = rfc6962HashChildren(cur, proof[i])
		} else {
			cur = rfc6962HashChildren(proof[i], cur)
		}
	}
	for i := inner; i < len(proof); i++ {
		cur = rfc6962HashChildren(proof[i], cur)
	}
	if !bytes.Equal(cur, rootHash) {
		return errors.New("merkle inclusion proof root mismatch")
	}
	return nil
}

type parsedCheckpoint struct {
	origin     string
	size       uint64
	hash       []byte
	noteText   []byte
	rawBytes   []byte
	signatures []noteSignature
}

type noteSignature struct {
	name    string
	keyHash uint32
	sig     []byte
}

func hasRekorV1STH(envelope string) bool {
	lines := strings.Split(envelope, "\n")
	if len(lines) < 4 {
		return false
	}
	return treeIDSuffixRegex.MatchString(lines[0])
}

func isValidNoteName(name string) bool {
	return name != "" && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsSpace) < 0 && !strings.Contains(name, "+")
}

func parseSignedCheckpoint(envelope string) (*parsedCheckpoint, error) {
	data := []byte(envelope)
	split := bytes.LastIndex(data, []byte("\n\n"))
	if split < 0 {
		return nil, errors.New("malformed signed note checkpoint")
	}
	noteText := data[:split+1]
	sigBlock := data[split+2:]
	if len(sigBlock) == 0 || sigBlock[len(sigBlock)-1] != '\n' {
		return nil, errors.New("malformed signed note signature block")
	}
	if !utf8.Valid(noteText) || !utf8.Valid(sigBlock) {
		return nil, errors.New("invalid UTF-8 in checkpoint")
	}
	for _, line := range bytes.Split(noteText[:len(noteText)-1], []byte("\n")) {
		if len(line) >= maxCheckpointLineLen {
			return nil, errors.New("checkpoint note line exceeds 64 KiB limit")
		}
	}

	originBytes, rem, ok := bytes.Cut(noteText, []byte("\n"))
	if !ok || len(originBytes) == 0 {
		return nil, errors.New("invalid checkpoint origin")
	}
	sizeBytes, rem, ok := bytes.Cut(rem, []byte("\n"))
	if !ok || len(sizeBytes) == 0 || len(sizeBytes) > 20 {
		return nil, errors.New("invalid checkpoint size")
	}
	hashBytes, _, ok := bytes.Cut(rem, []byte("\n"))
	if !ok {
		return nil, errors.New("invalid checkpoint hash")
	}
	size, err := strconv.ParseUint(string(sizeBytes), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid checkpoint size: %w", err)
	}
	rootHash, err := decodeStrictPaddedBase64(string(hashBytes))
	if err != nil || len(rootHash) != sha256.Size {
		return nil, errors.New("invalid checkpoint root hash")
	}

	const sigPrefix = "\u2014 "
	var sigs []noteSignature
	for _, rawLine := range bytes.Split(sigBlock[:len(sigBlock)-1], []byte("\n")) {
		if len(rawLine) >= maxCheckpointLineLen {
			return nil, errors.New("checkpoint signature line exceeds 64 KiB limit")
		}
		if len(sigs) >= maxNoteSignatures {
			return nil, errors.New("checkpoint exceeds maximum signature count")
		}
		line := string(rawLine)
		rest, ok := strings.CutPrefix(line, sigPrefix)
		if !ok {
			return nil, errors.New("checkpoint signature missing em-dash prefix")
		}
		name, sigB64, ok := strings.Cut(rest, " ")
		if !ok || name == "" || sigB64 == "" {
			return nil, errors.New("invalid checkpoint signature line")
		}
		if strings.IndexFunc(name, unicode.IsSpace) != -1 {
			return nil, errors.New("whitespace in checkpoint signer name")
		}
		raw, err := decodeStrictPaddedBase64(sigB64)
		if err != nil || len(raw) < 5 {
			return nil, errors.New("invalid checkpoint signature encoding")
		}
		sigs = append(sigs, noteSignature{
			name:    name,
			keyHash: binary.BigEndian.Uint32(raw[:4]),
			sig:     raw[4:],
		})
	}
	if len(sigs) == 0 {
		return nil, errors.New("checkpoint contains no signatures")
	}
	return &parsedCheckpoint{
		origin:     string(originBytes),
		size:       size,
		hash:       rootHash,
		noteText:   noteText,
		rawBytes:   data,
		signatures: sigs,
	}, nil
}

// verifyRekorV1Checkpoint verifies a Rekor v1 SignedCheckpoint using the log's
// public key (matching github.com/sigstore/rekor/pkg/util/signed_note.go).
func verifyRekorV1Checkpoint(cp *parsedCheckpoint, pub crypto.PublicKey, hashFunc crypto.Hash) error {
	pkixBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	pkHash := sha256.Sum256(pkixBytes)
	wantKeyHash := binary.BigEndian.Uint32(pkHash[:4])

	for _, sig := range cp.signatures {
		if sig.keyHash != wantKeyHash {
			return errors.New("rekor v1 checkpoint key hash mismatch")
		}
		if err := verifyRawSignature(pub, hashFunc, cp.noteText, sig.sig); err != nil {
			return fmt.Errorf("rekor v1 checkpoint signature invalid: %w", err)
		}
	}
	return nil
}

// verifyRekorV2Checkpoint verifies a C2SP signed-note checkpoint for Rekor v2,
// matching golang.org/x/mod/sumdb/note.Open fail-fast and character rules.
func verifyRekorV2Checkpoint(cp *parsedCheckpoint, expectedOrigin string, pub crypto.PublicKey, hashFunc crypto.Hash) error {
	if !isValidNoteName(expectedOrigin) {
		return errors.New("invalid checkpoint expected origin")
	}
	// Reject non-newline ASCII control characters anywhere in the note,
	// matching golang.org/x/mod/sumdb/note.Open.
	for i := 0; i < len(cp.rawBytes); {
		r, size := utf8.DecodeRune(cp.rawBytes[i:])
		if (r < 0x20 && r != '\n') || (r == utf8.RuneError && size == 1) {
			return errors.New("invalid control character in checkpoint note")
		}
		i += size
	}
	if cp.origin != expectedOrigin {
		return fmt.Errorf("checkpoint origin %q does not match expected %q", cp.origin, expectedOrigin)
	}
	wantKeyHash, err := c2spNoteKeyHash(expectedOrigin, pub)
	if err != nil {
		return err
	}

	type signerID struct {
		name    string
		keyHash uint32
	}
	seen := make(map[signerID]bool)
	verified := false
	for _, sig := range cp.signatures {
		if !isValidNoteName(sig.name) {
			return errors.New("invalid checkpoint signer name")
		}
		if sig.name != expectedOrigin || sig.keyHash != wantKeyHash {
			continue
		}
		id := signerID{name: sig.name, keyHash: sig.keyHash}
		if seen[id] {
			continue
		}
		seen[id] = true
		if err := verifyRawSignature(pub, hashFunc, cp.noteText, sig.sig); err != nil {
			return fmt.Errorf("invalid checkpoint signature from trusted log: %w", err)
		}
		verified = true
	}
	if !verified {
		return errors.New("no valid checkpoint signature matched trusted log key")
	}
	return nil
}

func c2spNoteKeyHash(origin string, pub crypto.PublicKey) (uint32, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if err := validateEd25519PublicKey(k); err != nil {
			return 0, err
		}
		h := sha256.New()
		h.Write([]byte(origin))
		h.Write([]byte("\n"))
		h.Write([]byte{1})
		h.Write(k)
		sum := h.Sum(nil)
		return binary.BigEndian.Uint32(sum[:4]), nil
	case *ecdsa.PublicKey:
		pkixBytes, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return 0, err
		}
		sum := sha256.Sum256(pkixBytes)
		return binary.BigEndian.Uint32(sum[:4]), nil
	case *rsa.PublicKey:
		pkixBytes, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return 0, err
		}
		h := sha256.New()
		h.Write([]byte(origin))
		h.Write([]byte("\n"))
		h.Write([]byte{255})
		h.Write([]byte("PKIX-RSA-PKCS#1v1.5"))
		h.Write(pkixBytes)
		sum := h.Sum(nil)
		return binary.BigEndian.Uint32(sum[:4]), nil
	default:
		return 0, fmt.Errorf("unsupported checkpoint public key type %T", pub)
	}
}

func verifyRawSignature(pub crypto.PublicKey, hashFunc crypto.Hash, msg, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest, err := hashMessage(hashFunc, msg)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return errors.New("ecdsa signature verification failed")
		}
		return nil
	case ed25519.PublicKey:
		if err := validateEd25519PublicKey(k); err != nil {
			return err
		}
		if err := validateEd25519Signature(sig); err != nil {
			return err
		}
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("ed25519 signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return errors.New("RSA key smaller than 2048 bits")
		}
		digest, err := hashMessage(hashFunc, msg)
		if err != nil {
			return err
		}
		return rsa.VerifyPKCS1v15(k, hashFunc, digest, sig)
	default:
		return fmt.Errorf("unsupported signature public key type %T", pub)
	}
}

func hashMessage(h crypto.Hash, msg []byte) ([]byte, error) {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(msg)
		return s[:], nil
	case crypto.SHA384:
		s := sha512.Sum384(msg)
		return s[:], nil
	case crypto.SHA512:
		s := sha512.Sum512(msg)
		return s[:], nil
	default:
		return nil, fmt.Errorf("unsupported hash algorithm %v", h)
	}
}
