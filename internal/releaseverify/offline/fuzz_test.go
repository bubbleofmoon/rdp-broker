package offline

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func FuzzCompactBundleParse(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{},"dsseEnvelope":{}}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"} trailing`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_, _ = parseBundle(data)
	})
}

func FuzzCompactInclusionProof(f *testing.F) {
	h := sha256.Sum256([]byte("seed"))
	seed := make([]byte, 16+32+32)
	binary.BigEndian.PutUint64(seed[0:8], 0)
	binary.BigEndian.PutUint64(seed[8:16], 1)
	copy(seed[16:48], h[:])
	copy(seed[48:80], h[:])
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 80 || len(data) > 4096 {
			return
		}
		idx := binary.BigEndian.Uint64(data[0:8])
		size := binary.BigEndian.Uint64(data[8:16])
		leaf := data[16:48]
		root := data[48:80]
		rem := data[80:]
		var proof [][]byte
		for len(rem) >= 32 && len(proof) < 64 {
			proof = append(proof, rem[:32])
			rem = rem[32:]
		}
		_ = verifyInclusionProof(idx, size, leaf, proof, root)
		_, _ = parseSignedCheckpoint(string(data))
	})
}

func FuzzCompactSCT(f *testing.F) {
	f.Add([]byte{0x04, 0x04, 0x00, 0x02, 0x00, 0x00})
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		_, _ = parseSCTExtensionValue(data)
		_, _ = removeSCTListExtension(data)
	})
}

func FuzzCompactTSA(f *testing.F) {
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		_, _ = verifyTimestampResponse(data, []byte("artifact-sig"), &TimestampAuthority{})
	})
}
