package releaseverify_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/internal/releaseverify"
)

// Public, unmodified release evidence exercises the production trust roots.
// Changing a test fixture must never require a test key in production.
func TestSignedManifest(t *testing.T) {
	t.Chdir("testdata/v0.6.2")
	const repo = "bubbleofmoon/rdp-broker"
	const tag = "v0.6.2"
	const path = "SHA256SUMS.txt"
	manifest, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := os.ReadFile(path + ".sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := releaseverify.VerifyFiles(repo, tag); err != nil {
		t.Fatalf("signed release: %v", err)
	}
	mutated := func(change func(map[string]any)) []byte {
		t.Helper()
		var b map[string]any
		if err := json.Unmarshal(evidence, &b); err != nil {
			t.Fatal(err)
		}
		change(b)
		out, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	noLog := mutated(func(b map[string]any) {
		delete(b["verificationMaterial"].(map[string]any), "tlogEntries")
	})
	noCert := mutated(func(b map[string]any) {
		delete(b["verificationMaterial"].(map[string]any), "certificate")
	})
	changedSignature := mutated(func(b map[string]any) {
		sig := b["dsseEnvelope"].(map[string]any)["signatures"].([]any)[0].(map[string]any)
		sig["sig"] = "AAAA"
	})
	for _, tc := range []struct {
		name, repo, tag  string
		manifest, bundle []byte
	}{
		{"wrong-repo", "bubbleofmoon/project", tag, manifest, evidence},
		{"wrong-owner", "other/rdp-broker", tag, manifest, evidence},
		{"wrong-tag", repo, "v0.6.3", manifest, evidence},
		{"invalid-slug", "../rdp-broker", tag, manifest, evidence},
		{"invalid-tag", repo, tag + "\n", manifest, evidence},
		{"changed-bytes", repo, tag, bytes.ReplaceAll(manifest, []byte("\n"), []byte("\r\n")), evidence},
		{"empty", repo, tag, nil, evidence},
		{"missing", repo, tag, manifest, nil},
		{"oversized", repo, tag, manifest, append(evidence, bytes.Repeat([]byte(" "), 1<<20)...)},
		{"missing-log", repo, tag, manifest, noLog},
		{"missing-certificate", repo, tag, manifest, noCert},
		{"wrong-signature", repo, tag, manifest, changedSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := releaseverify.Verify(tc.repo, tc.tag, tc.manifest, tc.bundle); err == nil {
				t.Fatal("accepted invalid release evidence")
			}
		})
	}
}
