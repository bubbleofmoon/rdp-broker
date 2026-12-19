package updater

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	manifestName = "SHA256SUMS.txt"
	bundleName   = manifestName + ".sigstore.json"
)

// verifyManifest binds the exact checksum bytes to the selected tag and
// release workflow. Only the installed GitHub CLI supplies trust roots.
func (u *Updater) verifyManifest(ctx context.Context, parent, tag, socksAddr string, manifest, bundle []byte) error {
	name := "gh"
	if runtime.GOOS == "windows" {
		name = "gh.exe"
	}
	gh := filepath.Join(parent, ".rdp-broker-tools", name)
	_, exists, err := securefile.StatRegularFileNoFollow(gh)
	if err != nil {
		return fmt.Errorf("check bundled GitHub CLI: %w", err)
	}
	if !exists {
		gh, err = exec.LookPath(name)
		if err != nil {
			return fmt.Errorf("install GitHub CLI with attestation verification support: %w", err)
		}
	}
	gh, err = securefile.ValidateExecutablePath(gh)
	if err != nil {
		return fmt.Errorf("untrusted GitHub CLI path: %w", err)
	}
	dir, err := os.MkdirTemp(parent, ".rdp-broker-provenance-")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	for name, data := range map[string][]byte{manifestName: manifest, bundleName: bundle} {
		path := filepath.Join(dir, name)
		if err := securefile.WriteOwnerOnlyFile(path, data); err != nil {
			return err
		}
		defer os.Remove(path)
	}

	repo := u.opts.RepoOwner + "/" + u.opts.RepoName
	verifyCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(verifyCtx, gh, "attestation", "verify", manifestName,
		"--bundle", bundleName, "--repo", repo,
		"--signer-workflow", repo+"/.github/workflows/release.yml",
		"--source-ref", "refs/tags/"+tag, "--deny-self-hosted-runners")
	cmd.Dir = dir
	cmd.Env = append(filterNonBrokerEnv(), "GH_HOST=github.com", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1")
	// gh may refresh Sigstore trust metadata. Keep it on the selected
	// route even if the parent environment contains a proxy exclusion.
	proxy, err := u.effectiveSOCKSAddr(socksAddr)
	if err != nil {
		return err
	}
	if proxy != "" {
		pinned, err := resolveLoopbackSOCKSAddr(verifyCtx, proxy)
		if err != nil {
			return err
		}
		url := "socks5h://" + pinned
		cmd.Env = append(cmd.Env,
			"HTTPS_PROXY="+url, "https_proxy="+url,
			"HTTP_PROXY="+url, "http_proxy="+url,
			"ALL_PROXY="+url, "all_proxy="+url,
			"NO_PROXY=", "no_proxy=",
		)
	}
	if err := cmd.Run(); err != nil {
		if verifyCtx.Err() != nil {
			return verifyCtx.Err()
		}
		return fmt.Errorf("GitHub CLI could not verify %s at tag %s (check the signature and gh version): %w", repo, tag, err)
	}
	return nil
}
