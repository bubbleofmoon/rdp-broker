package updater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	maxReleaseAssetBytes = int64(128 << 20)
	maxChecksumFileBytes = int64(1 << 20)
)

var errAssetTooLarge = errors.New("release asset exceeds size limit")

func (u *Updater) fetchReleaseMetadata(ctx context.Context, client *http.Client, release checkedRelease, name string) ([]byte, error) {
	url, err := u.releaseAssetURL(release, name)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "rdp-broker-updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s returned HTTP %d", name, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(raw)) > maxChecksumFileBytes {
		return nil, fmt.Errorf("%s exceeds size limit (%d bytes)", name, maxChecksumFileBytes)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s is empty", name)
	}
	return raw, nil
}

// Keep the exact authenticated bytes for the Windows application's
// read-only launcher export. Both digests come from this one manifest.
type verifiedRelease struct {
	manifest, bundle []byte
	sums             map[string]string
}

func (u *Updater) verifyRelease(ctx context.Context, client *http.Client, release checkedRelease, dir, socksAddr string) (*verifiedRelease, error) {
	raw, err := u.fetchReleaseMetadata(ctx, client, release, manifestName)
	if err != nil {
		return nil, err
	}
	bundle, err := u.fetchReleaseMetadata(ctx, client, release, bundleName)
	if err != nil {
		return nil, fmt.Errorf("release provenance required: %w", err)
	}
	if err := u.verifyManifest(ctx, dir, release.LatestVersion, socksAddr, raw, bundle); err != nil {
		return nil, fmt.Errorf("verify release provenance: %w", err)
	}
	sums, err := parseSHA256SUMS(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return &verifiedRelease{manifest: raw, bundle: bundle, sums: sums}, nil
}

func (release *verifiedRelease) digest(assetName string) (string, error) {
	expected, ok := release.sums[assetName]
	if !ok {
		return "", fmt.Errorf("SHA256SUMS.txt does not contain %s", assetName)
	}
	return expected, nil
}

func parseSHA256SUMS(r io.Reader) (map[string]string, error) {
	sums := make(map[string]string)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(fields[0]))
		if len(digest) != 64 {
			continue
		}
		if _, err := hex.DecodeString(digest); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name != "" {
			if _, duplicate := sums[name]; duplicate {
				return nil, errors.New("duplicate checksum entry in SHA256SUMS.txt")
			}
			sums[name] = digest
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read SHA256SUMS.txt: %w", err)
	}
	if len(sums) == 0 {
		return nil, errors.New("SHA256SUMS.txt contained no valid checksums")
	}
	return sums, nil
}

func (u *Updater) downloadToTempFile(ctx context.Context, client *http.Client, assetURL string, dst *os.File) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "rdp-broker-updater")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download asset: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download asset returned HTTP %d", resp.StatusCode)
	}
	maxBytes := u.opts.maxAssetBytes
	if maxBytes <= 0 {
		maxBytes = maxReleaseAssetBytes
	}
	if resp.ContentLength > maxBytes {
		return "", fmt.Errorf("%w: declared %d bytes > %d", errAssetTooLarge, resp.ContentLength, maxBytes)
	}

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hasher), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("write staged asset: %w", err)
	}
	if n > maxBytes {
		return "", fmt.Errorf("%w: streamed > %d bytes", errAssetTooLarge, maxBytes)
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		return "", fmt.Errorf("truncated asset download: got %d bytes, want %d", n, resp.ContentLength)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func hashAndInspectStagedFile(path string, maxBytes int64) (os.FileInfo, string, error) {
	if maxBytes <= 0 {
		maxBytes = maxReleaseAssetBytes
	}
	info, exists, err := securefile.StatRegularFileNoFollow(path)
	if err != nil {
		return nil, "", fmt.Errorf("inspect staged binary %q: %w", path, err)
	}
	if !exists {
		return nil, "", fmt.Errorf("staged binary %q missing before verification", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", fmt.Errorf("open staged binary %q: %w", path, err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("stat open staged binary %q: %w", path, err)
	}
	if !os.SameFile(info, finfo) {
		return nil, "", fmt.Errorf("staged binary %q changed during open", path)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("re-hash staged binary %q: %w", path, err)
	}
	if n > maxBytes {
		return nil, "", fmt.Errorf("%w: staged file > %d bytes", errAssetTooLarge, maxBytes)
	}
	return info, hex.EncodeToString(h.Sum(nil)), nil
}

func verifySameRegularFile(path string, wantInfo os.FileInfo, stage string) error {
	curInfo, exists, err := securefile.StatRegularFileNoFollow(path)
	if err != nil {
		return fmt.Errorf("inspect staged binary %q (%s): %w", path, stage, err)
	}
	if !exists {
		return fmt.Errorf("staged binary %q missing (%s)", path, stage)
	}
	if !os.SameFile(wantInfo, curInfo) {
		return fmt.Errorf("staged binary %q replaced %s", path, stage)
	}
	return nil
}
