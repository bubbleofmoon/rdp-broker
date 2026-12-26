package updater

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	backgroundName   = "rdp-broker-background.exe"
	maxLauncherBytes = 8 << 20
)

// Only the marked, unified Windows installation owns a companion. A
// portable download must never overwrite a file next to it.
func (u *Updater) launcherPath(target string) (string, error) {
	if u.opts.Role != RoleBroker {
		return "", nil
	}
	return installedLauncherPath(target)
}

func installedLauncherPath(target string) (string, error) {
	if runtime.GOOS != "windows" || !strings.EqualFold(filepath.Base(target), "rdp-broker.exe") {
		return "", nil
	}
	dir := filepath.Dir(target)
	marker := filepath.Join(dir, ".rdp-broker.install")
	if err := securefile.ValidateSafeTargetFile(marker); err != nil {
		return "", err
	}
	data, err := securefile.ReadRegularFileNoFollow(marker, 64)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || strings.TrimSpace(string(data)) != "rdp-broker-v1" {
		return "", errors.New("cannot verify the Windows installation record")
	}
	if _, err := securefile.ValidateRegistrationDir(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, backgroundName), nil
}

// The PowerShell installer and manual file replacement do not necessarily
// hold the dashboard update lock. Bind the pending operation to the files
// it inspected, including the absence of a missing launcher.
type windowsPair struct {
	app, launcher       string
	oldApp, oldLauncher os.FileInfo
}

func snapshotPair(app, launcher string) (*windowsPair, error) {
	if launcher == "" {
		return nil, nil
	}
	p := &windowsPair{app: app, launcher: launcher}
	var err error
	p.oldApp, err = snapshotImage(app)
	if err != nil {
		return nil, err
	}
	p.oldLauncher, err = snapshotImage(launcher)
	return p, err
}

func snapshotImage(path string) (os.FileInfo, error) {
	info, exists, err := securefile.StatRegularFileNoFollow(path)
	if err != nil || !exists {
		return nil, err
	}
	// Windows Lstat can defer fetching the file ID. Capture the ID from
	// an open handle now, before a different file can occupy the path.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("the Windows installation changed, check again")
	}
	return current, nil
}

func unchangedImage(path string, before os.FileInfo) error {
	after, present, err := securefile.StatRegularFileNoFollow(path)
	if err != nil {
		return err
	}
	if before == nil && !present {
		return nil
	}
	if before == nil || !present || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return errors.New("the Windows installation changed, check again")
	}
	return nil
}

func (p *windowsPair) unchanged() error {
	if current, err := installedLauncherPath(p.app); err != nil || current != p.launcher {
		return errors.New("the Windows installation changed, reopen the installed app")
	}
	if err := unchangedImage(p.app, p.oldApp); err != nil {
		return err
	}
	return unchangedImage(p.launcher, p.oldLauncher)
}

func (u *Updater) pairDigests(release *verifiedRelease) (string, string, error) {
	app, err := u.assetName()
	if err != nil {
		return "", "", err
	}
	mainHash, err := release.digest(app)
	if err != nil {
		return "", "", err
	}
	helperHash, err := release.digest(strings.Replace(app, "rdp-broker-", "rdp-broker-background-", 1))
	return mainHash, helperHash, err
}

func launcherMatches(path, digest string) (bool, error) {
	if err := validateInstalledTarget(path); err != nil {
		return false, err
	}
	info, exists, err := securefile.StatRegularFileNoFollow(path)
	if err != nil || !exists {
		return false, err
	}
	if info.Size() > maxLauncherBytes {
		// A corrupt local file cannot match any allowed launcher.
		return false, nil
	}
	_, got, err := hashAndInspectStagedFile(path, maxLauncherBytes)
	return got == digest, err
}

// Do not probe a stale launcher by executing it. On an explicit
// same-version check authenticate the release and compare local bytes.
func (u *Updater) checkLauncher(ctx context.Context, socks string, check *CheckResult) error {
	if runtime.GOOS != "windows" || u.opts.Role != RoleBroker {
		return nil
	}
	target, err := u.resolveTargetPath()
	if err != nil {
		return err
	}
	launcher, err := u.launcherPath(target)
	if err != nil || launcher == "" {
		return err
	}
	if err := u.checkInstalledPair(ctx, socks, check, target, launcher); err != nil {
		return err
	}
	check.UpdateAvailable = check.LauncherRepair
	return nil
}

func (u *Updater) checkInstalledPair(ctx context.Context, socks string, check *CheckResult, target, launcher string) error {
	if check.verified == nil {
		client, err := u.newHTTPClient(socks, nil)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		check.verified, err = u.verifyRelease(ctx, client, *check, filepath.Dir(target), socks)
		if err != nil {
			return err
		}
	}
	appHash, launcherHash, err := u.pairDigests(check.verified)
	if err != nil {
		return err
	}
	if err := validateInstalledTarget(target); err != nil {
		return err
	}
	_, got, err := hashAndInspectStagedFile(target, u.opts.maxAssetBytes)
	if err != nil {
		return err
	}
	if got != appHash {
		return fmt.Errorf("%w: the installed app differs from the release, reopen it or rerun the installer", ErrChecksumMismatch)
	}
	matched, err := launcherMatches(launcher, launcherHash)
	check.LauncherRepair = !matched
	return err
}

// The verified program contains the exact release launcher. Export it
// through a bounded pipe, with the same proof as the original download.
func (u *Updater) exportLauncher(ctx context.Context, app string, release *verifiedRelease, tag string) ([]byte, error) {
	dir, err := securefile.EnsurePrivateDir(filepath.Join(filepath.Dir(app), ".rdp-broker-proof-"+rand.Text()))
	if err != nil {
		return nil, err
	}
	defer os.Remove(dir)
	for name, data := range map[string][]byte{manifestName: release.manifest, bundleName: release.bundle} {
		path := filepath.Join(dir, name)
		if err := securefile.WriteOwnerOnlyFile(path, data); err != nil {
			return nil, err
		}
		defer os.Remove(path)
	}
	verify, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(verify, app, "-verify-release", u.opts.RepoOwner+"/"+u.opts.RepoName, tag, "-emit-launcher")
	var out launcherBuffer
	cmd.Dir, cmd.Env, cmd.Stdout = dir, filterNonBrokerEnv(), &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("export matching Windows launcher: %w", err)
	}
	return out.data.Bytes(), nil
}

type launcherBuffer struct{ data bytes.Buffer }

func (b *launcherBuffer) Write(p []byte) (int, error) {
	if len(p) > maxLauncherBytes-b.data.Len() {
		return 0, errAssetTooLarge
	}
	return b.data.Write(p)
}

func (u *Updater) repairLauncher(ctx context.Context, socks string, check CheckResult, res UpdateResult, pair *windowsPair) (UpdateResult, error) {
	if err := u.checkInstalledPair(ctx, socks, &check, pair.app, pair.launcher); err != nil {
		return res, err
	}
	if !check.LauncherRepair {
		return res, pair.unchanged()
	}
	_, err := u.swapPair(ctx, check.verified, check.LatestVersion, pair, "")
	if err == nil {
		res.Updated, res.LauncherOnly = true, true
	}
	return res, err
}

// An empty staged path means the signed app is already on disk. Check
// the program again before export and before committing the pair.
func (u *Updater) swapPair(ctx context.Context, release *verifiedRelease, tag string, pair *windowsPair, staged string) (string, error) {
	appHash, helperHash, err := u.pairDigests(release)
	if err != nil {
		return "", err
	}
	source := staged
	if source == "" {
		source = pair.app
	}
	info, hash, err := hashAndInspectStagedFile(source, u.opts.maxAssetBytes)
	if err != nil {
		return "", err
	}
	if hash != appHash {
		return "", ErrChecksumMismatch
	}
	data, err := u.exportLauncher(ctx, source, release, tag)
	if err != nil {
		return "", err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != helperHash {
		return "", fmt.Errorf("%w: Windows launcher", ErrChecksumMismatch)
	}
	return pair.installLauncher(ctx, data, tag, func() (string, error) {
		if err := verifySameRegularFile(source, info, "before pair swap"); err != nil {
			return "", err
		}
		_, current, err := hashAndInspectStagedFile(source, u.opts.maxAssetBytes)
		if err != nil {
			return "", err
		}
		if current != appHash {
			return "", ErrChecksumMismatch
		}
		if staged == "" {
			return "", nil
		}
		if err := unchangedImage(pair.app, pair.oldApp); err != nil {
			return "", err
		}
		return swapBinary(staged, pair.app, true)
	})
}

// Stage both files before committing either. The launcher is replaced
// first, so a failed main application swap can restore the previous pair.
func (p *windowsPair) installLauncher(ctx context.Context, data []byte, tag string, commit func() (string, error)) (string, error) {
	if len(data) == 0 || len(data) > maxLauncherBytes {
		return "", errors.New("invalid Windows launcher size")
	}
	target := p.launcher
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	match, err := launcherMatches(target, digest)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tmp, err := securefile.StageFile(filepath.Dir(target), ".rdp-broker-launcher-*.exe", data, 0600)
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	info, got, err := hashAndInspectStagedFile(tmp, maxLauncherBytes)
	if err != nil {
		return "", err
	}
	if got != digest {
		return "", ErrChecksumMismatch
	}
	if err := checkImageVersion(ctx, tmp, "rdp-broker-background", tag); err != nil {
		return "", err
	}
	after, got, err := hashAndInspectStagedFile(tmp, maxLauncherBytes)
	if err != nil {
		return "", err
	}
	if !os.SameFile(info, after) || got != digest {
		return "", fmt.Errorf("%w: staged launcher changed during verification", ErrChecksumMismatch)
	}
	if err := p.unchanged(); err != nil {
		return "", err
	}
	if match {
		// Check the embedded program even when no replacement is needed.
		// Only the staged, trusted copy was allowed to run.
		if same, err := launcherMatches(target, digest); err != nil || !same {
			return "", errors.New("the Windows launcher changed, retry the update")
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return commit()
	}
	if err := validateInstalledTarget(target); err != nil {
		return "", err
	}
	if err := makeStagedExecutableForSwap(tmp, target); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	backup, err := swapBinary(tmp, target, true)
	if err != nil {
		return "", fmt.Errorf("replace Windows launcher: %w", err)
	}
	match, err = launcherMatches(target, digest)
	if err == nil && !match {
		err = ErrChecksumMismatch
	}
	if err == nil {
		err = ctx.Err()
	}
	var appBackup string
	if err == nil {
		appBackup, err = commit()
	}
	if err != nil {
		if changed := verifySameRegularFile(target, after, "before launcher rollback"); changed != nil {
			return "", fmt.Errorf("%w, cannot restore launcher: %v", err, changed)
		}
		var rollback error
		if backup == "" {
			rollback = os.Remove(target)
		} else {
			rollback = securefile.ReplaceFileDurable(backup, target)
		}
		if rollback != nil {
			return "", fmt.Errorf("%w, launcher rollback failed: %v", err, rollback)
		}
		return "", err
	}
	if backup != "" {
		_ = os.Remove(backup)
	}
	return appBackup, nil
}
