// Package updater implements GitHub Releases checking, ETag caching,
// attested SHA-256 manifests, pre-swap -version checks, and atomic binary swap.
package updater

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

var (
	ErrChecksumMismatch  = errors.New("downloaded binary SHA-256 mismatch")
	ErrSanityCheckFailed = errors.New("downloaded binary -version sanity check failed")
	ErrUpdateInProgress  = errors.New("update already in progress")
)

const (
	DefaultRepoOwner = "bubbleofmoon"
	DefaultRepoName  = "rdp-broker"
	DefaultAPIBase   = "https://api.github.com"
	DefaultWebBase   = "https://github.com"
	CacheTTL         = time.Hour
)

// BinaryRole identifies which executable is being checked or updated.
type BinaryRole string

const (
	RoleClient BinaryRole = "client"
	RoleServer BinaryRole = "server"
	RoleBroker BinaryRole = "broker"
)

// BinaryName returns the executable name used in release assets and -version.
func (role BinaryRole) BinaryName() string {
	if role == RoleBroker {
		return "rdp-broker"
	}
	return "rdp-broker-" + string(role)
}

var productionAllowedHosts = map[string]struct{}{
	"api.github.com":                        {},
	"github.com":                            {},
	"objects.githubusercontent.com":         {},
	"release-assets.githubusercontent.com":  {},
	"github-releases.githubusercontent.com": {},
}

// Options configures an Updater instance.
type Options struct {
	Role                         BinaryRole
	CurrentVersion               string
	TargetPath                   string
	CachePath                    string
	SOCKSAddr                    string
	AllowDirectFallback          bool
	AllowUnknownInstalledVersion bool
	RepoOwner                    string
	RepoName                     string
	GOOS                         string
	GOARCH                       string
	Now                          func() time.Time
	TransportFunc                func(socksAddr string) http.RoundTripper
	// Activate is used by the Linux service launcher. It runs synchronously
	// under the update lock, after verification and the atomic swap.
	Activate func() error

	// Test-only unexported overrides so production callers cannot weaken HTTPS
	// or GitHub host allowlisting.
	apiBaseURL    string
	webBaseURL    string
	tlsConfig     *tls.Config
	allowedHosts  []string
	maxAssetBytes int64
}

// CheckResult summarizes the outcome of a release check.
type CheckResult struct {
	CurrentVersion  string
	LatestVersion   string
	ReleaseURL      string
	UpdateAvailable bool
	LauncherRepair  bool
	IsDev           bool
	FromCache       bool
	UsedFallback    bool

	assetURLs map[string]string
	verified  *verifiedRelease
}

// UpdateResult summarizes the outcome of an Update run.
type UpdateResult struct {
	CurrentVersion string
	LatestVersion  string
	Updated        bool
	LauncherOnly   bool
	TargetPath     string
	BackupPath     string
	UsedFallback   bool
}

// Updater checks GitHub Releases and performs verified binary swaps.
type Updater struct {
	opts            Options
	allowedHosts    map[string]struct{}
	customTestHosts map[string]bool
	now             func() time.Time
}

// New constructs an Updater with defaults applied.
func New(opts Options) *Updater {
	if strings.TrimSpace(opts.RepoOwner) == "" {
		opts.RepoOwner = DefaultRepoOwner
	}
	if strings.TrimSpace(opts.RepoName) == "" {
		opts.RepoName = DefaultRepoName
	}
	if strings.TrimSpace(opts.apiBaseURL) == "" {
		opts.apiBaseURL = DefaultAPIBase
	}
	if strings.TrimSpace(opts.webBaseURL) == "" {
		opts.webBaseURL = DefaultWebBase
	}
	if opts.maxAssetBytes <= 0 {
		opts.maxAssetBytes = maxReleaseAssetBytes
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	hosts := make(map[string]struct{}, len(productionAllowedHosts)+len(opts.allowedHosts))
	for h := range productionAllowedHosts {
		hosts[h] = struct{}{}
	}
	customTestHosts := make(map[string]bool, len(opts.allowedHosts))
	for _, h := range opts.allowedHosts {
		if normalized := strings.ToLower(strings.TrimSpace(h)); normalized != "" {
			hosts[normalized] = struct{}{}
			if _, isProd := productionAllowedHosts[normalized]; !isProd {
				customTestHosts[normalized] = true
			}
		}
	}

	return &Updater{
		opts:            opts,
		allowedHosts:    hosts,
		customTestHosts: customTestHosts,
		now:             nowFn,
	}
}

type githubRelease struct {
	TagName    string        `json:"tag_name"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	HTMLURL    string        `json:"html_url"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Check queries GitHub Releases (respecting the 1-hour ETag cache unless force is true).
// When socksAddr is non-empty, it overrides Options.SOCKSAddr for this call.
func (u *Updater) Check(ctx context.Context, socksAddr string, force bool) (CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	res, err := u.checkLatest(ctx, socksAddr, force)
	if err == nil && force && !res.UpdateAvailable && res.LatestVersion != "" && res.CurrentVersion == res.LatestVersion {
		err = u.checkLauncher(ctx, socksAddr, &res)
	}
	return res, err
}

func (u *Updater) checkLatest(ctx context.Context, socksAddr string, force bool) (CheckResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	current := strings.TrimSpace(u.opts.CurrentVersion)
	isDev := version.IsDev(current)
	res := CheckResult{
		CurrentVersion: current,
		IsDev:          isDev,
	}

	now := u.now()
	cPath := u.cachePath()
	cached, hasCache := readCache(cPath)
	if hasCache {
		if ver, ok := parseStableSemver(cached.LatestVersion); ok {
			age := now.Sub(cached.CheckedAt)
			if !force && !cached.CheckedAt.IsZero() && age >= 0 && age < CacheTTL {
				res.LatestVersion = ver.canonical()
				res.ReleaseURL = u.sanitizeReleaseURL(cached.ReleaseURL)
				res.UpdateAvailable = isNewerStable(current, ver)
				res.FromCache = true
				return res, nil
			}
		} else {
			hasCache = false
		}
	}

	apiURL := strings.TrimRight(u.opts.apiBaseURL, "/") + fmt.Sprintf("/repos/%s/%s/releases/latest", u.opts.RepoOwner, u.opts.RepoName)
	if err := u.validateURLString(apiURL); err != nil {
		return res, err
	}

	client, err := u.newHTTPClient(socksAddr, nil)
	if err != nil {
		return res, err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "rdp-broker-updater")
	if hasCache && cached.ETag != "" {
		req.Header.Set("If-None-Match", cached.ETag)
	}

	resp, err := client.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && hasCache {
		if ver, ok := parseStableSemver(cached.LatestVersion); ok {
			cached.CheckedAt = now
			cached.ReleaseURL = u.sanitizeReleaseURL(cached.ReleaseURL)
			writeCache(cPath, cached)
			res.LatestVersion = ver.canonical()
			res.ReleaseURL = cached.ReleaseURL
			res.UpdateAvailable = isNewerStable(current, ver)
			res.FromCache = true
			return res, nil
		}
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return u.checkViaWebRedirect(ctx, socksAddr, current, isDev, cPath, now)
	}

	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("github release API returned HTTP %d", resp.StatusCode)
	}

	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return res, fmt.Errorf("decode release JSON: %w", err)
	}
	if rel.Draft || rel.Prerelease {
		return res, nil
	}
	ver, ok := parseStableSemver(rel.TagName)
	if !ok {
		return res, nil
	}

	res.LatestVersion = ver.canonical()
	res.ReleaseURL = u.sanitizeReleaseURL(rel.HTMLURL)
	res.UpdateAvailable = isNewerStable(current, ver)
	if len(rel.Assets) > 0 {
		res.assetURLs = make(map[string]string, len(rel.Assets))
		for _, a := range rel.Assets {
			if a.Name != "" && a.BrowserDownloadURL != "" {
				res.assetURLs[a.Name] = a.BrowserDownloadURL
			}
		}
	}
	writeCache(cPath, cacheEntry{
		ETag:          strings.TrimSpace(resp.Header.Get("ETag")),
		LatestVersion: res.LatestVersion,
		ReleaseURL:    res.ReleaseURL,
		CheckedAt:     now,
	})
	return res, nil
}

func (u *Updater) checkViaWebRedirect(ctx context.Context, socksAddr, current string, isDev bool, cachePath string, now time.Time) (CheckResult, error) {
	res := CheckResult{
		CurrentVersion: current,
		IsDev:          isDev,
		UsedFallback:   true,
	}
	webURL := strings.TrimRight(u.opts.webBaseURL, "/") + fmt.Sprintf("/%s/%s/releases/latest", u.opts.RepoOwner, u.opts.RepoName)
	if err := u.validateURLString(webURL); err != nil {
		return res, err
	}

	client, err := u.newHTTPClient(socksAddr, func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	})
	if err != nil {
		return res, err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, webURL, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("User-Agent", "rdp-broker-updater")

	resp, err := client.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return res, fmt.Errorf("github release fallback returned HTTP %d", resp.StatusCode)
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return res, errors.New("github release fallback redirect missing Location header")
	}
	resolved, err := resp.Request.URL.Parse(loc)
	if err != nil {
		return res, fmt.Errorf("invalid fallback Location %q: %w", loc, err)
	}
	if err := u.validateURL(resolved); err != nil {
		return res, fmt.Errorf("unsafe fallback redirect target: %w", err)
	}
	if err := u.validateWebFallbackTarget(resolved); err != nil {
		return res, err
	}

	tag, ok := parseReleaseTagFromRepoPath(resolved.Path, u.opts.RepoOwner, u.opts.RepoName)
	if !ok {
		return res, fmt.Errorf("unexpected fallback redirect path %q", resolved.Path)
	}
	ver, ok := parseStableSemver(tag)
	if !ok {
		return res, nil
	}

	res.LatestVersion = ver.canonical()
	res.ReleaseURL = u.sanitizeReleaseURL(resolved.String())
	res.UpdateAvailable = isNewerStable(current, ver)
	writeCache(cachePath, cacheEntry{
		LatestVersion: res.LatestVersion,
		ReleaseURL:    res.ReleaseURL,
		CheckedAt:     now,
	})
	return res, nil
}

func (u *Updater) sanitizeReleaseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if err := u.validateURLString(trimmed); err != nil {
		return ""
	}
	return obs.SanitizeTerminal(trimmed)
}

func parseReleaseTagFromRepoPath(p, owner, repo string) (string, bool) {
	prefix := fmt.Sprintf("/%s/%s/releases/tag/", owner, repo)
	if !strings.HasPrefix(p, prefix) {
		return "", false
	}
	tag := strings.Trim(p[len(prefix):], "/")
	if tag == "" || strings.Contains(tag, "/") {
		return "", false
	}
	return tag, true
}

// Update checks for the latest stable release, verifies the signed manifest,
// executes a pre-swap -version check on the staged temp binary, and swaps it
// into place in the target binary's directory. When socksAddr is non-empty,
// it overrides Options.SOCKSAddr for this call. When expectedVersion is
// non-empty, Update refuses to install a different version than confirmed.
func (u *Updater) Update(ctx context.Context, socksAddr, expectedVersion string) (UpdateResult, error) {
	return u.update(ctx, socksAddr, expectedVersion, nil)
}

func (u *Updater) update(ctx context.Context, socksAddr, expectedVersion string, finish func(*UpdateResult) error) (UpdateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var wantVer semver
	hasExpected := strings.TrimSpace(expectedVersion) != ""
	if hasExpected {
		var ok bool
		wantVer, ok = parseStableSemver(expectedVersion)
		if !ok {
			return UpdateResult{}, fmt.Errorf("invalid expected update version %q", expectedVersion)
		}
	}

	checkRes, err := u.Check(ctx, socksAddr, true)
	if err != nil {
		return UpdateResult{}, err
	}
	res := UpdateResult{
		CurrentVersion: checkRes.CurrentVersion,
		LatestVersion:  checkRes.LatestVersion,
		UsedFallback:   checkRes.UsedFallback,
	}
	if hasExpected && checkRes.LatestVersion != wantVer.canonical() {
		return res, fmt.Errorf("selected update version %s does not match latest release %s", wantVer.canonical(), checkRes.LatestVersion)
	}
	// Explicit activation may be retrying an interrupted restart after
	// reopening the updated app. Only a verified installed pair qualifies.
	retryActivation := finish != nil && checkRes.CurrentVersion == checkRes.LatestVersion
	if !checkRes.UpdateAvailable && !retryActivation {
		return res, nil
	}

	targetPath, err := u.resolveTargetPath()
	if err != nil {
		return res, err
	}
	res.TargetPath = targetPath
	launcher, err := u.launcherPath(targetPath)
	if err != nil {
		return res, err
	}
	if launcher == "" && (checkRes.verified != nil || finish != nil) {
		return res, errors.New("cannot verify this Windows installation, reopen the installed app")
	}
	lock, err := acquireUpdateLock(targetPath, launcher)
	if err != nil {
		return res, err
	}
	defer lock.Release()

	res, err = u.installLocked(ctx, socksAddr, checkRes, res, launcher)
	if err == nil && finish != nil && (res.Updated || res.CurrentVersion == res.LatestVersion) {
		err = finish(&res)
	}
	return res, err
}

func (u *Updater) installLocked(ctx context.Context, socksAddr string, checkRes CheckResult, res UpdateResult, launcher string) (UpdateResult, error) {
	targetPath := res.TargetPath
	targetDir := filepath.Dir(targetPath)
	if err := validateInstalledTarget(targetPath); err != nil {
		return res, err
	}
	pair, err := snapshotPair(targetPath, launcher)
	if err != nil {
		return res, err
	}
	if checkRes.verified != nil {
		// This is a same-version Windows repair. Recheck the exact
		// signed digest under the lock instead of executing the local
		// image to rediscover its version before re-authenticating it.
		return u.repairLauncher(ctx, socksAddr, checkRes, res, pair)
	}
	if latestVer, ok := parseStableSemver(checkRes.LatestVersion); ok {
		installedVer, hasInstalled, err := u.probeTargetVersion(ctx, targetPath)
		if err != nil {
			if !u.opts.AllowUnknownInstalledVersion {
				return res, err
			}
		} else if hasInstalled && !isNewerStable(installedVer, latestVer) {
			res.CurrentVersion = installedVer
			if pair != nil && installedVer == checkRes.LatestVersion {
				return u.repairLauncher(ctx, socksAddr, checkRes, res, pair)
			}
			return res, nil
		}
	}
	assetName, err := u.assetName()
	if err != nil {
		return res, err
	}
	assetURL, err := u.releaseAssetURL(checkRes, assetName)
	if err != nil {
		return res, err
	}
	tmpExt := ""
	if runtime.GOOS == "windows" {
		tmpExt = ".exe"
	}
	tmpFile, err := securefile.CreateOwnerOnlyTempFile(targetDir, ".rdp-broker-update-", tmpExt)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return res, fmt.Errorf("cannot write update temp file in %s (permission denied; run with write permissions to %s): %w", targetDir, targetDir, err)
		}
		return res, fmt.Errorf("create temp file in %s: %w", targetDir, err)
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		_ = tmpFile.Close()
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	client, err := u.newHTTPClient(socksAddr, nil)
	if err != nil {
		return res, err
	}
	defer client.CloseIdleConnections()

	release, err := u.verifyRelease(ctx, client, checkRes, targetDir, socksAddr)
	if err != nil {
		return res, err
	}
	expectedHash, err := release.digest(assetName)
	if err != nil {
		return res, err
	}

	actualHash, err := u.downloadToTempFile(ctx, client, assetURL, tmpFile)
	if err != nil {
		return res, err
	}
	if err := tmpFile.Sync(); err != nil {
		return res, fmt.Errorf("sync staged binary: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return res, fmt.Errorf("close staged binary: %w", err)
	}
	if !strings.EqualFold(actualHash, expectedHash) {
		return res, fmt.Errorf("%w: %s got %s, want %s", ErrChecksumMismatch, assetName, actualHash, expectedHash)
	}
	if err := ensureStagedOwnerOnly(tmpPath); err != nil {
		return res, err
	}
	stagedInfo, diskHash, err := hashAndInspectStagedFile(tmpPath, u.opts.maxAssetBytes)
	if err != nil {
		return res, err
	}
	if !strings.EqualFold(diskHash, expectedHash) {
		return res, fmt.Errorf("%w: on-disk %s got %s, want %s", ErrChecksumMismatch, assetName, diskHash, expectedHash)
	}
	if err := verifySameRegularFile(tmpPath, stagedInfo, "before verification"); err != nil {
		return res, err
	}

	if err := u.verifyStagedBinary(ctx, tmpPath, checkRes.LatestVersion); err != nil {
		return res, err
	}
	if err := verifySameRegularFile(tmpPath, stagedInfo, "before swap"); err != nil {
		return res, err
	}
	if err := makeStagedExecutableForSwap(tmpPath, targetPath); err != nil {
		return res, err
	}

	if err := ctx.Err(); err != nil {
		return res, err
	}
	var backupPath string
	if u.opts.Activate != nil {
		if runtime.GOOS != "linux" || u.opts.Role != RoleBroker {
			return res, errors.New("live activation requires a Linux server")
		}
		err = swapAndActivate(tmpPath, targetPath, u.opts.Activate)
	} else if pair != nil {
		backupPath, err = u.swapPair(ctx, release, checkRes.LatestVersion, pair, tmpPath)
	} else {
		backupPath, err = swapBinary(tmpPath, targetPath, runtime.GOOS == "windows")
	}
	if err != nil {
		return res, err
	}
	keepTmp = true
	res.Updated = true
	res.BackupPath = backupPath
	return res, nil
}

func (u *Updater) resolveTargetPath() (string, error) {
	if p := strings.TrimSpace(u.opts.TargetPath); p != "" {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		if _, _, lerr := securefile.StatRegularFileNoFollow(abs); lerr != nil {
			return "", fmt.Errorf("inspect target path %s: %w", abs, lerr)
		}
		safeDir, err := securefile.ValidateExistingSafeDir(filepath.Dir(abs))
		if err != nil {
			return "", fmt.Errorf("unsafe target directory for %s: %w", abs, err)
		}
		return filepath.Join(safeDir, filepath.Base(abs)), nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	origDir, err := securefile.ValidateExistingSafeDir(filepath.Dir(exe))
	if err != nil {
		return "", fmt.Errorf("unsafe executable directory for %s: %w", exe, err)
	}
	exePath := filepath.Join(origDir, filepath.Base(exe))
	if _, _, lerr := securefile.StatRegularFileNoFollow(exePath); lerr != nil {
		if errors.Is(lerr, securefile.ErrSymlink) {
			if runtime.GOOS == "windows" {
				return "", fmt.Errorf("refuse symlink executable %s: %w", exePath, securefile.ErrSymlink)
			}
			resolved, serr := filepath.EvalSymlinks(exePath)
			if serr != nil || strings.TrimSpace(resolved) == "" {
				return "", fmt.Errorf("resolve executable symlink %s: %w", exePath, serr)
			}
			resolvedDir, derr := securefile.ValidateExistingSafeDir(filepath.Dir(resolved))
			if derr != nil {
				return "", fmt.Errorf("unsafe resolved executable directory for %s: %w", resolved, derr)
			}
			candidate := filepath.Join(resolvedDir, filepath.Base(resolved))
			if _, exists, rerr := securefile.StatRegularFileNoFollow(candidate); rerr != nil {
				return "", fmt.Errorf("inspect resolved executable %s: %w", candidate, rerr)
			} else if !exists {
				return "", fmt.Errorf("resolved executable %s does not exist", candidate)
			}
			return candidate, nil
		}
		return "", fmt.Errorf("inspect executable %s: %w", exePath, lerr)
	}
	return exePath, nil
}

func (u *Updater) assetName() (string, error) {
	role := u.opts.Role
	if role != RoleClient && role != RoleServer && role != RoleBroker {
		return "", fmt.Errorf("unsupported binary role %q", role)
	}
	goos := strings.TrimSpace(u.opts.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(u.opts.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	return fmt.Sprintf("%s-%s-%s%s", role.BinaryName(), goos, goarch, ext), nil
}

func (u *Updater) releaseAssetURL(release CheckResult, name string) (string, error) {
	url := release.assetURLs[name]
	if len(release.assetURLs) == 0 {
		// The rate-limit redirect fallback has a tag but no asset metadata.
		url = strings.TrimRight(u.opts.webBaseURL, "/") + fmt.Sprintf("/%s/%s/releases/download/%s/%s",
			u.opts.RepoOwner, u.opts.RepoName, release.LatestVersion, name)
	} else if url == "" {
		return "", fmt.Errorf("release missing asset %s", name)
	}
	if err := u.validateURLString(url); err != nil {
		return "", fmt.Errorf("unsafe %s URL: %w", name, err)
	}
	return url, nil
}
