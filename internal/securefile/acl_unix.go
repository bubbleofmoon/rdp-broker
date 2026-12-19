//go:build !windows

package securefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func createOwnerOnlyTempFileOS(dir, prefix, suffix string) (*os.File, error) {
	for attempt := 0; attempt < 64; attempt++ {
		path := randomTempPath(dir, prefix, suffix)
		f, err := openAndWrapRegularFD(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 0o600, "create")
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("create temp file %q: %w", path, err)
		}
		if err := ensureOwnerOnlyFD(f, path); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return nil, err
		}
		return f, nil
	}
	return nil, errors.New("create temp file: exceeded collision retries")
}

func createStageTempFile(dir, pattern string, perm os.FileMode) (*os.File, error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmpPath := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("chmod temp file: %w", err)
	}
	if perm&0o077 == 0 {
		if err := ensureOwnerOnlyFD(tmp, tmp.Name()); err != nil {
			tmpPath := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("restrict temp file: %w", err)
		}
	}
	return tmp, nil
}

func restrictNewOwnerOnlyDir(path string) error {
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}
	return checkPathIntegrityACL(path, nil)
}

func splitRawPath(rawPath string) (rawDir, base string, err error) {
	if strings.HasSuffix(rawPath, "/") {
		return "", "", fmt.Errorf("invalid private file path %q", rawPath)
	}
	idx := strings.LastIndexByte(rawPath, '/')
	switch {
	case idx < 0:
		rawDir, base = ".", rawPath
	case idx == 0:
		rawDir, base = "/", rawPath[1:]
	default:
		rawDir, base = rawPath[:idx], rawPath[idx+1:]
	}
	if base == "" || base == "." || base == ".." {
		return "", "", fmt.Errorf("invalid private file path %q", rawPath)
	}
	return rawDir, base, nil
}

func ensurePrivateDirOS(dir string) (string, error) {
	return ensureUnixPrivateDirWithPolicy(dir, isAllowedOSSystemSymlink)
}

func ensureUnixPrivateDirWithPolicy(dir string, isAllowedSymlink func(string, os.FileInfo) bool) (string, error) {
	cur, remaining, err := resolveUnixDirPrefixWithPolicy(dir, "", true, false, true, 0, isAllowedSymlink)
	if err != nil {
		return "", err
	}
	var toCreate []string
	for _, seg := range remaining {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid private dir component %q in %q", seg, dir)
		}
		toCreate = append(toCreate, seg)
	}
	for i, seg := range toCreate {
		isLeaf := i == len(toCreate)-1
		next := joinUnixSegment(cur, seg)
		err := os.Mkdir(next, 0o700)
		if err == nil {
			if rerr := restrictNewOwnerOnlyDir(next); rerr != nil {
				return "", fmt.Errorf("restrict private dir %q: %w", next, rerr)
			}
			cur = next
			continue
		}
		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("create private dir %q: %w", next, err)
		}
		info, lerr := os.Lstat(next)
		if lerr != nil {
			return "", fmt.Errorf("restrict private dir %q: %w", next, lerr)
		}
		nextCur, verr := validateOrResolveExistingSegment(next, info, cur, isLeaf, false, 0, isAllowedSymlink)
		if verr != nil {
			return "", fmt.Errorf("restrict private dir %q: %w", next, verr)
		}
		cur = nextCur
	}
	return cur, nil
}

// ValidateRegistrationDir checks the entire directory chain used for service registration.
func ValidateRegistrationDir(dir string) (string, error) {
	return ValidateExistingSafeDir(dir)
}

func validateExistingSafeDirOS(dir string, allowLeafSticky bool) (string, error) {
	cur, _, err := resolveUnixDirPrefixWithPolicy(dir, "", true, allowLeafSticky, false, 0, isAllowedOSSystemSymlink)
	return cur, err
}

func validateExistingUnixDirWithPolicy(
	path string,
	isLeaf bool,
	depth int,
	isAllowedSymlink func(string, os.FileInfo) bool,
) error {
	_, _, err := resolveUnixDirPrefixWithPolicy(path, "", isLeaf, false, false, depth, isAllowedSymlink)
	return err
}

func resolveUnixDirPrefixWithPolicy(
	rawPath string,
	startBase string,
	isLeaf bool,
	allowLeafSticky bool,
	allowMissingSuffix bool,
	depth int,
	isAllowedSymlink func(string, os.FileInfo) bool,
) (string, []string, error) {
	if depth > 8 {
		return "", nil, fmt.Errorf("private dir %q has excessive symlink depth", rawPath)
	}
	if rawPath == "" {
		return "", nil, errors.New("empty private dir")
	}

	segs := strings.Split(rawPath, "/")
	lastEffective := -1
	for i, seg := range segs {
		if seg != "" && seg != "." {
			lastEffective = i
		}
	}

	var cur string
	if strings.HasPrefix(rawPath, "/") {
		rootInfo, err := os.Lstat("/")
		if err != nil {
			return "", nil, err
		}
		if err := validateUnixDirInfo("/", rootInfo, isLeaf && lastEffective < 0, allowLeafSticky); err != nil {
			return "", nil, fmt.Errorf("restrict private dir %q: %w", "/", err)
		}
		cur = "/"
	} else if startBase != "" {
		cur = startBase
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", nil, fmt.Errorf("resolve private dir %q: %w", rawPath, err)
		}
		resolvedWD, _, err := resolveUnixDirPrefixWithPolicy(wd, "", false, false, false, depth, isAllowedSymlink)
		if err != nil {
			return "", nil, err
		}
		cur = resolvedWD
	}

	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			if _, err := os.Stat(joinUnixSegment(cur, ".")); err != nil {
				return "", nil, fmt.Errorf("restrict private dir %q: %w", cur, err)
			}
			if seg == ".." {
				cur = popUnixSegment(cur)
			}
			continue
		}
		next := joinUnixSegment(cur, seg)
		info, err := os.Lstat(next)
		if err != nil {
			if allowMissingSuffix && errors.Is(err, os.ErrNotExist) {
				return cur, segs[i:], nil
			}
			return "", nil, err
		}
		segIsLeaf := isLeaf && i == lastEffective
		nextCur, err := validateOrResolveExistingSegment(next, info, cur, segIsLeaf, allowLeafSticky, depth, isAllowedSymlink)
		if err != nil {
			return "", nil, fmt.Errorf("restrict private dir %q: %w", next, err)
		}
		cur = nextCur
	}
	if isLeaf {
		info, err := os.Lstat(cur)
		if err != nil {
			return "", nil, fmt.Errorf("restrict private dir %q: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", nil, fmt.Errorf("restrict private dir %q: private dir %q must not be a symlink", cur, cur)
		}
		if err := validateUnixDirInfo(cur, info, true, allowLeafSticky); err != nil {
			return "", nil, fmt.Errorf("restrict private dir %q: %w", cur, err)
		}
		if _, err := os.Stat(joinUnixSegment(cur, ".")); err != nil {
			return "", nil, fmt.Errorf("restrict private dir %q: %w", cur, err)
		}
	}
	return cur, nil, nil
}

func validateOrResolveExistingSegment(
	next string,
	info os.FileInfo,
	parentCur string,
	isLeaf bool,
	allowLeafSticky bool,
	depth int,
	isAllowedSymlink func(string, os.FileInfo) bool,
) (string, error) {
	if info.Mode()&os.ModeSymlink != 0 {
		if isLeaf && !(allowLeafSticky && isAllowedSymlink != nil && isAllowedSymlink(next, info)) {
			return "", fmt.Errorf("private dir %q must not be a symlink", next)
		}
		if isAllowedSymlink == nil || !isAllowedSymlink(next, info) {
			return "", fmt.Errorf("private ancestor %q must not be a symlink", next)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", fmt.Errorf("readlink private ancestor %q: %w", next, err)
		}
		if target == "" {
			return "", fmt.Errorf("readlink private ancestor %q: empty target", next)
		}
		resolvedTarget, _, err := resolveUnixDirPrefixWithPolicy(target, parentCur, false, false, false, depth+1, isAllowedSymlink)
		if err != nil {
			return "", err
		}
		return resolvedTarget, nil
	}
	if err := validateUnixDirInfo(next, info, isLeaf, allowLeafSticky); err != nil {
		return "", err
	}
	return next, nil
}

func validateUnixDirInfo(path string, info os.FileInfo, isLeaf, allowLeafSticky bool) error {
	if !info.IsDir() {
		if isLeaf {
			return fmt.Errorf("private parent %q is not a directory", path)
		}
		return fmt.Errorf("private ancestor %q is not a directory", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, info.Sys())
	}
	uid := os.Geteuid()
	if int(st.Uid) != uid && st.Uid != 0 {
		return fmt.Errorf("private dir %q is owned by uid %d (expected %d or 0)", path, st.Uid, uid)
	}
	mode := info.Mode()
	perm := mode.Perm()
	if perm&0o022 != 0 {
		if isLeaf && !allowLeafSticky {
			return fmt.Errorf("private dir %q has unsafe permissions %#o (group/world writable)", path, perm)
		}
		if mode&os.ModeSticky == 0 {
			return fmt.Errorf("private dir %q has unsafe permissions %#o (group/world writable without sticky bit)", path, perm)
		}
	}
	return checkPathIntegrityACL(path, info)
}

func joinUnixSegment(base, seg string) string {
	if base == "/" {
		return "/" + seg
	}
	return base + "/" + seg
}

func popUnixSegment(cur string) string {
	if cur == "/" || cur == "" {
		return "/"
	}
	idx := strings.LastIndexByte(cur, '/')
	if idx <= 0 {
		return "/"
	}
	return cur[:idx]
}

func isAllowedOSSystemSymlink(path string, info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return false
	}
	clean := filepath.Clean(path)
	parent := filepath.Dir(clean)
	return parent == "/" || clean == "/var/run" || clean == "/var/lock" || clean == "/private/var/run" || clean == "/private/var/lock"
}

const unixSpecialModeMask = os.ModeSetuid | os.ModeSetgid | os.ModeSticky

func openAndWrapRegularFD(path string, flags int, mode uint32, op string) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, mode)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
			return nil, fmt.Errorf("refuse to %s %q: %w (replace with a regular file)", op, path, ErrSymlink)
		}
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("refuse to %s %q: not a regular file (mode %#o)", op, path, st.Mode)
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("clear nonblock on %q: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func ensureOwnerOnlyFD(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("fstat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refuse to secure %q: not a regular file (mode %s)", path, info.Mode())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, info.Sys())
	}
	uid := os.Geteuid()
	if int(st.Uid) != uid {
		return fmt.Errorf("refuse to secure %q: %w (owned by uid %d, expected current user uid %d)", path, ErrInsecurePermissions, st.Uid, uid)
	}
	if info.Mode()&(os.ModePerm|unixSpecialModeMask) != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("chmod %q: %w", path, err)
		}
	}
	return checkPOSIXAccessACL(int(f.Fd()), path, -1)
}

func ensureOwnerOnlyFileOS(path string) error {
	linfo, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat %q: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refuse to secure %q: %w (replace or remove symlink first)", path, ErrSymlink)
	}
	if !linfo.Mode().IsRegular() {
		return fmt.Errorf("refuse to secure %q: not a regular file (mode %s)", path, linfo.Mode())
	}

	f, err := openAndWrapRegularFD(path, syscall.O_RDONLY, 0, "secure")
	if err != nil && errors.Is(err, syscall.EACCES) {
		f, err = openAndWrapRegularFD(path, syscall.O_WRONLY, 0, "secure")
	}
	if err != nil {
		if errors.Is(err, syscall.EACCES) {
			return repairMode000OwnerOnlyFileOS(path, linfo)
		}
		if errors.Is(err, ErrSymlink) {
			return err
		}
		return fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()
	return ensureOwnerOnlyFD(f, path)
}

func openOwnerOnlyAppendFileOS(path string) (*os.File, error) {
	linfo, err := os.Lstat(path)
	if err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refuse to open %q: %w (replace with a regular owner-only file)", path, ErrSymlink)
		}
		if !linfo.Mode().IsRegular() {
			return nil, fmt.Errorf("refuse to open %q: not a regular file (mode %s)", path, linfo.Mode())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}

	f, err := openAndWrapRegularFD(path, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_APPEND, 0o600, "open")
	if err != nil {
		if errors.Is(err, ErrSymlink) {
			return nil, err
		}
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	if err := ensureOwnerOnlyFD(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func openRegularNoFollow(path string, flags int, op string) (*os.File, os.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("refuse to %s %q: %w (replace with a regular file)", op, path, ErrSymlink)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("refuse to %s %q: not a regular file (mode %s)", op, path, linfo.Mode())
	}

	f, err := openAndWrapRegularFD(path, flags, 0, op)
	if err != nil {
		if errors.Is(err, ErrSymlink) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("open %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("refuse to %s %q: not a regular file (mode %s)", op, path, info.Mode())
	}
	return f, info, nil
}

func readRegularFileNoFollowOS(path string, maxBytes int64) ([]byte, error) {
	f, info, err := openRegularNoFollow(path, syscall.O_RDONLY, "read")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, info.Size(), maxBytes)
	}
	return readBoundedFile(f, path, maxBytes)
}

func readRegularWritableFileNoFollowOS(path string, maxBytes int64) ([]byte, error) {
	f, info, err := openRegularNoFollow(path, syscall.O_RDWR, "read")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := verifyUnixOwnerOnlyFile(f, info, path); err != nil {
		return nil, err
	}
	if info.Mode()&0o200 == 0 {
		return nil, fmt.Errorf("refuse to read %q as writable: %w", path, os.ErrPermission)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, info.Size(), maxBytes)
	}
	return readBoundedFile(f, path, maxBytes)
}

func truncateOpenFileNoFollowOS(openFile *os.File, path string, size int64) error {
	if openFile == nil {
		return errors.New("nil open file handle")
	}
	info, err := openFile.Stat()
	if err != nil {
		return fmt.Errorf("fstat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refuse to truncate %q: not a regular file", path)
	}
	current, exists, err := StatRegularFileNoFollow(path)
	if err != nil {
		return err
	}
	if !exists || !os.SameFile(info, current) {
		return fmt.Errorf("refuse to truncate %q: %w", path, ErrFileIdentityChanged)
	}
	if err := openFile.Truncate(size); err != nil {
		return fmt.Errorf("truncate %q: %w", path, err)
	}
	if err := openFile.Sync(); err != nil {
		return fmt.Errorf("sync truncated %q: %w", path, err)
	}
	return nil
}

func rejectTargetSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect target %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refuse to write %q: %w (replace or remove symlink first)", path, ErrSymlink)
	}
	return nil
}

func readOwnerOnlyFileOS(path string, maxBytes int64) ([]byte, error) {
	f, info, err := openRegularNoFollow(path, syscall.O_RDONLY, "read")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := verifyUnixOwnerOnlyFile(f, info, path); err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, info.Size(), maxBytes)
	}
	return readBoundedFile(f, path, maxBytes)
}

func verifyUnixOwnerOnlyFile(f *os.File, info os.FileInfo, path string) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, info.Sys())
	}
	uid := os.Geteuid()
	if int(st.Uid) != uid {
		return fmt.Errorf("refuse to read %q: %w (owned by uid %d, expected current user uid %d; run chown or recreate the file)", path, ErrInsecurePermissions, st.Uid, uid)
	}
	mode := info.Mode()
	perm := mode.Perm()
	if mode&(0o077|unixSpecialModeMask) != 0 {
		return fmt.Errorf("refuse to read %q: %w (mode %#o exposes group/other or special bits; run chmod 0600 %q)", path, ErrInsecurePermissions, perm, path)
	}
	return checkPOSIXAccessACL(int(f.Fd()), path, -1)
}

func checkPOSIXServerSecretPerm(path string, mode os.FileMode, fileUID, fileGID uint32, euid, egid int) error {
	if mode&unixSpecialModeMask != 0 {
		return fmt.Errorf("refuse to read %q: %w (special mode bits forbidden)", path, ErrInsecurePermissions)
	}
	perm := mode.Perm()
	if int(fileUID) == euid && perm&0o077 == 0 {
		return nil
	}
	if fileUID == 0 && perm&0o037 == 0 && int(fileGID) == egid {
		return nil
	}
	return fmt.Errorf("refuse to read %q: %w (uid=%d gid=%d mode=%#o exceeds owner-only or root-owned 0640 group-read policy)", path, ErrInsecurePermissions, fileUID, fileGID, perm)
}

func readOwnerOrRootGroupReadFileOS(path string, maxBytes int64) ([]byte, error) {
	f, info, err := openRegularNoFollow(path, syscall.O_RDONLY, "read")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, info.Sys())
	}
	if err := checkPOSIXServerSecretPerm(path, info.Mode(), st.Uid, st.Gid, os.Geteuid(), os.Getegid()); err != nil {
		return nil, err
	}
	allowedGID := -1
	if st.Uid == 0 {
		allowedGID = os.Getegid()
	}
	if err := checkPOSIXAccessACL(int(f.Fd()), path, allowedGID); err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, info.Size(), maxBytes)
	}
	return readBoundedFile(f, path, maxBytes)
}

func validateSafeTargetFileOS(path string) error {
	info, exists, err := StatRegularFileNoFollow(path)
	if err != nil {
		return fmt.Errorf("inspect target file %q: %w", path, err)
	}
	if !exists {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, info.Sys())
	}
	uid := os.Geteuid()
	if int(st.Uid) != uid && st.Uid != 0 {
		return fmt.Errorf("refuse target file %q: %w (owned by uid %d, expected %d or 0)", path, ErrInsecurePermissions, st.Uid, uid)
	}
	mode := info.Mode()
	if mode&unixSpecialModeMask != 0 || mode.Perm()&0o022 != 0 {
		return fmt.Errorf("refuse target file %q: %w (mode %#o allows group/world write or special bits)", path, ErrInsecurePermissions, mode)
	}
	return checkPathIntegrityACL(path, info)
}
