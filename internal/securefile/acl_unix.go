//go:build !windows

package securefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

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
	return os.Chmod(path, 0o700)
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
	cur, remaining, err := resolveUnixDirPrefixWithPolicy(dir, "", true, true, 0, isAllowedSymlink)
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
		nextCur, verr := validateOrResolveExistingSegment(next, info, cur, isLeaf, 0, isAllowedSymlink)
		if verr != nil {
			return "", fmt.Errorf("restrict private dir %q: %w", next, verr)
		}
		cur = nextCur
	}
	return cur, nil
}

func validateExistingUnixDirWithPolicy(
	path string,
	isLeaf bool,
	depth int,
	isAllowedSymlink func(string, os.FileInfo) bool,
) error {
	_, _, err := resolveUnixDirPrefixWithPolicy(path, "", isLeaf, false, depth, isAllowedSymlink)
	return err
}

func resolveUnixDirPrefixWithPolicy(
	rawPath string,
	startBase string,
	isLeaf bool,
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
		if err := validateUnixDirInfo("/", rootInfo, isLeaf && lastEffective < 0); err != nil {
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
		resolvedWD, _, err := resolveUnixDirPrefixWithPolicy(wd, "", false, false, depth, isAllowedSymlink)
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
		nextCur, err := validateOrResolveExistingSegment(next, info, cur, segIsLeaf, depth, isAllowedSymlink)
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
		if err := validateUnixDirInfo(cur, info, true); err != nil {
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
	depth int,
	isAllowedSymlink func(string, os.FileInfo) bool,
) (string, error) {
	if info.Mode()&os.ModeSymlink != 0 {
		if isLeaf {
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
		resolvedTarget, _, err := resolveUnixDirPrefixWithPolicy(target, parentCur, false, false, depth+1, isAllowedSymlink)
		if err != nil {
			return "", err
		}
		return resolvedTarget, nil
	}
	if err := validateUnixDirInfo(next, info, isLeaf); err != nil {
		return "", err
	}
	return next, nil
}

func validateUnixDirInfo(path string, info os.FileInfo, isLeaf bool) error {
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
	uid := os.Getuid()
	if int(st.Uid) != uid && st.Uid != 0 {
		return fmt.Errorf("private dir %q is owned by uid %d (expected %d or 0)", path, st.Uid, uid)
	}
	mode := info.Mode()
	perm := mode.Perm()
	if perm&0o022 != 0 {
		if isLeaf {
			return fmt.Errorf("private dir %q has unsafe permissions %#o (group/world writable)", path, perm)
		}
		if mode&os.ModeSticky == 0 {
			return fmt.Errorf("private dir %q has unsafe permissions %#o (group/world writable without sticky bit)", path, perm)
		}
	}
	return nil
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
	uid := os.Getuid()
	if int(st.Uid) != uid {
		return fmt.Errorf("refuse to secure %q: %w (owned by uid %d, expected current user uid %d)", path, ErrInsecurePermissions, st.Uid, uid)
	}
	if info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("chmod %q: %w", path, err)
		}
	}
	return nil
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

	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil && errors.Is(err, syscall.EACCES) {
		fd, err = syscall.Open(path, syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	}
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refuse to secure %q: %w (replace or remove symlink first)", path, ErrSymlink)
		}
		if errors.Is(err, syscall.EACCES) {
			curInfo, lerr := os.Lstat(path)
			if lerr != nil {
				return fmt.Errorf("stat %q: %w", path, lerr)
			}
			if curInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refuse to secure %q: %w (replace or remove symlink first)", path, ErrSymlink)
			}
			if !curInfo.Mode().IsRegular() {
				return fmt.Errorf("refuse to secure %q: not a regular file (mode %s)", path, curInfo.Mode())
			}
			if !os.SameFile(linfo, curInfo) {
				return fmt.Errorf("refuse to secure %q: %w (file changed concurrently)", path, ErrSymlink)
			}
			st, ok := curInfo.Sys().(*syscall.Stat_t)
			if !ok {
				return fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, curInfo.Sys())
			}
			uid := os.Getuid()
			if int(st.Uid) != uid {
				return fmt.Errorf("refuse to secure %q: %w (owned by uid %d, expected current user uid %d)", path, ErrInsecurePermissions, st.Uid, uid)
			}
			if curInfo.Mode().Perm() != 0o600 {
				if cerr := unix.Fchmodat(unix.AT_FDCWD, path, 0o600, unix.AT_SYMLINK_NOFOLLOW); cerr != nil {
					return fmt.Errorf("chmod %q without following symlinks: %w", path, cerr)
				}
			}
			return nil
		}
		return fmt.Errorf("open %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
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

	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_WRONLY|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refuse to open %q: %w (replace with a regular owner-only file)", path, ErrSymlink)
		}
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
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

	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("refuse to %s %q: %w (replace with a regular file)", op, path, ErrSymlink)
		}
		return nil, nil, fmt.Errorf("open %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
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
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, info.Size(), maxBytes)
	}
	return readBoundedFile(f, path, maxBytes)
}

func truncateRegularFileNoFollowOS(path string, size int64) error {
	f, _, err := openRegularNoFollow(path, syscall.O_WRONLY, "truncate")
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Truncate(size)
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
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, info.Sys())
	}
	uid := os.Getuid()
	if int(st.Uid) != uid {
		return nil, fmt.Errorf("refuse to read %q: %w (owned by uid %d, expected current user uid %d; run chown or recreate the file)", path, ErrInsecurePermissions, st.Uid, uid)
	}
	perm := info.Mode().Perm()
	if perm&0o077 != 0 {
		return nil, fmt.Errorf("refuse to read %q: %w (mode %#o exposes group/other permissions; run chmod 0600 %q)", path, ErrInsecurePermissions, perm, path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, info.Size(), maxBytes)
	}
	return readBoundedFile(f, path, maxBytes)
}
