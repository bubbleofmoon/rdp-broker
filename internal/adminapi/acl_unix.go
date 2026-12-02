//go:build !windows

package adminapi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func restrictNewOwnerOnlyDir(path string) error {
	return os.Chmod(path, 0o700)
}

func splitRawStatePath(rawPath string) (rawDir, base string, err error) {
	if strings.HasSuffix(rawPath, "/") {
		return "", "", fmt.Errorf("invalid runtime state path %q", rawPath)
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
		return "", "", fmt.Errorf("invalid runtime state path %q", rawPath)
	}
	return rawDir, base, nil
}

func ensureStateDirOS(dir string) (string, error) {
	return ensureUnixStateDirWithPolicy(dir, isAllowedOSSystemSymlink)
}

func ensureUnixStateDirWithPolicy(dir string, isAllowedSymlink func(string, os.FileInfo) bool) (string, error) {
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
			return "", fmt.Errorf("invalid runtime state dir component %q in %q", seg, dir)
		}
		toCreate = append(toCreate, seg)
	}
	for i, seg := range toCreate {
		isLeaf := i == len(toCreate)-1
		next := joinUnixSegment(cur, seg)
		err := os.Mkdir(next, 0o700)
		if err == nil {
			if rerr := restrictNewOwnerOnlyDir(next); rerr != nil {
				return "", fmt.Errorf("restrict runtime state dir %q: %w", next, rerr)
			}
			cur = next
			continue
		}
		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("create runtime state dir %q: %w", next, err)
		}
		info, lerr := os.Lstat(next)
		if lerr != nil {
			return "", fmt.Errorf("restrict runtime state dir %q: %w", next, lerr)
		}
		nextCur, verr := validateOrResolveExistingSegment(next, info, cur, isLeaf, 0, isAllowedSymlink)
		if verr != nil {
			return "", fmt.Errorf("restrict runtime state dir %q: %w", next, verr)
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
		return "", nil, fmt.Errorf("runtime state dir %q has excessive symlink depth", rawPath)
	}
	if rawPath == "" {
		return "", nil, errors.New("empty runtime state dir")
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
			return "", nil, fmt.Errorf("restrict runtime state dir %q: %w", "/", err)
		}
		cur = "/"
	} else if startBase != "" {
		cur = startBase
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", nil, fmt.Errorf("resolve runtime state dir %q: %w", rawPath, err)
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
				return "", nil, fmt.Errorf("restrict runtime state dir %q: %w", cur, err)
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
			return "", nil, fmt.Errorf("restrict runtime state dir %q: %w", next, err)
		}
		cur = nextCur
	}
	if isLeaf {
		if _, err := os.Stat(joinUnixSegment(cur, ".")); err != nil {
			return "", nil, fmt.Errorf("restrict runtime state dir %q: %w", cur, err)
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
			return "", fmt.Errorf("runtime state dir %q must not be a symlink", next)
		}
		if isAllowedSymlink == nil || !isAllowedSymlink(next, info) {
			return "", fmt.Errorf("runtime state ancestor %q must not be a symlink", next)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", fmt.Errorf("readlink runtime state ancestor %q: %w", next, err)
		}
		if target == "" {
			return "", fmt.Errorf("readlink runtime state ancestor %q: empty target", next)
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
			return fmt.Errorf("runtime state parent %q is not a directory", path)
		}
		return fmt.Errorf("runtime state ancestor %q is not a directory", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("inspect ownership of %q: unsupported stat type %T", path, info.Sys())
	}
	uid := os.Getuid()
	if int(st.Uid) != uid && st.Uid != 0 {
		return fmt.Errorf("runtime state dir %q is owned by uid %d (expected %d or 0)", path, st.Uid, uid)
	}
	mode := info.Mode()
	perm := mode.Perm()
	if perm&0o022 != 0 && mode&os.ModeSticky == 0 {
		return fmt.Errorf("runtime state dir %q has unsafe permissions %#o (group/world writable without sticky bit)", path, perm)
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

func restrictOwnerOnlyFile(path string) error {
	return os.Chmod(path, 0o600)
}
