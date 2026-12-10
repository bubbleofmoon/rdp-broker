package securefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func retryWindowsDeletePending[T any](fn func() (T, error)) (T, error) {
	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		v, err := fn()
		if err == nil || runtime.GOOS != "windows" || !errors.Is(err, os.ErrPermission) || attempt+1 == maxAttempts {
			return v, err
		}
		// On Windows, concurrent os.Remove leaves a brief STATUS_DELETE_PENDING
		// window that surfaces as ERROR_ACCESS_DENIED.
		time.Sleep(time.Millisecond)
	}
	return fn()
}

// StatRegularFileNoFollow inspects path without following symlinks (retrying
// transient Windows delete-pending access errors) and validates that when path
// exists it is a regular file rather than a symlink/reparse point, directory,
// or irregular file.
func StatRegularFileNoFollow(path string) (os.FileInfo, bool, error) {
	info, err := retryWindowsDeletePending(func() (os.FileInfo, error) { return os.Lstat(path) })
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, false, fmt.Errorf("path %q must not be a symlink: %w", path, ErrSymlink)
	}
	if info.IsDir() {
		return nil, false, fmt.Errorf("%q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%q is not a regular file (mode %s)", path, info.Mode())
	}
	return info, true, nil
}

// RegularFileExistsNoFollow reports whether path exists as a non-symlink
// regular file, returning an error wrapping ErrSymlink if path is a symlink
// or reparse point, or an error if path is a directory or irregular file.
func RegularFileExistsNoFollow(path string) (bool, error) {
	_, exists, err := StatRegularFileNoFollow(path)
	return exists, err
}

// ResolveAliasPath canonicalizes p across symlinks and OS path aliases
// (including Windows 8.3 short names, extended-length prefixes, and traverse-only
// parent directories) even when trailing path components do not yet exist.
func ResolveAliasPath(p string) (string, error) {
	cur, queue, err := initAliasWalk(p)
	if err != nil {
		return "", err
	}

	const maxSymlinkHops = 40
	hops := 0
	missing := false
	var missingTail []string

	for len(queue) > 0 {
		comp := queue[0]
		queue = queue[1:]
		if comp == "" || comp == "." {
			continue
		}
		if missing {
			if comp == ".." {
				if len(missingTail) > 0 && missingTail[len(missingTail)-1] != ".." {
					missingTail = missingTail[:len(missingTail)-1]
					if len(missingTail) == 0 {
						missing = false
					}
				} else {
					cur = filepath.Dir(cur)
				}
			} else {
				missingTail = append(missingTail, comp)
			}
			continue
		}

		if comp == ".." {
			cur = filepath.Dir(cur)
			continue
		}

		next := filepath.Join(cur, comp)
		info, lerr := retryWindowsDeletePending(func() (os.FileInfo, error) { return os.Lstat(next) })
		if lerr == nil {
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
				if len(queue) > 0 && !info.IsDir() {
					return "", fmt.Errorf("%q is not a directory: %w", next, syscall.ENOTDIR)
				}
				cur = next
				continue
			}
			hops++
			if hops > maxSymlinkHops {
				return "", fmt.Errorf("too many levels of symbolic links resolving %q", p)
			}
			target, rerr := os.Readlink(next)
			if rerr != nil {
				return "", rerr
			}
			newRoot, targetComps, terr := splitAliasTarget(cur, target)
			if terr != nil {
				return "", terr
			}
			cur = newRoot
			queue = append(targetComps, queue...)
			continue
		}
		if errors.Is(lerr, os.ErrNotExist) {
			missing = true
			missingTail = append(missingTail, comp)
			continue
		}
		return "", lerr
	}

	if resolvedCur, rerr := retryWindowsDeletePending(func() (string, error) { return evalExistingPrefix(cur) }); rerr == nil {
		cur = resolvedCur
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return "", rerr
	}

	if len(missingTail) > 0 {
		args := make([]string, 0, 1+len(missingTail))
		args = append(args, cur)
		args = append(args, missingTail...)
		cur = filepath.Join(args...)
	}
	abs, err := filepath.Abs(cur)
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	return abs, nil
}

func splitRawPathComponents(p string) (string, bool, []string) {
	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	rooted := len(rest) > 0 && (rest[0] == '/' || (runtime.GOOS == "windows" && rest[0] == '\\'))
	if rooted {
		rest = rest[1:]
	}
	parts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == '/' || (runtime.GOOS == "windows" && r == '\\')
	})
	comps := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		comps = append(comps, part)
	}
	return vol, rooted, comps
}

func resolveAnchorBase(anchor string) (string, error) {
	absBase, err := filepath.Abs(anchor)
	if err != nil {
		return "", err
	}
	if resolvedBase, rerr := retryWindowsDeletePending(func() (string, error) { return evalExistingPrefix(absBase) }); rerr == nil {
		return resolvedBase, nil
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return "", rerr
	}
	return absBase, nil
}

func initAliasWalk(p string) (string, []string, error) {
	vol, rooted, comps := splitRawPathComponents(p)
	if rooted {
		if runtime.GOOS == "windows" && vol == "" {
			root, err := filepath.Abs(string(filepath.Separator))
			if err != nil {
				return "", nil, err
			}
			return root, comps, nil
		}
		return vol + string(filepath.Separator), comps, nil
	}
	baseAnchor := "."
	if vol != "" {
		baseAnchor = vol + "."
	}
	absBase, err := resolveAnchorBase(baseAnchor)
	if err != nil {
		return "", nil, err
	}
	return absBase, comps, nil
}

func splitAliasTarget(cur, target string) (string, []string, error) {
	vol, rooted, comps := splitRawPathComponents(target)
	if rooted {
		if runtime.GOOS == "windows" && vol == "" {
			if curVol := filepath.VolumeName(cur); curVol != "" {
				return curVol + string(filepath.Separator), comps, nil
			}
			root, err := filepath.Abs(string(filepath.Separator))
			if err != nil {
				return "", nil, err
			}
			return root, comps, nil
		}
		return vol + string(filepath.Separator), comps, nil
	}
	if vol != "" {
		absBase, err := resolveAnchorBase(vol + ".")
		if err != nil {
			return "", nil, err
		}
		return absBase, comps, nil
	}
	return cur, comps, nil
}
