//go:build windows

package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func syncDir(string) error {
	return nil
}

func stripWinExtendedPrefix(p string) string {
	if len(p) >= 8 && strings.EqualFold(p[:8], `\\?\UNC\`) {
		return `\\` + p[8:]
	}
	if len(p) >= 6 && strings.HasPrefix(p, `\\?\`) && ((p[4] >= 'A' && p[4] <= 'Z') || (p[4] >= 'a' && p[4] <= 'z')) && p[5] == ':' {
		return p[4:]
	}
	return p
}

func finalPathByHandle(cur string) (string, error) {
	longCur, err := toWinLongPath(cur)
	if err != nil {
		return "", err
	}
	longPtr, err := windows.UTF16PtrFromString(longCur)
	if err != nil {
		return "", err
	}
	// Request dwDesiredAccess = 0 so traverse-only directories denying
	// FILE_LIST_DIRECTORY / GENERIC_READ still open for GetFinalPathNameByHandle.
	h, err := windows.CreateFile(
		longPtr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", &os.PathError{Op: "open", Path: cur, Err: err}
	}
	defer windows.CloseHandle(h)

	const winFileNameNormalized = 0x0 // FILE_NAME_NORMALIZED
	buf := make([]uint16, 260)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), winFileNameNormalized)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", errors.New("GetFinalPathNameByHandle returned empty path")
		}
		if n < uint32(len(buf)) {
			return stripWinExtendedPrefix(windows.UTF16ToString(buf[:n])), nil
		}
		if n > 32768 {
			return "", fmt.Errorf("resolved path too long (%d UTF-16 units)", n)
		}
		buf = make([]uint16, n+1)
	}
}

func evalExistingPrefix(cur string) (string, error) {
	resolved, err := finalPathByHandle(cur)
	if err == nil {
		return resolved, nil
	}
	if errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return filepath.EvalSymlinks(cur)
	}
	return "", err
}

func toWinLongPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\??\`) || strings.HasPrefix(p, `\\.\`) {
		return p, nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if len(abs) < 248 {
		return abs, nil
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + abs[2:], nil
	}
	return `\\?\` + abs, nil
}

func replaceFileDurable(tmpPath, dstPath string) error {
	fromLong, err := toWinLongPath(tmpPath)
	if err != nil {
		return err
	}
	toLong, err := toWinLongPath(dstPath)
	if err != nil {
		return err
	}
	fromPtr, err := windows.UTF16PtrFromString(fromLong)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(toLong)
	if err != nil {
		return err
	}
	var retryDelays = []time.Duration{
		5 * time.Millisecond,
		10 * time.Millisecond,
		20 * time.Millisecond,
		40 * time.Millisecond,
		80 * time.Millisecond,
	}
	for attempt := 0; ; attempt++ {
		err = windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		if err == nil || attempt >= len(retryDelays) {
			return err
		}
		// Windows Defender / indexer handles on newly written temp files can trigger
		// brief transient sharing/access errors right before MoveFileEx completes.
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		time.Sleep(retryDelays[attempt])
	}
}
