//go:build windows

package securefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func finalPathByHandle(cur string) (string, error) {
	longCur, err := ToWinLongPath(cur)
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
	return normalizedHandlePath(h)
}

func normalizedHandlePath(h windows.Handle) (string, error) {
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
