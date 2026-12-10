//go:build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func validateInstalledTarget(targetPath string) error {
	return securefile.ValidateSafeTargetFile(targetPath)
}

func ensureStagedOwnerOnly(path string) error {
	return securefile.EnsureOwnerOnlyFile(path)
}

func openRegularNoReparseHandle(path string, desiredAccess uint32) (windows.Handle, error) {
	winPath, err := securefile.ToWinLongPath(path)
	if err != nil {
		return 0, fmt.Errorf("resolve long path for %q: %w", path, err)
	}
	linfo, err := os.Lstat(winPath)
	if err != nil {
		return 0, err
	}
	if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return 0, fmt.Errorf("refuse symlink/reparse point %q: %w", path, securefile.ErrSymlink)
	}
	if linfo.IsDir() {
		return 0, fmt.Errorf("refuse directory %q", path)
	}
	p16, err := windows.UTF16PtrFromString(winPath)
	if err != nil {
		return 0, fmt.Errorf("encode path %q: %w", path, err)
	}
	h, err := windows.CreateFile(
		p16,
		desiredAccess,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return 0, err
	}
	fileType, ftErr := windows.GetFileType(h)
	if ftErr != nil || fileType != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("refuse non-disk file %q", path)
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("refuse reparse point %q: %w", path, securefile.ErrSymlink)
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("refuse directory %q", path)
	}
	return h, nil
}

func makeStagedExecutableForSwap(tmpPath, targetPath string) error {
	if targetPath == "" {
		return nil
	}
	targetH, err := openRegularNoReparseHandle(targetPath, windows.READ_CONTROL)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("inspect existing target DACL %q: %w", targetPath, err)
	}
	defer windows.CloseHandle(targetH)

	sd, err := windows.GetSecurityInfo(targetH, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read target DACL %q: %w", targetPath, err)
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract target DACL %q: %w", targetPath, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("read target security control %q: %w", targetPath, err)
	}

	tmpH, err := openRegularNoReparseHandle(tmpPath, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return fmt.Errorf("open staged binary %q for DACL update: %w", tmpPath, err)
	}
	defer windows.CloseHandle(tmpH)

	var secInfo windows.SECURITY_INFORMATION = windows.DACL_SECURITY_INFORMATION
	if control&windows.SE_DACL_PROTECTED != 0 {
		secInfo |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		secInfo |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetSecurityInfo(tmpH, windows.SE_FILE_OBJECT, secInfo, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("preserve target DACL on staged binary %q: %w", tmpPath, err)
	}
	return nil
}
