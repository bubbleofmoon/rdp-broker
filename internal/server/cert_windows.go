//go:build windows

package server

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"golang.org/x/sys/windows"
)

func readExplicitCertPEM(path string, isKey bool, maxBytes int64) ([]byte, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("encode path %q: %w", path, err)
	}
	// Deliberately follow intentional operator symlinks while verifying on the
	// opened handle that the target is a regular disk file (not a pipe/device).
	access := uint32(windows.FILE_READ_ATTRIBUTES | windows.FILE_READ_DATA | windows.SYNCHRONIZE)
	if isKey {
		access |= windows.READ_CONTROL
	}
	h, err := windows.CreateFile(
		p16,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	// Keep cleanup single-owner once wrapped by os.NewFile.
	fileType, ftErr := windows.GetFileType(h)
	if ftErr != nil || fileType != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refuse to load %q: not a regular file", path)
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refuse to load %q: path is a directory", path)
	}
	if isKey {
		if err := verifyWindowsKeyHandleDACL(h, path); err != nil {
			_ = windows.CloseHandle(h)
			return nil, err
		}
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refuse to load %q: not a regular file (mode %s)", path, info.Mode())
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to load %q: %w (size %d exceeds %d bytes)", path, securefile.ErrFileTooLarge, info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("refuse to load %q: %w (exceeds %d bytes)", path, securefile.ErrFileTooLarge, maxBytes)
	}
	return data, nil
}

func verifyWindowsKeyHandleDACL(h windows.Handle, path string) error {
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect security info of key %q: %w", path, err)
	}
	defer runtime.KeepAlive(sd)
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("resolve current process token user: %w", err)
	}
	userSID := tu.User.Sid
	ownerSID, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner SID of key %q: %w", path, err)
	}
	if !isTrustedWindowsKeySID(ownerSID, userSID) {
		return fmt.Errorf("refuse to load key %q: %w (untrusted owner SID %v)", path, securefile.ErrInsecurePermissions, ownerSID)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL of key %q: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("refuse to load key %q: %w (missing DACL)", path, securefile.ErrInsecurePermissions)
	}
	const keyForbiddenWriteMask windows.ACCESS_MASK = windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES |
		windows.DELETE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d of key %q: %w", i, path, err)
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("refuse to load key %q: %w (unsupported ACE type %#x)", path, securefile.ErrInsecurePermissions, ace.Header.AceType)
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if isTrustedWindowsKeySID(aceSID, userSID) {
			continue
		}
		if isBroadUntrustedWindowsKeySID(aceSID) {
			return fmt.Errorf("refuse to load key %q: %w (DACL grants access to broad/untrusted SID %s)", path, securefile.ErrInsecurePermissions, aceSID.String())
		}
		if ace.Mask&keyForbiddenWriteMask != 0 {
			return fmt.Errorf("refuse to load key %q: %w (DACL grants write/modify/DACL access %#x to %s)", path, securefile.ErrInsecurePermissions, ace.Mask, aceSID.String())
		}
	}
	return nil
}

func isTrustedWindowsKeySID(sid, userSID *windows.SID) bool {
	if sid == nil {
		return false
	}
	if userSID != nil && sid.Equals(userSID) {
		return true
	}
	return sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.IsWellKnown(windows.WinCreatorOwnerSid)
}

func isBroadUntrustedWindowsKeySID(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinWorldSid) ||
		sid.IsWellKnown(windows.WinBuiltinUsersSid) ||
		sid.IsWellKnown(windows.WinAuthenticatedUserSid) ||
		sid.IsWellKnown(windows.WinBuiltinGuestsSid) ||
		sid.IsWellKnown(windows.WinAnonymousSid) ||
		sid.IsWellKnown(windows.WinInteractiveSid) ||
		sid.IsWellKnown(windows.WinNetworkSid)
}

func isReadOnlyFSError(err error) bool {
	return errors.Is(err, windows.ERROR_WRITE_PROTECT)
}

func isReadOnlyParentDir(string, string) bool { return false }
