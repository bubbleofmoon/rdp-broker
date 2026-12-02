//go:build windows

package adminapi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileDeleteChild        windows.ACCESS_MASK = 0x00000040
	fileAllAccess          windows.ACCESS_MASK = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF
	dirAlwaysForbiddenMask windows.ACCESS_MASK = fileDeleteChild | windows.WRITE_DAC | windows.WRITE_OWNER
	trustedInstallerSIDStr                     = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

const dirUnsafeAccessMask windows.ACCESS_MASK = windows.FILE_WRITE_DATA |
	windows.FILE_APPEND_DATA |
	windows.FILE_WRITE_EA |
	fileDeleteChild |
	windows.FILE_WRITE_ATTRIBUTES |
	windows.DELETE |
	windows.WRITE_DAC |
	windows.WRITE_OWNER |
	windows.GENERIC_WRITE |
	windows.GENERIC_ALL

func restrictNewOwnerOnlyDir(path string) error {
	return setProtectedOwnerOnlyDACL(path, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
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

func splitRawStatePath(rawPath string) (rawDir, base string, err error) {
	if strings.HasSuffix(rawPath, "/") || strings.HasSuffix(rawPath, `\`) {
		return "", "", fmt.Errorf("invalid runtime state path %q", rawPath)
	}
	vol := filepath.VolumeName(rawPath)
	rest := rawPath[len(vol):]
	idx := strings.LastIndexAny(rest, `/\`)
	switch {
	case idx < 0:
		if vol != "" {
			rawDir, base = vol+".", rest
		} else {
			rawDir, base = ".", rest
		}
	case idx == 0:
		rawDir, base = vol+rest[:1], rest[1:]
	default:
		rawDir, base = vol+rest[:idx], rest[idx+1:]
	}
	if base == "" || base == "." || base == ".." {
		return "", "", fmt.Errorf("invalid runtime state path %q", rawPath)
	}
	return rawDir, base, nil
}

func joinWinSegment(base, seg string) string {
	if strings.HasSuffix(base, `\`) || strings.HasSuffix(base, "/") {
		return base + seg
	}
	return base + `\` + seg
}

func splitRawWinSegments(rest string) []string {
	return strings.FieldsFunc(rest, func(r rune) bool {
		return r == '/' || r == '\\'
	})
}

func validateExistingBaseComponents(absBase string, isLeaf bool) error {
	components := splitPathComponents(absBase)
	if len(components) == 0 {
		if err := validateExistingDir(absBase, isLeaf); err != nil {
			return fmt.Errorf("restrict runtime state dir %q: %w", absBase, err)
		}
		return nil
	}
	if vol := filepath.VolumeName(absBase); vol != "" {
		if err := verifySafeRootAncestorACL(vol + `\`); err != nil {
			return fmt.Errorf("restrict runtime state root %q: %w", vol+`\`, err)
		}
	}
	for i, sub := range components {
		subLeaf := isLeaf && i == len(components)-1
		if err := validateExistingDir(sub, subLeaf); err != nil {
			return fmt.Errorf("restrict runtime state dir %q: %w", sub, err)
		}
	}
	return nil
}

func ensureStateDirOS(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("empty runtime state dir")
	}
	raw := stripWinExtendedPrefix(dir)
	vol := filepath.VolumeName(raw)
	rest := raw[len(vol):]
	segs := splitRawWinSegments(rest)

	lastEffective := -1
	for i, seg := range segs {
		if seg != "." {
			lastEffective = i
		}
	}

	var cur string
	rooted := strings.HasPrefix(rest, `\`) || strings.HasPrefix(rest, "/") ||
		(vol != "" && rest == "" && strings.HasPrefix(vol, `\\`))
	switch {
	case rooted && vol != "":
		cur = vol + `\`
	case rooted:
		absRoot, err := filepath.Abs(`\`)
		if err != nil {
			return "", fmt.Errorf("resolve runtime state dir %q: %w", dir, err)
		}
		cur = absRoot
	case vol != "":
		absBase, err := filepath.Abs(vol + ".")
		if err != nil {
			return "", fmt.Errorf("resolve runtime state dir %q: %w", dir, err)
		}
		absBase = filepath.Clean(absBase)
		if err := validateExistingBaseComponents(absBase, lastEffective < 0); err != nil {
			return "", err
		}
		cur = absBase
	default:
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve runtime state dir %q: %w", dir, err)
		}
		wd = filepath.Clean(stripWinExtendedPrefix(wd))
		if err := validateExistingBaseComponents(wd, lastEffective < 0); err != nil {
			return "", err
		}
		cur = wd
	}

	if lastEffective < 0 {
		if rooted {
			if err := validateExistingDir(cur, true); err != nil {
				return "", fmt.Errorf("restrict runtime state dir %q: %w", cur, err)
			}
		}
		return cur, nil
	}

	if rooted {
		if err := verifySafeRootAncestorACL(cur); err != nil {
			return "", fmt.Errorf("restrict runtime state root %q: %w", cur, err)
		}
	}

	creating := false
	for i, seg := range segs {
		if seg == "." {
			continue
		}
		isLast := i == lastEffective
		if seg == ".." {
			if creating {
				return "", fmt.Errorf("invalid runtime state dir component %q in %q", seg, dir)
			}
			cur = filepath.Dir(cur)
			if isLast {
				if err := validateExistingDir(cur, true); err != nil {
					return "", fmt.Errorf("restrict runtime state dir %q: %w", cur, err)
				}
			}
			continue
		}
		next := joinWinSegment(cur, seg)
		if !creating {
			info, lerr := os.Lstat(next)
			if lerr == nil {
				if verr := validateExistingDirInfo(next, info, isLast); verr != nil {
					return "", fmt.Errorf("restrict runtime state dir %q: %w", next, verr)
				}
				cur = next
				continue
			}
			if !errors.Is(lerr, os.ErrNotExist) {
				return "", fmt.Errorf("inspect runtime state dir %q: %w", next, lerr)
			}
			if slices.Contains(segs[i+1:], "..") {
				return "", fmt.Errorf("invalid runtime state dir component %q after missing %q in %q", "..", next, dir)
			}
			creating = true
		}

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
		if verr := validateExistingDir(next, isLast); verr != nil {
			return "", fmt.Errorf("restrict runtime state dir %q: %w", next, verr)
		}
		cur = next
	}
	return cur, nil
}

func splitPathComponents(absClean string) []string {
	vol := filepath.VolumeName(absClean)
	rest := strings.TrimPrefix(absClean, vol)
	sep := string(filepath.Separator)
	cur := vol
	if strings.HasPrefix(rest, sep) {
		cur += sep
	}
	trimmed := strings.Trim(rest, sep)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, sep)
	components := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		components = append(components, cur)
	}
	return components
}

func validateExistingDir(path string, isLeaf bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return validateExistingDirInfo(path, info, isLeaf)
}

func validateExistingDirInfo(path string, info os.FileInfo, isLeaf bool) error {
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		if isLeaf {
			return fmt.Errorf("runtime state dir %q must not be a symlink", path)
		}
		return fmt.Errorf("runtime state ancestor %q must not be a symlink", path)
	}
	if !info.IsDir() {
		if isLeaf {
			return fmt.Errorf("runtime state parent %q is not a directory", path)
		}
		return fmt.Errorf("runtime state ancestor %q is not a directory", path)
	}
	return verifySafeExistingDirACL(path, isLeaf)
}

func isTrustedDirOwnerSID(sid, userSID *windows.SID) bool {
	if sid == nil {
		return false
	}
	return sid.Equals(userSID) ||
		sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func isTrustedDirAccessSID(sid, userSID *windows.SID) bool {
	return isTrustedDirOwnerSID(sid, userSID) ||
		sid.IsWellKnown(windows.WinCreatorOwnerSid)
}

func isTrustedRootOwnerSID(sid, userSID *windows.SID) bool {
	if isTrustedDirOwnerSID(sid, userSID) {
		return true
	}
	return sid != nil && sid.String() == trustedInstallerSIDStr
}

func isTrustedRootAccessSID(sid, userSID *windows.SID) bool {
	if isTrustedDirAccessSID(sid, userSID) {
		return true
	}
	return sid != nil && sid.String() == trustedInstallerSIDStr
}

func verifySafeRootAncestorACL(rootPath string) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("resolve current process token user: %w", err)
	}
	winPath, err := toWinLongPath(rootPath)
	if err != nil {
		return fmt.Errorf("resolve long path for %q: %w", rootPath, err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		winPath,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect security info of %q: %w", rootPath, err)
	}
	defer runtime.KeepAlive(sd)
	return verifyRootSecurityDescriptor(rootPath, sd, tu.User.Sid)
}

func verifyRootSecurityDescriptor(rootPath string, sd *windows.SECURITY_DESCRIPTOR, userSID *windows.SID) error {
	ownerSID, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner SID of %q: %w", rootPath, err)
	}
	if !isTrustedRootOwnerSID(ownerSID, userSID) {
		return fmt.Errorf("runtime state root %q has untrusted owner SID %v", rootPath, ownerSID)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL of %q: %w", rootPath, err)
	}
	if dacl == nil {
		return fmt.Errorf("runtime state root %q has empty DACL", rootPath)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d of %q: %w", i, rootPath, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if isTrustedRootAccessSID(aceSID, userSID) {
			continue
		}
		expanded := expandFileGenericMask(ace.Mask)
		if expanded&dirAlwaysForbiddenMask != 0 {
			return fmt.Errorf("runtime state root %q grants child-replace/DACL access (%#x) to untrusted SID %s", rootPath, ace.Mask, aceSID.String())
		}
	}
	return nil
}

func isBroadWellKnownUntrustedSID(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinWorldSid) ||
		sid.IsWellKnown(windows.WinBuiltinUsersSid) ||
		sid.IsWellKnown(windows.WinAuthenticatedUserSid) ||
		sid.IsWellKnown(windows.WinBuiltinGuestsSid) ||
		sid.IsWellKnown(windows.WinAnonymousSid) ||
		sid.IsWellKnown(windows.WinInteractiveSid) ||
		sid.IsWellKnown(windows.WinNetworkSid)
}

func canonicalWinPath(p string) string {
	clean := filepath.Clean(stripWinExtendedPrefix(p))
	if resolved, err := filepath.EvalSymlinks(clean); err == nil && strings.TrimSpace(resolved) != "" {
		return filepath.Clean(stripWinExtendedPrefix(resolved))
	}
	return clean
}

func isCanonicalSubdir(parent, child string) bool {
	rel, err := filepath.Rel(strings.ToLower(parent), strings.ToLower(child))
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isSubdirOfTemp(path string) bool {
	return isCanonicalSubdir(canonicalWinPath(os.TempDir()), canonicalWinPath(path))
}

func isSameCleanPath(a, b string) bool {
	return strings.EqualFold(canonicalWinPath(a), canonicalWinPath(b))
}

func isWindowsTempRootAncestor(path string) bool {
	if isSameCleanPath(path, os.TempDir()) {
		return true
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		return isSameCleanPath(path, filepath.Join(localAppData, "Temp"))
	}
	return false
}

func expandFileGenericMask(mask windows.ACCESS_MASK) windows.ACCESS_MASK {
	out := mask
	if out&windows.GENERIC_READ != 0 {
		out &^= windows.GENERIC_READ
		out |= windows.FILE_GENERIC_READ
	}
	if out&windows.GENERIC_WRITE != 0 {
		out &^= windows.GENERIC_WRITE
		out |= windows.FILE_GENERIC_WRITE
	}
	if out&windows.GENERIC_EXECUTE != 0 {
		out &^= windows.GENERIC_EXECUTE
		out |= windows.FILE_GENERIC_EXECUTE
	}
	if out&windows.GENERIC_ALL != 0 {
		out &^= windows.GENERIC_ALL
		out |= fileAllAccess
	}
	return out
}

func loadTempDirAllowedMasks(canonTemp string) map[string][]windows.ACCESS_MASK {
	if canonTemp == "" {
		canonTemp = canonicalWinPath(os.TempDir())
	}
	tempPath, err := toWinLongPath(canonTemp)
	if err != nil {
		tempPath = canonTemp
	}
	sd, err := windows.GetNamedSecurityInfo(
		tempPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return nil
	}
	defer runtime.KeepAlive(sd)
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return nil
	}
	out := make(map[string][]windows.ACCESS_MASK, int(dacl.AceCount))
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Header.AceFlags&windows.CONTAINER_INHERIT_ACE == 0 {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if isBroadWellKnownUntrustedSID(aceSID) {
			continue
		}
		expanded := expandFileGenericMask(ace.Mask)
		if expanded&dirAlwaysForbiddenMask != 0 {
			continue
		}
		sidStr := aceSID.String()
		out[sidStr] = append(out[sidStr], expanded)
	}
	return out
}

func matchesTempAllowedMask(allowed []windows.ACCESS_MASK, dirMask windows.ACCESS_MASK) bool {
	if dirMask&dirAlwaysForbiddenMask != 0 {
		return false
	}
	for _, tempMask := range allowed {
		if (dirMask &^ tempMask) == 0 {
			return true
		}
	}
	return false
}

func verifySafeExistingDirACL(path string, isLeaf bool) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("resolve current process token user: %w", err)
	}
	userSID := tu.User.Sid

	winPath, err := toWinLongPath(path)
	if err != nil {
		return fmt.Errorf("resolve long path for %q: %w", path, err)
	}
	sd, err := windows.GetNamedSecurityInfo(
		winPath,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("inspect security info of %q: %w", path, err)
	}
	defer runtime.KeepAlive(sd)
	ownerSID, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner SID of %q: %w", path, err)
	}
	if !isTrustedDirOwnerSID(ownerSID, userSID) {
		return fmt.Errorf("runtime state dir %q has untrusted owner SID %v", path, ownerSID)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL of %q: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("runtime state dir %q has empty DACL", path)
	}
	plainPath := stripWinExtendedPrefix(path)
	var (
		checkedTemp        bool
		canonTemp          string
		isTempRootAncestor bool
		inTemp             bool
		tempMasks          map[string][]windows.ACCESS_MASK
		loadedTempMasks    bool
	)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d of %q: %w", i, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Mask&dirUnsafeAccessMask == 0 {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if isTrustedDirAccessSID(aceSID, userSID) {
			continue
		}
		if isBroadWellKnownUntrustedSID(aceSID) {
			return fmt.Errorf("runtime state dir %q grants write/modify access (%#x) to untrusted SID %s", path, ace.Mask, aceSID.String())
		}
		dirMask := expandFileGenericMask(ace.Mask)
		if dirMask&dirAlwaysForbiddenMask != 0 {
			return fmt.Errorf("runtime state dir %q grants write/modify access (%#x) to untrusted SID %s", path, ace.Mask, aceSID.String())
		}
		if !checkedTemp {
			checkedTemp = true
			canonPath := canonicalWinPath(plainPath)
			canonTemp = canonicalWinPath(os.TempDir())
			if !isLeaf {
				isTempRootAncestor = strings.EqualFold(canonPath, canonTemp)
				if !isTempRootAncestor {
					if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
						isTempRootAncestor = strings.EqualFold(canonPath, canonicalWinPath(filepath.Join(localAppData, "Temp")))
					}
				}
			}
			inTemp = isCanonicalSubdir(canonTemp, canonPath)
		}
		if isTempRootAncestor {
			continue
		}
		if inTemp && ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			if !loadedTempMasks {
				tempMasks = loadTempDirAllowedMasks(canonTemp)
				loadedTempMasks = true
			}
			if matchesTempAllowedMask(tempMasks[aceSID.String()], dirMask) {
				continue
			}
		}
		return fmt.Errorf("runtime state dir %q grants write/modify access (%#x) to untrusted SID %s", path, ace.Mask, aceSID.String())
	}
	return nil
}

func restrictOwnerOnlyFile(path string) error {
	return setProtectedOwnerOnlyDACL(path, windows.NO_INHERITANCE)
}

func setProtectedOwnerOnlyDACL(path string, inheritance uint32) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("resolve current process token user: %w", err)
	}
	userSID := tu.User.Sid
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(userSID)

	ea := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(userSID),
		},
	}}
	dacl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return fmt.Errorf("build owner-only DACL: %w", err)
	}
	winPath, err := toWinLongPath(path)
	if err != nil {
		return fmt.Errorf("resolve long path for %q: %w", path, err)
	}
	if err := windows.SetNamedSecurityInfo(
		winPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("apply owner-only DACL to %q: %w", path, err)
	}
	return nil
}
