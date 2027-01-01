//go:build windows

package securefile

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

func splitTempPattern(pattern string) (prefix, suffix string) {
	if idx := strings.LastIndexByte(pattern, '*'); idx >= 0 {
		return pattern[:idx], pattern[idx+1:]
	}
	return pattern, ""
}

func buildProtectedOwnerOnlySA(pinner *runtime.Pinner, inheritance uint32) (*windows.SecurityAttributes, *windows.ACL, *windows.SID, error) {
	dacl, userSID, err := buildOwnerOnlyACL(inheritance)
	if err != nil {
		return nil, nil, nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create security descriptor: %w", err)
	}
	if err := sd.SetOwner(userSID, false); err != nil {
		return nil, nil, nil, fmt.Errorf("set owner: %w", err)
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, nil, nil, fmt.Errorf("set DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, nil, nil, fmt.Errorf("protect DACL: %w", err)
	}
	pinner.Pin(userSID)
	pinner.Pin(dacl)
	pinner.Pin(sd)
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	return sa, dacl, userSID, nil
}

func createStageTempFile(dir, pattern string, perm os.FileMode) (*os.File, error) {
	stageDir, err := ToWinLongPath(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve staging dir %q: %w", dir, err)
	}
	if perm&0o077 != 0 {
		tmp, err := os.CreateTemp(stageDir, pattern)
		if err != nil {
			return nil, fmt.Errorf("create temp file: %w", err)
		}
		if err := tmp.Chmod(perm); err != nil {
			tmpPath := tmp.Name()
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("chmod temp file: %w", err)
		}
		return tmp, nil
	}

	prefix, suffix := splitTempPattern(pattern)
	return createPrivateTempFile(stageDir, prefix, suffix,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
}

func createOwnerOnlyTempFileOS(dir, prefix, suffix string) (*os.File, error) {
	return createPrivateTempFile(dir, prefix, suffix, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0)
}

func createPrivateTempFile(dir, prefix, suffix string, access, share uint32) (*os.File, error) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	sa, _, _, err := buildProtectedOwnerOnlySA(&pinner, windows.NO_INHERITANCE)
	if err != nil {
		return nil, fmt.Errorf("restrict temp file: %w", err)
	}

	for attempt := 0; attempt < 64; attempt++ {
		path := randomTempPath(dir, prefix, suffix)
		candidate, err := ToWinLongPath(path)
		if err != nil {
			return nil, fmt.Errorf("create temp file: resolve long path: %w", err)
		}
		p16, err := windows.UTF16PtrFromString(candidate)
		if err != nil {
			return nil, fmt.Errorf("create temp file: %w", err)
		}
		h, err := windows.CreateFile(
			p16,
			access,
			share,
			sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
				continue
			}
			return nil, fmt.Errorf("create temp file: %w", err)
		}
		if err := verifyHandleProtectedOwnerOnlyDACL(h, path); err != nil {
			_ = windows.CloseHandle(h)
			_ = os.Remove(candidate)
			return nil, fmt.Errorf("restrict temp file: %w", err)
		}
		return os.NewFile(uintptr(h), path), nil
	}
	return nil, errors.New("create temp file: exceeded collision retries")
}

type winTempPolicyCache struct {
	canonReady      bool
	canonTemp       string
	canonLocalTemp  string
	masksLoaded     bool
	tempAllowedMask map[string][]windows.ACCESS_MASK
}

func (c *winTempPolicyCache) ensureCanonTemp() {
	if c.canonReady {
		return
	}
	c.canonReady = true
	c.canonTemp = canonicalWinPath(os.TempDir())
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		c.canonLocalTemp = canonicalWinPath(filepath.Join(localAppData, "Temp"))
	}
}

func (c *winTempPolicyCache) allowedMasks() map[string][]windows.ACCESS_MASK {
	c.ensureCanonTemp()
	if !c.masksLoaded {
		c.masksLoaded = true
		c.tempAllowedMask = loadTempDirAllowedMasks(c.canonTemp)
	}
	return c.tempAllowedMask
}

func openDirNoReparse(path string, desiredAccess uint32) (windows.Handle, error) {
	winPath, err := ToWinLongPath(path)
	if err != nil {
		return 0, fmt.Errorf("resolve long path for %q: %w", path, err)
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
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, fmt.Errorf("open directory %q: %w", path, err)
	}
	ftype, err := windows.GetFileType(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("inspect directory type of %q: %w", path, err)
	}
	if ftype != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("private dir %q is not a disk directory (type %#x)", path, ftype)
	}
	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("inspect directory attributes of %q: %w", path, err)
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("private dir %q must not be a symlink", path)
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("private parent %q is not a directory", path)
	}
	return h, nil
}

func restrictNewOwnerOnlyDir(path string) error {
	h, err := openDirNoReparse(path, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return setHandleProtectedOwnerOnlyDACL(h, path, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

func splitRawWinDirBase(rawPath string) (rawDir, base string) {
	if rawPath == "" {
		return ".", ""
	}
	vol := filepath.VolumeName(rawPath)
	rest := rawPath[len(vol):]
	idx := strings.LastIndexAny(rest, `/\`)
	switch {
	case idx < 0:
		if vol != "" {
			return vol + ".", rest
		}
		return ".", rest
	case idx == 0:
		return vol + rest[:1], rest[1:]
	default:
		return vol + rest[:idx], rest[idx+1:]
	}
}

func splitRawPath(rawPath string) (rawDir, base string, err error) {
	if strings.HasSuffix(rawPath, "/") || strings.HasSuffix(rawPath, `\`) {
		return "", "", fmt.Errorf("invalid private file path %q", rawPath)
	}
	rawDir, base = splitRawWinDirBase(rawPath)
	if base == "" || base == "." || base == ".." {
		return "", "", fmt.Errorf("invalid private file path %q", rawPath)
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

func validateExistingBaseComponents(absBase string, isLeaf bool, tempCache *winTempPolicyCache) error {
	components := splitPathComponents(absBase)
	if len(components) == 0 {
		if !isLeaf {
			if err := verifySafeRootAncestorACL(absBase); err != nil {
				return fmt.Errorf("restrict private root %q: %w", absBase, err)
			}
			return nil
		}
		if err := validateExistingDir(absBase, true, tempCache); err != nil {
			return fmt.Errorf("restrict private dir %q: %w", absBase, err)
		}
		return nil
	}
	if vol := filepath.VolumeName(absBase); vol != "" {
		if err := verifySafeRootAncestorACL(vol + `\`); err != nil {
			return fmt.Errorf("restrict private root %q: %w", vol+`\`, err)
		}
	}
	for i, sub := range components {
		subLeaf := isLeaf && i == len(components)-1
		if err := validateExistingDir(sub, subLeaf, tempCache); err != nil {
			return fmt.Errorf("restrict private dir %q: %w", sub, err)
		}
	}
	return nil
}

func ensurePrivateDirOS(dir string) (string, error) {
	return walkWinDirChain(dir, true, &winTempPolicyCache{})
}

func validateExistingSafeDirOS(dir string, _ bool) (string, error) {
	return walkWinDirChain(dir, false, &winTempPolicyCache{})
}

// ValidateRegistrationDir checks the entire directory chain used for service registration.
func ValidateRegistrationDir(dir string) (string, error) {
	// A service can reopen this path on every login. Temporary staging
	// exceptions cannot establish its long-term integrity.
	return walkWinDirChain(dir, false, nil)
}

// ValidateExecutablePathNoFollow checks the original registration directory
// and rejects reparse points, including at the leaf. Resolve any 8.3 names
// through the same open file whose ownership and permissions we checked.
func ValidateExecutablePathNoFollow(path string) (string, error) {
	dir, _, err := splitRawPath(path)
	if err != nil {
		return "", err
	}
	if _, err := ValidateRegistrationDir(dir); err != nil {
		return "", err
	}
	h, _, winPath, err := openRegularFileNoReparse(path, windows.READ_CONTROL, "inspect", true)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	if err := verifySafeExistingFileACL(h, path, winPath); err != nil {
		return "", err
	}
	return normalizedHandlePath(h)
}

func createProtectedOwnerOnlyWinDir(path string) error {
	winPath, err := ToWinLongPath(path)
	if err != nil {
		return err
	}
	p16, err := windows.UTF16PtrFromString(winPath)
	if err != nil {
		return err
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	sa, _, _, err := buildProtectedOwnerOnlySA(&pinner, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(p16, sa)
}

func walkWinDirChain(dir string, allowCreate bool, tempCache *winTempPolicyCache) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("empty private dir")
	}
	if _, err := ToWinLongPath(dir); err != nil {
		return "", fmt.Errorf("resolve private dir %q: %w", dir, err)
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
			return "", fmt.Errorf("resolve private dir %q: %w", dir, err)
		}
		cur = absRoot
	case vol != "":
		absBase, err := filepath.Abs(vol + ".")
		if err != nil {
			return "", fmt.Errorf("resolve private dir %q: %w", dir, err)
		}
		absBase = filepath.Clean(absBase)
		if err := validateExistingBaseComponents(absBase, lastEffective < 0, tempCache); err != nil {
			return "", err
		}
		cur = absBase
	default:
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve private dir %q: %w", dir, err)
		}
		wd = filepath.Clean(stripWinExtendedPrefix(wd))
		if err := validateExistingBaseComponents(wd, lastEffective < 0, tempCache); err != nil {
			return "", err
		}
		cur = wd
	}

	if lastEffective < 0 {
		if rooted {
			if err := validateExistingDir(cur, true, tempCache); err != nil {
				return "", fmt.Errorf("restrict private dir %q: %w", cur, err)
			}
		}
		return cur, nil
	}

	if rooted {
		if err := verifySafeRootAncestorACL(cur); err != nil {
			return "", fmt.Errorf("restrict private root %q: %w", cur, err)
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
				return "", fmt.Errorf("invalid private dir component %q in %q", seg, dir)
			}
			cur = filepath.Dir(cur)
			if isLast {
				if err := validateExistingDir(cur, true, tempCache); err != nil {
					return "", fmt.Errorf("restrict private dir %q: %w", cur, err)
				}
			}
			continue
		}
		next := joinWinSegment(cur, seg)
		if !creating {
			info, lerr := os.Lstat(next)
			if lerr == nil {
				if verr := validateExistingDirInfo(next, info, isLast, tempCache); verr != nil {
					return "", fmt.Errorf("restrict private dir %q: %w", next, verr)
				}
				cur = next
				continue
			}
			if !errors.Is(lerr, os.ErrNotExist) || !allowCreate {
				return "", fmt.Errorf("inspect private dir %q: %w", next, lerr)
			}
			if slices.Contains(segs[i+1:], "..") {
				return "", fmt.Errorf("invalid private dir component %q after missing %q in %q", "..", next, dir)
			}
			creating = true
		}

		err := createProtectedOwnerOnlyWinDir(next)
		if err == nil {
			if rerr := restrictNewOwnerOnlyDir(next); rerr != nil {
				return "", fmt.Errorf("restrict private dir %q: %w", next, rerr)
			}
			cur = next
			continue
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) && !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("create private dir %q: %w", next, err)
		}
		if verr := validateExistingDir(next, isLast, tempCache); verr != nil {
			return "", fmt.Errorf("restrict private dir %q: %w", next, verr)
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

func validateExistingDir(path string, isLeaf bool, tempCache *winTempPolicyCache) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return validateExistingDirInfo(path, info, isLeaf, tempCache)
}

func validateExistingDirInfo(path string, info os.FileInfo, isLeaf bool, tempCache *winTempPolicyCache) error {
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		if isLeaf {
			return fmt.Errorf("private dir %q must not be a symlink", path)
		}
		return fmt.Errorf("private ancestor %q must not be a symlink", path)
	}
	if !info.IsDir() {
		if isLeaf {
			return fmt.Errorf("private parent %q is not a directory", path)
		}
		return fmt.Errorf("private ancestor %q is not a directory", path)
	}
	return verifySafeExistingDirACL(path, isLeaf, tempCache)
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
	winPath, err := ToWinLongPath(rootPath)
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
		return fmt.Errorf("private root %q has untrusted owner SID %v", rootPath, ownerSID)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL of %q: %w", rootPath, err)
	}
	if dacl == nil {
		return fmt.Errorf("private root %q has empty DACL", rootPath)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d of %q: %w", i, rootPath, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("private root %q contains unsupported ACE type %#x: %w", rootPath, ace.Header.AceType, ErrInsecurePermissions)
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
			return fmt.Errorf("private root %q grants child-replace/DACL access (%#x) to untrusted SID %s", rootPath, ace.Mask, aceSID.String())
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
	if resolved, err := ResolveAliasPath(clean); err == nil && strings.TrimSpace(resolved) != "" {
		return filepath.Clean(stripWinExtendedPrefix(resolved))
	}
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
	tempPath, err := ToWinLongPath(canonTemp)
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

func verifySafeExistingDirACL(path string, isLeaf bool, tempCache *winTempPolicyCache) error {
	h, err := openDirNoReparse(path, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return verifySafeExistingObjectACL(h, path, stripWinExtendedPrefix(path), "private dir", isLeaf, true, tempCache != nil, tempCache)
}

func verifySafeExistingObjectACL(
	h windows.Handle,
	path string,
	plainPath string,
	kind string,
	isLeaf bool,
	allowTrustedInstaller bool,
	allowTempInherited bool,
	tempCache *winTempPolicyCache,
) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("resolve current process token user: %w", err)
	}
	userSID := tu.User.Sid

	sd, err := windows.GetSecurityInfo(
		h,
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
	trustedOwner := isTrustedDirOwnerSID(ownerSID, userSID) || (allowTrustedInstaller && isTrustedRootAccessSID(ownerSID, userSID))
	if !trustedOwner {
		return fmt.Errorf("%s %q has untrusted owner SID %v: %w", kind, path, ownerSID, ErrInsecurePermissions)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL of %q: %w", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%s %q has empty DACL: %w", kind, path, ErrInsecurePermissions)
	}
	if tempCache == nil {
		tempCache = &winTempPolicyCache{}
	}
	var (
		checkedTemp        bool
		isTempRootAncestor bool
		inTemp             bool
	)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d of %q: %w", i, path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("%s %q contains unsupported ACE type %#x: %w", kind, path, ace.Header.AceType, ErrInsecurePermissions)
		}
		if ace.Mask&dirUnsafeAccessMask == 0 {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if isTrustedDirAccessSID(aceSID, userSID) || (allowTrustedInstaller && isTrustedRootAccessSID(aceSID, userSID)) {
			continue
		}
		if isBroadWellKnownUntrustedSID(aceSID) {
			return fmt.Errorf("%s %q grants write/modify access (%#x) to untrusted SID %s: %w", kind, path, ace.Mask, aceSID.String(), ErrInsecurePermissions)
		}
		dirMask := expandFileGenericMask(ace.Mask)
		if dirMask&dirAlwaysForbiddenMask != 0 {
			return fmt.Errorf("%s %q grants write/modify access (%#x) to untrusted SID %s: %w", kind, path, ace.Mask, aceSID.String(), ErrInsecurePermissions)
		}
		if allowTempInherited {
			if !checkedTemp {
				checkedTemp = true
				tempCache.ensureCanonTemp()
				canonPath := filepath.Clean(plainPath)
				if !isLeaf {
					isTempRootAncestor = strings.EqualFold(canonPath, tempCache.canonTemp) ||
						(tempCache.canonLocalTemp != "" && strings.EqualFold(canonPath, tempCache.canonLocalTemp))
				}
				inTemp = isCanonicalSubdir(tempCache.canonTemp, canonPath)
				if !isTempRootAncestor && !inTemp {
					canonPath = canonicalWinPath(plainPath)
					if !isLeaf {
						isTempRootAncestor = strings.EqualFold(canonPath, tempCache.canonTemp) ||
							(tempCache.canonLocalTemp != "" && strings.EqualFold(canonPath, tempCache.canonLocalTemp))
					}
					inTemp = isCanonicalSubdir(tempCache.canonTemp, canonPath)
				}
			}
			if isTempRootAncestor {
				continue
			}
			if inTemp && ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
				if matchesTempAllowedMask(tempCache.allowedMasks()[aceSID.String()], dirMask) {
					continue
				}
			}
		}
		return fmt.Errorf("%s %q grants write/modify access (%#x) to untrusted SID %s: %w", kind, path, ace.Mask, aceSID.String(), ErrInsecurePermissions)
	}
	return nil
}

func ensureOwnerOnlyFileOS(path string) error {
	h, _, _, err := openRegularFileNoReparse(path, windows.READ_CONTROL, "secure", true)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return ensureHandleOwnerOnlyDACL(h, path)
}

func ensureHandleOwnerOnlyDACL(h windows.Handle, path string) error {
	ok, _, err := inspectHandleOwnerOnlyDACL(h, path)
	if err != nil || ok {
		return err
	}
	// Give SetSecurityInfo read and write access to the security descriptor
	// when it replaces the DACL and changes its inheritance protection.
	daclH, _, _, err := openRegularFileNoReparse(path, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES, "secure", true)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(daclH)
	if err := sameWindowsHandleIdentity(h, daclH, path); err != nil {
		return err
	}
	return setHandleProtectedOwnerOnlyDACL(daclH, path, windows.NO_INHERITANCE)
}

func openOwnerOnlyAppendFileOS(path string) (*os.File, error) {
	if _, err := ValidateExistingSafeDir(RawParentDir(path)); err != nil {
		return nil, fmt.Errorf("unsafe parent dir for %q: %w", path, err)
	}
	winPath, err := ToWinLongPath(path)
	if err != nil {
		return nil, fmt.Errorf("resolve long path for %q: %w", path, err)
	}
	linfo, err := os.Lstat(winPath)
	if err == nil {
		if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, fmt.Errorf("refuse to open %q: %w (replace with a regular owner-only file)", path, ErrSymlink)
		}
		if linfo.IsDir() {
			return nil, fmt.Errorf("refuse to open %q: path is a directory", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()
	sa, _, _, err := buildProtectedOwnerOnlySA(&pinner, windows.NO_INHERITANCE)
	if err != nil {
		return nil, err
	}

	p16, err := windows.UTF16PtrFromString(winPath)
	if err != nil {
		return nil, fmt.Errorf("encode path %q: %w", path, err)
	}

	h, err := windows.CreateFile(
		p16,
		windows.FILE_APPEND_DATA|windows.SYNCHRONIZE|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		sa,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	closeHandle := true
	defer func() {
		if closeHandle {
			_ = windows.CloseHandle(h)
		}
	}()

	if _, err := validateRegularFileHandle(h, path, "open"); err != nil {
		return nil, err
	}
	if err := ensureHandleOwnerOnlyDACL(h, path); err != nil {
		return nil, err
	}

	f := os.NewFile(uintptr(h), winPath)
	closeHandle = false
	return f, nil
}

func buildOwnerOnlyACL(inheritance uint32) (*windows.ACL, *windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve current process token user: %w", err)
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
		return nil, nil, fmt.Errorf("build owner-only DACL: %w", err)
	}
	return dacl, userSID, nil
}

func setHandleProtectedOwnerOnlyDACL(h windows.Handle, displayPath string, inheritance uint32) error {
	dacl, _, err := buildOwnerOnlyACL(inheritance)
	if err != nil {
		return err
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(dacl)

	if err := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("apply owner-only DACL to %q: %w", displayPath, err)
	}
	return nil
}

func rejectTargetSymlink(path string) error {
	winPath, err := ToWinLongPath(path)
	if err != nil {
		return fmt.Errorf("resolve long path for %q: %w", path, err)
	}
	info, err := os.Lstat(winPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect target %q: %w", path, err)
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("refuse to write %q: %w (remove or replace symlink/reparse point first)", path, ErrSymlink)
	}
	return nil
}

func openNoReparseAncestors(dir string) ([]windows.Handle, error) {
	abs, err := filepath.Abs(stripWinExtendedPrefix(dir))
	if err != nil {
		return nil, err
	}
	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs, vol)
	cur := vol
	if strings.HasPrefix(rest, `\`) || strings.HasPrefix(rest, "/") {
		cur += `\`
	}
	segs := splitRawWinSegments(rest)
	handles := make([]windows.Handle, 0, len(segs)+1)
	openAndCheck := func(p string) error {
		winP, werr := ToWinLongPath(p)
		if werr != nil {
			return werr
		}
		p16, perr := windows.UTF16PtrFromString(winP)
		if perr != nil {
			return perr
		}
		h, herr := windows.CreateFile(
			p16,
			windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if herr != nil {
			return herr
		}
		var bhfi windows.ByHandleFileInformation
		if ierr := windows.GetFileInformationByHandle(h, &bhfi); ierr != nil {
			_ = windows.CloseHandle(h)
			return ierr
		}
		if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = windows.CloseHandle(h)
			return fmt.Errorf("ancestor %q must not be a symlink: %w", p, ErrSymlink)
		}
		if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = windows.CloseHandle(h)
			return fmt.Errorf("ancestor %q is not a directory", p)
		}
		handles = append(handles, h)
		return nil
	}
	if cur != "" {
		if err := openAndCheck(cur); err != nil {
			closeWindowsHandles(handles)
			return nil, err
		}
	}
	for _, seg := range segs {
		cur = joinWinSegment(cur, seg)
		if err := openAndCheck(cur); err != nil {
			closeWindowsHandles(handles)
			return nil, err
		}
	}
	return handles, nil
}

func closeWindowsHandles(handles []windows.Handle) {
	for i := len(handles) - 1; i >= 0; i-- {
		_ = windows.CloseHandle(handles[i])
	}
}

func openRegularFileNoReparse(path string, desiredAccess uint32, op string, requireSafeParent bool) (windows.Handle, windows.ByHandleFileInformation, string, error) {
	var zeroInfo windows.ByHandleFileInformation
	parent := RawParentDir(path)
	if requireSafeParent {
		if _, err := ValidateExistingSafeDir(parent); err != nil {
			return 0, zeroInfo, "", fmt.Errorf("refuse to %s %q in unsafe directory: %w", op, path, err)
		}
	} else {
		ancestors, err := openNoReparseAncestors(parent)
		if err != nil {
			return 0, zeroInfo, "", fmt.Errorf("refuse to %s %q through reparse ancestor: %w", op, path, err)
		}
		defer closeWindowsHandles(ancestors)
	}
	winPath, err := ToWinLongPath(path)
	if err != nil {
		return 0, zeroInfo, "", fmt.Errorf("resolve long path for %q: %w", path, err)
	}
	linfo, err := os.Lstat(winPath)
	if err != nil {
		return 0, zeroInfo, "", fmt.Errorf("stat %q: %w", path, err)
	}
	if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return 0, zeroInfo, "", fmt.Errorf("refuse to %s %q: %w (replace with a regular owner-only file)", op, path, ErrSymlink)
	}
	if linfo.IsDir() {
		return 0, zeroInfo, "", fmt.Errorf("refuse to %s %q: path is a directory", op, path)
	}

	p16, err := windows.UTF16PtrFromString(winPath)
	if err != nil {
		return 0, zeroInfo, "", fmt.Errorf("encode path %q: %w", path, err)
	}
	h, err := windows.CreateFile(
		p16,
		desiredAccess,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, zeroInfo, "", fmt.Errorf("open %q: %w", path, err)
	}

	bhfi, verr := validateRegularFileHandle(h, path, op)
	if verr != nil {
		_ = windows.CloseHandle(h)
		return 0, zeroInfo, "", verr
	}
	return h, bhfi, winPath, nil
}

func validateRegularFileHandle(h windows.Handle, path, op string) (windows.ByHandleFileInformation, error) {
	var zeroInfo windows.ByHandleFileInformation
	ftype, err := windows.GetFileType(h)
	if err != nil {
		return zeroInfo, fmt.Errorf("inspect file type of %q: %w", path, err)
	}
	if ftype != windows.FILE_TYPE_DISK {
		return zeroInfo, fmt.Errorf("refuse to %s %q: not a regular disk file (type %#x)", op, path, ftype)
	}

	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bhfi); err != nil {
		return zeroInfo, fmt.Errorf("inspect file attributes of %q: %w", path, err)
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return zeroInfo, fmt.Errorf("refuse to %s %q: %w (replace with a regular owner-only file)", op, path, ErrSymlink)
	}
	if bhfi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return zeroInfo, fmt.Errorf("refuse to %s %q: path is a directory", op, path)
	}
	return bhfi, nil
}

func readOwnerOnlyFileOS(path string, maxBytes int64) ([]byte, error) {
	h, bhfi, winPath, err := openRegularFileNoReparse(path, windows.GENERIC_READ|windows.READ_CONTROL, "read", true)
	if err != nil {
		return nil, err
	}
	closeHandle := true
	defer func() {
		if closeHandle {
			_ = windows.CloseHandle(h)
		}
	}()

	if err := verifyHandleProtectedOwnerOnlyDACL(h, path); err != nil {
		return nil, err
	}

	fileSize := (int64(bhfi.FileSizeHigh) << 32) | int64(bhfi.FileSizeLow)
	if fileSize > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, fileSize, maxBytes)
	}

	f := os.NewFile(uintptr(h), winPath)
	closeHandle = false
	defer f.Close()
	return readBoundedFile(f, path, maxBytes)
}

func readOwnerOrRootGroupReadFileOS(path string, maxBytes int64) ([]byte, error) {
	return readOwnerOnlyFileOS(path, maxBytes)
}

func readRegularFileNoFollowOS(path string, maxBytes int64) ([]byte, error) {
	h, bhfi, winPath, err := openRegularFileNoReparse(path, windows.GENERIC_READ, "read", false)
	if err != nil {
		return nil, err
	}
	fileSize := (int64(bhfi.FileSizeHigh) << 32) | int64(bhfi.FileSizeLow)
	if fileSize > maxBytes {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, fileSize, maxBytes)
	}
	f := os.NewFile(uintptr(h), winPath)
	defer f.Close()
	return readBoundedFile(f, path, maxBytes)
}

func readRegularWritableFileNoFollowOS(path string, maxBytes int64) ([]byte, error) {
	h, bhfi, winPath, err := openRegularFileNoReparse(path, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, "read", true)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), winPath)
	defer f.Close()
	if err := verifyHandleProtectedOwnerOnlyDACL(h, path); err != nil {
		return nil, err
	}
	fileSize := (int64(bhfi.FileSizeHigh) << 32) | int64(bhfi.FileSizeLow)
	if fileSize > maxBytes {
		return nil, fmt.Errorf("refuse to read %q: %w (size %d exceeds %d bytes)", path, ErrFileTooLarge, fileSize, maxBytes)
	}
	return readBoundedFile(f, path, maxBytes)
}

type winFileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

func sameWindowsHandleIdentity(h1, h2 windows.Handle, path string) error {
	var id1, id2 winFileIDInfo
	err1 := windows.GetFileInformationByHandleEx(h1, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id1)), uint32(unsafe.Sizeof(id1)))
	err2 := windows.GetFileInformationByHandleEx(h2, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id2)), uint32(unsafe.Sizeof(id2)))
	if err1 == nil && err2 == nil {
		if id1 != id2 {
			return fmt.Errorf("%q: %w", path, ErrFileIdentityChanged)
		}
		return nil
	}
	if err1 != nil && !errors.Is(err1, windows.ERROR_INVALID_PARAMETER) && !errors.Is(err1, windows.ERROR_NOT_SUPPORTED) {
		return fmt.Errorf("inspect identity of open %q: %w", path, err1)
	}
	var b1, b2 windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h1, &b1); err != nil {
		return fmt.Errorf("inspect identity of open %q: %w", path, err)
	}
	if err := windows.GetFileInformationByHandle(h2, &b2); err != nil {
		return fmt.Errorf("inspect identity of %q: %w", path, err)
	}
	if b1.VolumeSerialNumber != b2.VolumeSerialNumber ||
		b1.FileIndexHigh != b2.FileIndexHigh ||
		b1.FileIndexLow != b2.FileIndexLow {
		return fmt.Errorf("%q: %w", path, ErrFileIdentityChanged)
	}
	return nil
}

func truncateOpenFileNoFollowOS(openFile *os.File, path string, size int64) error {
	if openFile == nil {
		return errors.New("nil open file handle")
	}
	defer runtime.KeepAlive(openFile)
	openH := windows.Handle(openFile.Fd())
	if openH == 0 || openH == windows.InvalidHandle {
		return os.ErrClosed
	}
	if _, err := validateRegularFileHandle(openH, path, "truncate"); err != nil {
		return err
	}

	attrH, _, _, err := openRegularFileNoReparse(path, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, "truncate", true)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%q: %w", path, ErrFileIdentityChanged)
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(attrH)
	if err := sameWindowsHandleIdentity(openH, attrH, path); err != nil {
		return err
	}

	h, _, winPath, err := openRegularFileNoReparse(path, windows.FILE_WRITE_DATA|windows.SYNCHRONIZE, "truncate", true)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%q: %w", path, ErrFileIdentityChanged)
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), winPath)
	defer f.Close()

	if err := sameWindowsHandleIdentity(openH, h, path); err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		return fmt.Errorf("truncate %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync truncated %q: %w", path, err)
	}
	return nil
}

func verifyHandleProtectedOwnerOnlyDACL(h windows.Handle, displayPath string) error {
	ok, reason, err := inspectHandleOwnerOnlyDACL(h, displayPath)
	if err != nil {
		return fmt.Errorf("refuse to read %q: %w", displayPath, err)
	}
	if !ok {
		return fmt.Errorf("refuse to read %q: %w (%s)", displayPath, ErrInsecurePermissions, reason)
	}
	return nil
}

func inspectHandleOwnerOnlyDACL(h windows.Handle, displayPath string) (bool, string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, "", fmt.Errorf("resolve current process token user: %w", err)
	}
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return false, "", fmt.Errorf("inspect security info of %q: %w", displayPath, err)
	}
	defer runtime.KeepAlive(sd)
	return inspectOwnerOnlySecurityDescriptor(displayPath, sd, tu.User.Sid)
}

func inspectOwnerOnlySecurityDescriptor(displayPath string, sd *windows.SECURITY_DESCRIPTOR, userSID *windows.SID) (bool, string, error) {
	ownerSID, _, err := sd.Owner()
	if err != nil {
		return false, "", fmt.Errorf("read owner SID of %q: %w", displayPath, err)
	}
	if !isTrustedDirOwnerSID(ownerSID, userSID) {
		return false, "", fmt.Errorf("%w (untrusted owner SID %v)", ErrInsecurePermissions, ownerSID)
	}

	control, _, err := sd.Control()
	if err != nil {
		return false, "", fmt.Errorf("read security control of %q: %w", displayPath, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return false, "DACL inheritance is enabled; apply a protected owner-only DACL via icacls /inheritance:r or recreate the file", nil
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return false, "", fmt.Errorf("read DACL of %q: %w", displayPath, err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		return false, "missing or empty DACL", nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, "", fmt.Errorf("read ACE %d of %q: %w", i, displayPath, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false, fmt.Sprintf("unexpected non-allow ACE type %#x", ace.Header.AceType), nil
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			return false, "inherited ACE present in DACL", nil
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !aceSID.Equals(userSID) {
			return false, fmt.Sprintf("DACL grants access to SID %s, expected owner-only SID %s", aceSID.String(), userSID.String()), nil
		}
	}
	return true, "", nil
}

func validateSafeTargetFileOS(path string) error {
	if _, err := ValidateExistingSafeDir(RawParentDir(path)); err != nil {
		return fmt.Errorf("inspect target file %q in unsafe directory: %w", path, err)
	}
	_, exists, err := StatRegularFileNoFollow(path)
	if err != nil {
		return fmt.Errorf("inspect target file %q: %w", path, err)
	}
	if !exists {
		return nil
	}
	h, _, winPath, err := openRegularFileNoReparse(path, windows.READ_CONTROL, "inspect", true)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(h)
	return verifySafeExistingFileACL(h, path, winPath)
}

func verifySafeExistingFileACL(h windows.Handle, path, winPath string) error {
	return verifySafeExistingObjectACL(h, path, stripWinExtendedPrefix(winPath), "target file", true, true, false, nil)
}
