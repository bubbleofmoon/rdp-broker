//go:build windows

package securefile

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isASCIIHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isWinSlashByte(b byte) bool {
	return b == '\\' || b == '/'
}

func isValidVolumeGUID(s string) bool {
	// Expected format: Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
	const prefix = "Volume{"
	if !strings.HasPrefix(s, prefix) || len(s) != 44 || s[43] != '}' {
		return false
	}
	hexPart := s[len(prefix):43]
	if len(hexPart) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if hexPart[i] != '-' {
				return false
			}
			continue
		}
		if !isASCIIHexByte(hexPart[i]) {
			return false
		}
	}
	return true
}

func validateRelSegments(tail string) error {
	if tail == "" {
		return nil
	}
	if strings.Contains(tail, `\\`) {
		return errors.New("empty path segment in extended-length path")
	}
	trimmed := strings.TrimSuffix(tail, `\`)
	if trimmed == "" {
		return nil
	}
	for _, seg := range strings.Split(trimmed, `\`) {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid segment %q in extended-length path", seg)
		}
	}
	return nil
}

func validateExtendedWinPath(p string) error {
	if !strings.HasPrefix(p, `\\?\`) {
		return errors.New("unsupported Windows namespace prefix")
	}
	if strings.ContainsRune(p, '/') {
		return errors.New("forward slashes forbidden in extended-length Windows path")
	}
	body := p[4:]
	if body == "" {
		return errors.New("empty extended-length Windows path")
	}
	switch {
	case len(body) >= 3 && isASCIIAlphaByte(body[0]) && body[1] == ':' && body[2] == '\\':
		return validateRelSegments(body[3:])
	case len(body) > 4 && strings.EqualFold(body[:4], `UNC\`):
		rest := body[4:]
		if strings.Contains(rest, `\\`) {
			return errors.New("empty segment in extended-length UNC path")
		}
		trimmed := strings.TrimSuffix(rest, `\`)
		parts := strings.Split(trimmed, `\`)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return errors.New("incomplete UNC server/share in extended-length path")
		}
		for _, seg := range parts {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("invalid segment %q in extended-length UNC path", seg)
			}
		}
		return nil
	case strings.HasPrefix(body, "Volume{"):
		if len(body) < 44 || !isValidVolumeGUID(body[:44]) {
			return errors.New("malformed Volume GUID in extended-length path")
		}
		if len(body) == 44 {
			return nil
		}
		if body[44] != '\\' {
			return errors.New("missing backslash after Volume GUID in extended-length path")
		}
		return validateRelSegments(body[45:])
	default:
		return errors.New("unsupported extended-length Windows root")
	}
}

func rejectUnsafeRawNamespacePrefix(p string) error {
	if strings.IndexByte(p, 0) >= 0 {
		return errors.New("NUL byte in path")
	}
	// Reject \??\ and forward/mixed-slash variants like /??/ or /??\.
	if len(p) >= 3 && isWinSlashByte(p[0]) && p[1] == '?' && p[2] == '?' && (len(p) == 3 || isWinSlashByte(p[3])) {
		return errors.New("unsupported Windows object namespace prefix")
	}
	// Reject /?/ and \?\ variants.
	if len(p) >= 2 && isWinSlashByte(p[0]) && p[1] == '?' && (len(p) == 2 || isWinSlashByte(p[2])) {
		return errors.New("unsupported Windows namespace prefix")
	}
	// Reject \\.\ and forward/mixed-slash variants like //./.
	if len(p) >= 3 && isWinSlashByte(p[0]) && isWinSlashByte(p[1]) && p[2] == '.' && (len(p) == 3 || isWinSlashByte(p[3])) {
		return errors.New("unsupported Windows device namespace prefix")
	}
	return nil
}

// stripWinExtendedPrefix removes a Win32 extended-length drive (`\\?\C:\`) or
// UNC (`\\?\UNC\server\share`) prefix while preserving volume GUID paths
// (`\\?\Volume{...}`).
func stripWinExtendedPrefix(p string) string {
	if len(p) >= 8 && strings.EqualFold(p[:8], `\\?\UNC\`) {
		return `\\` + p[8:]
	}
	if len(p) >= 7 && strings.HasPrefix(p, `\\?\`) && isASCIIAlphaByte(p[4]) && p[5] == ':' && p[6] == '\\' {
		return p[4:]
	}
	return p
}

// ToWinLongPath converts p to a Win32 extended-length path (`\\?\...` or
// `\\?\UNC\...`) when its cleaned absolute length reaches 248 characters or
// more, while validating pre-prefixed `\\?\` paths strictly and rejecting
// device/object namespace prefixes.
func ToWinLongPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	if err := rejectUnsafeRawNamespacePrefix(p); err != nil {
		return "", err
	}
	if len(p) >= 3 && isWinSlashByte(p[0]) && isWinSlashByte(p[1]) && p[2] == '?' && (len(p) == 3 || isWinSlashByte(p[3])) {
		if err := validateExtendedWinPath(p); err != nil {
			return "", err
		}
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
