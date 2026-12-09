//go:build windows

package securefile

import (
	"errors"
	"path/filepath"
	"strings"
)

// StripWinExtendedPrefix removes a Win32 extended-length drive (`\\?\C:\`) or
// UNC (`\\?\UNC\server\share`) prefix while preserving volume GUID paths
// (`\\?\Volume{...}`).
func StripWinExtendedPrefix(p string) string {
	if len(p) >= 8 && strings.EqualFold(p[:8], `\\?\UNC\`) {
		return `\\` + p[8:]
	}
	if len(p) >= 6 && strings.HasPrefix(p, `\\?\`) && ((p[4] >= 'A' && p[4] <= 'Z') || (p[4] >= 'a' && p[4] <= 'z')) && p[5] == ':' {
		return p[4:]
	}
	return p
}

// ToWinLongPath converts p to a Win32 extended-length path (`\\?\...` or
// `\\?\UNC\...`) when its cleaned absolute length reaches 248 characters or
// more, preserving paths that already carry a Windows namespace prefix.
func ToWinLongPath(p string) (string, error) {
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
