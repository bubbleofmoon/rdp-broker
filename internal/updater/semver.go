package updater

import (
	"fmt"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/updateapi"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

type semver struct {
	major int
	minor int
	patch int
}

func (s semver) canonical() string {
	return fmt.Sprintf("v%d.%d.%d", s.major, s.minor, s.patch)
}

func parseStableSemver(raw string) (semver, bool) {
	major, minor, patch, ok := updateapi.ParseStableSemver(raw)
	if !ok {
		return semver{}, false
	}
	return semver{major: major, minor: minor, patch: patch}, true
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	return 0
}

// StableUpgrade requires two known release versions. Unlike an online
// update check, a local service repair must not guess for development builds.
func StableUpgrade(from, to string) bool {
	return updateapi.StableUpgrade(from, to)
}

func parseComparableSemver(raw string) (core semver, hasPre, ok bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return semver{}, false, false
	}
	if plusIdx := strings.IndexByte(s, '+'); plusIdx >= 0 {
		s = s[:plusIdx]
	}
	coreStr := s
	if dashIdx := strings.IndexByte(s, '-'); dashIdx >= 0 {
		coreStr = s[:dashIdx]
		preStr := s[dashIdx+1:]
		if preStr == "" || strings.ContainsAny(preStr, " \t\r\n") {
			return semver{}, false, false
		}
		hasPre = true
	}
	core, ok = parseStableSemver("v" + coreStr)
	if !ok {
		return semver{}, false, false
	}
	return core, hasPre, true
}

func isNewerStable(currentRaw string, latest semver) bool {
	if version.IsDev(currentRaw) {
		return true
	}
	cur, hasPre, ok := parseComparableSemver(currentRaw)
	if !ok {
		return false
	}
	cmp := compareSemver(cur, latest)
	if cmp != 0 {
		return cmp < 0
	}
	return hasPre
}
