package updateapi

import (
	"strconv"
	"strings"
)

// ParseStableSemver parses a strict stable release tag (major.minor.patch,
// optionally prefixed with a single 'v') and rejects prerelease or build
// metadata.
func ParseStableSemver(raw string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" || strings.ContainsAny(s, "-+") {
		return 0, 0, 0, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	var nums [3]int
	for i, p := range parts {
		if p == "" {
			return 0, 0, 0, false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return 0, 0, 0, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], true
}

// StableUpgrade requires two known release versions. Unlike an online
// update check, a local service repair must not guess for development builds.
func StableUpgrade(from, to string) bool {
	fromMaj, fromMin, fromPatch, fromOK := ParseStableSemver(from)
	toMaj, toMin, toPatch, toOK := ParseStableSemver(to)
	if !fromOK || !toOK {
		return false
	}
	if fromMaj != toMaj {
		return fromMaj < toMaj
	}
	if fromMin != toMin {
		return fromMin < toMin
	}
	return fromPatch < toPatch
}
