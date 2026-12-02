package updater

import (
	"fmt"
	"strconv"
	"strings"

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
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" || strings.ContainsAny(s, "-+") {
		return semver{}, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	var nums [3]int
	for i, p := range parts {
		if p == "" {
			return semver{}, false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return semver{}, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return semver{}, false
		}
		nums[i] = n
	}
	return semver{major: nums[0], minor: nums[1], patch: nums[2]}, true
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

func isNewerStable(currentRaw string, latest semver) bool {
	if version.IsDev(currentRaw) {
		return true
	}
	cur, ok := parseStableSemver(currentRaw)
	if !ok {
		return true
	}
	return compareSemver(cur, latest) < 0
}
