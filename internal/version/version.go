// Package version holds build-time version metadata injected via -ldflags.
package version

import (
	"fmt"
	"strings"
)

// Build-time metadata populated via -ldflags -X.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// IsDev reports whether v represents an unversioned development build ("", "dev").
func IsDev(v string) bool {
	s := strings.TrimSpace(v)
	return s == "" || strings.EqualFold(s, "dev")
}

func coalesce(val, fallback string) string {
	if s := strings.TrimSpace(val); s != "" {
		return s
	}
	return fallback
}

// Format returns a single-line human-readable build banner containing the
// version, commit, and build date, prefixed by binaryName when non-empty.
func Format(binaryName string) string {
	ver := coalesce(Version, "dev")
	commit := coalesce(Commit, "unknown")
	built := coalesce(BuildDate, "unknown")
	summary := fmt.Sprintf("%s (commit %s, built %s)", ver, commit, built)
	if name := strings.TrimSpace(binaryName); name != "" {
		return name + " " + summary
	}
	return summary
}

func isASCIIAllowed(s, extra string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlnum && strings.IndexByte(extra, b) < 0 {
			return false
		}
	}
	return true
}

// Parse strictly parses a single-line canonical Format output:
// "<binaryName> <version> (commit <commit>, built <date>)".
func Parse(output, expectedBinary string) (ver, commit, buildDate string, ok bool) {
	trimmed := output
	if strings.HasSuffix(trimmed, "\r\n") {
		trimmed = strings.TrimSuffix(trimmed, "\r\n")
	} else {
		trimmed = strings.TrimSuffix(trimmed, "\n")
	}
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return "", "", "", false
	}
	rest := trimmed
	if name := strings.TrimSpace(expectedBinary); name != "" {
		prefix := name + " "
		if !strings.HasPrefix(rest, prefix) {
			return "", "", "", false
		}
		rest = rest[len(prefix):]
	}
	const commitMarker = " (commit "
	idx := strings.Index(rest, commitMarker)
	if idx <= 0 || !strings.HasSuffix(rest, ")") {
		return "", "", "", false
	}
	ver = rest[:idx]
	if !isASCIIAllowed(ver, "._+-") {
		return "", "", "", false
	}
	meta := rest[idx+len(commitMarker) : len(rest)-1]
	const builtMarker = ", built "
	bIdx := strings.Index(meta, builtMarker)
	if bIdx <= 0 {
		return "", "", "", false
	}
	commit = meta[:bIdx]
	buildDate = meta[bIdx+len(builtMarker):]
	if !isASCIIAllowed(commit, "._-") || !isASCIIAllowed(buildDate, ":._+-") {
		return "", "", "", false
	}
	return ver, commit, buildDate, true
}
