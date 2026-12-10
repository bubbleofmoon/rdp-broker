package cli

import (
	"fmt"
	"sort"
)

// RequireOnlyFlags verifies that every flag present in visited is included in
// allowed. When a disallowed flag is found (in deterministic alphabetical order),
// it returns an error formatted as "-<flag> cannot be combined with <modeDesc>".
func RequireOnlyFlags(visited map[string]bool, modeDesc string, allowed ...string) error {
	if len(visited) == 0 {
		return nil
	}
	allowSet := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		allowSet[name] = struct{}{}
	}
	var disallowed []string
	for name, set := range visited {
		if !set {
			continue
		}
		if _, ok := allowSet[name]; !ok {
			disallowed = append(disallowed, name)
		}
	}
	if len(disallowed) == 0 {
		return nil
	}
	sort.Strings(disallowed)
	return fmt.Errorf("-%s cannot be combined with %s", disallowed[0], modeDesc)
}

// RejectFlags returns an error formatted with errFmt for the first flag in
// forbidden that is set in visited.
func RejectFlags(visited map[string]bool, errFmt string, forbidden ...string) error {
	for _, name := range forbidden {
		if visited[name] {
			return fmt.Errorf(errFmt, name)
		}
	}
	return nil
}
