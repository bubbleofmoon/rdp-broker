package cli

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"unicode"
)

// EnvLink is the environment variable carrying a one-line rdpbroker:// share link.
const EnvLink = "RDP_BROKER_LINK"

// LinkSource identifies where a resolved connection link originated.
type LinkSource uint8

const (
	LinkSourceNone LinkSource = iota
	LinkSourceEnv
	LinkSourceFlag
	LinkSourceFile
)

// ResolveLinkFromFlagSet inspects fs for -link and resolves a single-line
// connection link with precedence: -link-file > explicit -link > RDP_BROKER_LINK.
func ResolveLinkFromFlagSet(fs *flag.FlagSet, linkFile, linkFlag string) (string, LinkSource, error) {
	linkExplicit := false
	if fs != nil {
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "link" {
				linkExplicit = true
			}
		})
	}
	return ResolveLink(linkFile, linkFlag, linkExplicit)
}

// ResolveLink resolves a connection link string with precedence:
// linkFile > explicit linkFlag > RDP_BROKER_LINK.
func ResolveLink(linkFile, linkFlag string, linkExplicit bool) (string, LinkSource, error) {
	if linkFile != "" {
		raw, err := os.ReadFile(linkFile)
		if err != nil {
			return "", LinkSourceNone, fmt.Errorf("read -link-file %q: %w", linkFile, err)
		}
		trimmed := string(bytes.TrimSpace(raw))
		if trimmed == "" {
			return "", LinkSourceNone, fmt.Errorf("empty connection link in -link-file %q", linkFile)
		}
		return trimmed, LinkSourceFile, nil
	}
	if linkExplicit {
		trimmed := string(bytes.TrimSpace([]byte(linkFlag)))
		if trimmed == "" {
			return "", LinkSourceNone, fmt.Errorf("empty -link value")
		}
		return trimmed, LinkSourceFlag, nil
	}
	if env := os.Getenv(EnvLink); env != "" {
		trimmed := string(bytes.TrimRightFunc([]byte(env), unicode.IsSpace))
		if trimmed != "" {
			return trimmed, LinkSourceEnv, nil
		}
	}
	return "", LinkSourceNone, nil
}
