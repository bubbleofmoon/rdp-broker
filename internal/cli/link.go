package cli

import (
	"errors"
	"flag"
	"fmt"

	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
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
	return ResolveLink(linkFile, linkFlag, flagVisited(fs, "link"))
}

// ResolveLink resolves a connection link string with precedence:
// linkFile > explicit linkFlag > RDP_BROKER_LINK.
func ResolveLink(linkFile, linkFlag string, linkExplicit bool) (string, LinkSource, error) {
	raw, src, err := resolveSecret(secretSpec{
		FlagName:     "link",
		FileFlagName: "link-file",
		EnvVar:       EnvLink,
		FilePath:     linkFile,
		FlagValue:    linkFlag,
		FlagExplicit: linkExplicit,
		TrimFileBoth: true,
		TrimFlag:     true,
		TrimEnvRight: true,
		EmptyFlagErr: "empty -link value",
		ReadFile: func(path string) ([]byte, error) {
			return securefile.ReadOwnerOnlyFile(path, proto.MaxLinkFileBytes)
		},
	})
	if err != nil {
		return "", LinkSourceNone, err
	}
	stripped := proto.TrimConnectionLink(string(raw))
	if src != secretSourceNone && stripped == "" {
		switch src {
		case secretSourceFlag:
			return "", LinkSourceNone, errors.New("empty -link value")
		case secretSourceEnv:
			return "", LinkSourceNone, errors.New("whitespace-only RDP_BROKER_LINK")
		case secretSourceFile:
			return "", LinkSourceNone, fmt.Errorf("empty value in -link-file %q", linkFile)
		}
	}
	switch src {
	case secretSourceFile:
		return stripped, LinkSourceFile, nil
	case secretSourceFlag:
		return stripped, LinkSourceFlag, nil
	case secretSourceEnv:
		return stripped, LinkSourceEnv, nil
	default:
		return "", LinkSourceNone, nil
	}
}
