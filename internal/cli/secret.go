package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const maxSecretFileBytes = 64 << 10

// EnvAdminToken is the environment variable carrying an Admin API Bearer token.
const EnvAdminToken = "RDP_BROKER_ADMIN_TOKEN"

type secretSource uint8

const (
	secretSourceNone secretSource = iota
	secretSourceEnv
	secretSourceFlag
	secretSourceFile
)

type secretSpec struct {
	FlagName     string
	FileFlagName string
	EnvVar       string
	FilePath     string
	FlagValue    string
	FlagExplicit bool
	TrimFileBoth bool
	TrimFlag     bool
	TrimEnvBoth  bool
	TrimEnvRight bool
	EmptyFlagErr string
	ReadFile     func(string) ([]byte, error)
}

func flagVisited(fs *flag.FlagSet, name string) bool {
	if fs == nil {
		return false
	}
	visited := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			visited = true
		}
	})
	return visited
}

func resolveSecret(spec secretSpec) ([]byte, secretSource, error) {
	if strings.TrimSpace(spec.FilePath) != "" {
		readFn := spec.ReadFile
		if readFn == nil {
			readFn = func(p string) ([]byte, error) {
				return securefile.ReadRegularFileNoFollow(p, maxSecretFileBytes)
			}
		}
		raw, err := readFn(spec.FilePath)
		if err != nil {
			return nil, secretSourceNone, fmt.Errorf("read -%s %q: %w", spec.FileFlagName, spec.FilePath, err)
		}
		var trimmed []byte
		if spec.TrimFileBoth {
			trimmed = bytes.TrimSpace(raw)
		} else {
			trimmed = bytes.TrimRightFunc(raw, unicode.IsSpace)
		}
		if len(trimmed) == 0 {
			return nil, secretSourceNone, fmt.Errorf("empty value in -%s %q", spec.FileFlagName, spec.FilePath)
		}
		return trimmed, secretSourceFile, nil
	}
	if spec.FlagExplicit {
		val := spec.FlagValue
		if spec.TrimFlag {
			val = strings.TrimSpace(val)
		}
		if val == "" && spec.EmptyFlagErr != "" {
			return nil, secretSourceNone, errors.New(spec.EmptyFlagErr)
		}
		return []byte(val), secretSourceFlag, nil
	}
	if env := os.Getenv(spec.EnvVar); env != "" {
		raw := []byte(env)
		if spec.TrimEnvBoth {
			raw = bytes.TrimSpace(raw)
		} else if spec.TrimEnvRight {
			raw = bytes.TrimRightFunc(raw, unicode.IsSpace)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return nil, secretSourceNone, fmt.Errorf("whitespace-only %s", spec.EnvVar)
		}
		return raw, secretSourceEnv, nil
	}
	return nil, secretSourceNone, nil
}

// ResolveAdminTokenFromFlagSet resolves an Admin API Bearer token using strict
// precedence: -admin-token-file > explicit -admin-token flag > RDP_BROKER_ADMIN_TOKEN.
// explicit reports whether the token was supplied via file, flag, or non-empty env.
func ResolveAdminTokenFromFlagSet(fs *flag.FlagSet, tokenFile, tokenFlag string) (token string, explicit bool, err error) {
	raw, src, err := resolveSecret(secretSpec{
		FlagName:     "admin-token",
		FileFlagName: "admin-token-file",
		EnvVar:       EnvAdminToken,
		FilePath:     strings.TrimSpace(tokenFile),
		FlagValue:    tokenFlag,
		FlagExplicit: flagVisited(fs, "admin-token"),
		TrimFileBoth: true,
		TrimFlag:     true,
		TrimEnvBoth:  true,
		EmptyFlagErr: "empty -admin-token value",
	})
	if err != nil {
		return "", false, err
	}
	return string(raw), src != secretSourceNone, nil
}

// SanitizeError redacts secrets from err using store (or a temporary redactor
// seeded with token when store is nil) and strips unsafe terminal control
// sequences before CLI stderr output.
func SanitizeError(store *obs.LogStore, token string, err error) string {
	if err == nil {
		return ""
	}
	if store != nil {
		return store.Redactor().SanitizeError(err)
	}
	if token != "" {
		var r obs.Redactor
		r.RegisterSecretString(token)
		return r.SanitizeError(err)
	}
	return (*obs.Redactor)(nil).SanitizeError(err)
}
