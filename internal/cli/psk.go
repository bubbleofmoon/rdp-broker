package cli

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"unicode"
)

// DefaultDevPSK is the insecure development pre-shared key used when no
// -psk-file, -psk flag, or RDP_BROKER_PSK environment variable is configured.
const DefaultDevPSK = "change-this-super-secret-key"

// ResolvePSKFromFlagSet inspects fs to determine whether -psk was explicitly
// set to a non-default value and resolves the PSK via ResolvePSK.
func ResolvePSKFromFlagSet(fs *flag.FlagSet, pskFile, pskFlag string) ([]byte, error) {
	pskExplicit := false
	if fs != nil {
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "psk" && pskFlag != DefaultDevPSK {
				pskExplicit = true
			}
		})
	}
	return ResolvePSK(pskFile, pskFlag, pskExplicit)
}

// ResolvePSK selects the pre-shared key using precedence:
// pskFile > explicit -psk flag (pskExplicit) > RDP_BROKER_PSK env var > DefaultDevPSK.
// When pskFile is non-empty, it must be readable and non-empty after trimming
// trailing whitespace and newlines.
func ResolvePSK(pskFile, pskFlag string, pskExplicit bool) ([]byte, error) {
	if pskFile != "" {
		raw, err := os.ReadFile(pskFile)
		if err != nil {
			return nil, fmt.Errorf("read -psk-file %q: %w", pskFile, err)
		}
		trimmed := bytes.TrimRightFunc(raw, unicode.IsSpace)
		if len(trimmed) == 0 {
			return nil, fmt.Errorf("empty PSK in -psk-file %q", pskFile)
		}
		return trimmed, nil
	}
	if pskExplicit {
		return []byte(pskFlag), nil
	}
	if env := os.Getenv("RDP_BROKER_PSK"); env != "" {
		return []byte(env), nil
	}
	return []byte(DefaultDevPSK), nil
}
