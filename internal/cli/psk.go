package cli

import (
	"errors"
	"flag"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// EnvPSK is the environment variable carrying the tunnel pre-shared key.
const EnvPSK = "RDP_BROKER_PSK"

// ErrMissingPSK is returned when no PSK is supplied via -psk-file, -psk, or RDP_BROKER_PSK.
var ErrMissingPSK = errors.New("missing PSK: set -psk, -psk-file, or RDP_BROKER_PSK")

// ResolvePSKFromFlagSet inspects fs to determine whether -psk was explicitly
// set and resolves the PSK via ResolvePSK.
func ResolvePSKFromFlagSet(fs *flag.FlagSet, pskFile, pskFlag string) ([]byte, error) {
	return ResolvePSK(pskFile, pskFlag, flagVisited(fs, "psk"))
}

// ResolveServerPSKFromFlagSet resolves the server tunnel PSK, permitting
// owner-only files or root-owned 0640 service-group secret files on POSIX.
func ResolveServerPSKFromFlagSet(fs *flag.FlagSet, pskFile, pskFlag string) ([]byte, error) {
	return resolvePSKWithReader(pskFile, pskFlag, flagVisited(fs, "psk"), func(p string) ([]byte, error) {
		return securefile.ReadOwnerOrRootGroupReadFile(p, maxSecretFileBytes)
	})
}

// ResolvePSK selects the pre-shared key using strict precedence:
// pskFile > explicit -psk flag (pskExplicit) > RDP_BROKER_PSK env var.
// Fails closed with ErrMissingPSK when none of them supplies a non-empty key.
func ResolvePSK(pskFile, pskFlag string, pskExplicit bool) ([]byte, error) {
	return resolvePSKWithReader(pskFile, pskFlag, pskExplicit, nil)
}

func resolvePSKWithReader(pskFile, pskFlag string, pskExplicit bool, readFn func(string) ([]byte, error)) ([]byte, error) {
	raw, src, err := resolveSecret(secretSpec{
		FlagName:     "psk",
		FileFlagName: "psk-file",
		EnvVar:       EnvPSK,
		FilePath:     pskFile,
		FlagValue:    pskFlag,
		FlagExplicit: pskExplicit,
		EmptyFlagErr: "empty -psk value",
		ReadFile:     readFn,
	})
	if err != nil {
		return nil, err
	}
	if src == secretSourceNone {
		return nil, ErrMissingPSK
	}
	return raw, nil
}
