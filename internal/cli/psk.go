package cli

import (
	"errors"
	"flag"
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

// ResolvePSK selects the pre-shared key using strict precedence:
// pskFile > explicit -psk flag (pskExplicit) > RDP_BROKER_PSK env var.
// Fails closed with ErrMissingPSK when none of them supplies a non-empty key.
func ResolvePSK(pskFile, pskFlag string, pskExplicit bool) ([]byte, error) {
	raw, src, err := resolveSecret(secretSpec{
		FlagName:     "psk",
		FileFlagName: "psk-file",
		EnvVar:       EnvPSK,
		FilePath:     pskFile,
		FlagValue:    pskFlag,
		FlagExplicit: pskExplicit,
		EmptyFlagErr: "empty -psk value",
	})
	if err != nil {
		return nil, err
	}
	if src == secretSourceNone {
		return nil, ErrMissingPSK
	}
	return raw, nil
}
