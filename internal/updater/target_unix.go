//go:build !windows

package updater

import (
	"fmt"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func validateInstalledTarget(targetPath string) error {
	return securefile.ValidateSafeTargetFile(targetPath)
}

func ensureStagedOwnerOnly(path string) error {
	if err := chmodRegularFileNoFollow(path, 0o700); err != nil {
		return fmt.Errorf("chmod staged binary: %w", err)
	}
	return nil
}

func makeStagedExecutableForSwap(path, _ string) error {
	if err := chmodRegularFileNoFollow(path, 0o755); err != nil {
		return fmt.Errorf("chmod staged binary for swap: %w", err)
	}
	return nil
}

func chmodRegularFileNoFollow(path string, mode uint32) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("refuse chmod on non-regular file %q (mode %#o)", path, st.Mode)
	}
	return syscall.Fchmod(fd, mode)
}
