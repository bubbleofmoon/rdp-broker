//go:build !windows

package server

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func readExplicitCertPEM(path string, isKey bool, maxBytes int64) ([]byte, error) {
	// Deliberately permit symlinks (e.g. Let's Encrypt /etc/letsencrypt/live or /etc/xrdp/*.pem)
	// while opening non-blocking so FIFOs/devices fail fast without hanging.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENXIO) {
			return nil, fmt.Errorf("refuse to load %q: not a regular file", path)
		}
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("refuse to load %q: not a regular file (mode %#o)", path, st.Mode)
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("clear nonblock on %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refuse to load %q: not a regular file (mode %s)", path, info.Mode())
	}
	if isKey {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, fmt.Errorf("inspect ownership of key %q: unsupported stat type %T", path, info.Sys())
		}
		if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
			return nil, fmt.Errorf("refuse to load key %q: %w (owned by uid %d, expected root or current uid %d)", path, securefile.ErrInsecurePermissions, st.Uid, os.Geteuid())
		}
		const specialBits = os.ModeSetuid | os.ModeSetgid | os.ModeSticky
		mode := info.Mode()
		if mode&(0o007|0o020|specialBits) != 0 {
			return nil, fmt.Errorf("refuse to load key %q: %w (mode %#o must not be world-accessible, group-writable, or have special mode bits)", path, securefile.ErrInsecurePermissions, mode.Perm())
		}
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("refuse to load %q: %w (size %d exceeds %d bytes)", path, securefile.ErrFileTooLarge, info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("refuse to load %q: %w (exceeds %d bytes)", path, securefile.ErrFileTooLarge, maxBytes)
	}
	return data, nil
}

func isReadOnlyFSError(err error) bool {
	return errors.Is(err, syscall.EROFS)
}

func isReadOnlyParentDir(certFile, keyFile string) bool {
	for _, path := range []string{certFile, keyFile} {
		info, err := os.Lstat(securefile.RawParentDir(path))
		if err != nil || !info.IsDir() || info.Mode().Perm()&0o222 != 0 {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
			return false
		}
	}
	return true
}
