package autostart

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const linuxBackendName = "systemd --user"

type systemdBackend struct {
	cfg adapterConfig
}

func newSystemdBackend(cfg adapterConfig) *systemdBackend {
	return &systemdBackend{cfg: cfg}
}

func (*systemdBackend) supported() bool { return true }

func (b *systemdBackend) unixConfigBase() (string, error) {
	if b.cfg.configDir != "" {
		return filepath.Clean(b.cfg.configDir), nil
	}
	if xdg := strings.TrimSpace(b.cfg.getenv("XDG_CONFIG_HOME")); xdg != "" && (filepath.IsAbs(xdg) || strings.HasPrefix(xdg, "/")) {
		return filepath.Clean(xdg), nil
	}
	home, err := b.cfg.resolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config"), nil
}

func (b *systemdBackend) defaultLinkFilePath() (string, error) {
	base, err := b.unixConfigBase()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "rdp-broker", "client.link"), nil
}

func (b *systemdBackend) candidateLinkFilePaths() []string {
	return singleLinkCandidate(b.defaultLinkFilePath)
}

func (b *systemdBackend) systemdUserDir() (string, error) {
	base, err := b.unixConfigBase()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "systemd", "user"), nil
}

func (b *systemdBackend) systemdUnitPath() (string, error) {
	dir, err := b.systemdUserDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, LinuxUnitName), nil
}

func (b *systemdBackend) systemdWantsPath() (string, error) {
	dir, err := b.systemdUserDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "default.target.wants", LinuxUnitName), nil
}

func (b *systemdBackend) status(ctx context.Context) (Status, error) {
	unitPath, err := b.systemdUnitPath()
	if err != nil {
		return Status{}, err
	}
	unitExists, unitErr := securefile.RegularFileExistsNoFollow(unitPath)
	if unitErr != nil {
		return Status{}, fmt.Errorf("inspect systemd unit %q: %w", unitPath, unitErr)
	}
	enabled := false
	if unitExists {
		res := b.cfg.runner.Run(ctx, "systemctl", "--user", "is-enabled", LinuxUnitName)
		if ctx.Err() != nil {
			return Status{}, ctx.Err()
		}
		switch {
		case res.Err == nil && res.ExitCode == 0:
			enabled = true
		case errors.Is(res.Err, exec.ErrNotFound):
			wantsPath, werr := b.systemdWantsPath()
			if werr == nil {
				_, lerr := os.Lstat(wantsPath)
				enabled = lerr == nil
			}
		}
	}
	return Status{
		Enabled:    enabled,
		Supported:  true,
		Backend:    linuxBackendName,
		ConfigPath: unitPath,
	}, nil
}

func (b *systemdBackend) enable(ctx context.Context, cfg resolvedEnableConfig) (Status, error) {
	unitPath, err := b.systemdUnitPath()
	if err != nil {
		return Status{}, err
	}
	content := renderSystemdUnit(cfg)
	if err := securefile.WriteOwnerOnlyFile(unitPath, []byte(content)); err != nil {
		return Status{}, fmt.Errorf("write systemd unit %q: %w", unitPath, err)
	}
	if res := b.cfg.runner.Run(ctx, "systemctl", "--user", "daemon-reload"); res.Err != nil || res.ExitCode != 0 {
		return Status{}, formatCmdErr("systemctl --user daemon-reload", res)
	}
	if res := b.cfg.runner.Run(ctx, "systemctl", "--user", "enable", LinuxUnitName); res.Err != nil || res.ExitCode != 0 {
		return Status{}, formatCmdErr("systemctl --user enable", res)
	}
	return Status{
		Enabled:    true,
		Supported:  true,
		Backend:    linuxBackendName,
		ConfigPath: unitPath,
		LinkFile:   cfg.linkFile,
	}, nil
}

func (b *systemdBackend) start(ctx context.Context, _ Status) error {
	if res := b.cfg.runner.Run(ctx, "systemctl", "--user", "restart", LinuxUnitName); res.Err != nil || res.ExitCode != 0 {
		return formatCmdErr("systemctl --user restart", res)
	}
	return nil
}

func (b *systemdBackend) disable(ctx context.Context) (Status, error) {
	unitPath, err := b.systemdUnitPath()
	if err != nil {
		return Status{}, err
	}
	_ = b.cfg.runner.Run(ctx, "systemctl", "--user", "disable", LinuxUnitName)
	if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Status{}, fmt.Errorf("remove systemd unit %q: %w", unitPath, err)
	}
	_ = b.cfg.runner.Run(ctx, "systemctl", "--user", "daemon-reload")
	return Status{
		Enabled:    false,
		Supported:  true,
		Backend:    linuxBackendName,
		ConfigPath: unitPath,
	}, nil
}

func systemdQuote(arg string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(arg); i++ {
		ch := arg[i]
		switch ch {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(ch)
		case '%':
			b.WriteString("%%")
		case '$':
			b.WriteString("$$")
		default:
			b.WriteByte(ch)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func renderSystemdUnit(cfg resolvedEnableConfig) string {
	startParts := append([]string{systemdQuote(cfg.execPath)}, func() []string {
		raw := cfg.daemonArgs()
		out := make([]string, len(raw))
		for i, a := range raw {
			out[i] = systemdQuote(a)
		}
		return out
	}()...)
	stopLine := systemdQuote(cfg.execPath) + " " + systemdQuote("-stop")

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=rdp-broker client background daemon\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("ExecStart=" + strings.Join(startParts, " ") + "\n")
	b.WriteString("ExecStop=" + stopLine + "\n")
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5s\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String()
}
