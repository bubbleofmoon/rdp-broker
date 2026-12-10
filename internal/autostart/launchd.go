package autostart

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const darwinBackendName = "launchd"

type launchdBackend struct {
	cfg adapterConfig
}

func newLaunchdBackend(cfg adapterConfig) *launchdBackend {
	return &launchdBackend{cfg: cfg}
}

func (*launchdBackend) supported() bool { return true }

func (b *launchdBackend) appConfigDir() (string, error) {
	if b.cfg.configDir != "" {
		return filepath.Join(filepath.Clean(b.cfg.configDir), "rdp-broker"), nil
	}
	home, err := b.cfg.resolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "rdp-broker"), nil
}

func (b *launchdBackend) defaultLinkFilePath() (string, error) {
	dir, err := b.appConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "client.link"), nil
}

func (b *launchdBackend) candidateLinkFilePaths() []string {
	var candidates []string
	if def, err := b.defaultLinkFilePath(); err == nil && def != "" {
		candidates = append(candidates, def)
	}
	if b.cfg.configDir == "" {
		if cfgDir, err := b.cfg.userConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
			alt := filepath.Join(filepath.Clean(cfgDir), "rdp-broker", "client.link")
			if len(candidates) == 0 || candidates[0] != alt {
				candidates = append(candidates, alt)
			}
		}
	}
	return candidates
}

func (b *launchdBackend) launchdPlistPath() (string, error) {
	home, err := b.cfg.resolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", ServiceLabel+".plist"), nil
}

func (b *launchdBackend) launchdLogDir() (string, error) {
	home, err := b.cfg.resolveHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Logs"), nil
}

func (b *launchdBackend) launchdDomainTarget() string {
	return fmt.Sprintf("gui/%s/%s", b.cfg.resolveUID(), ServiceLabel)
}

func (b *launchdBackend) status(ctx context.Context) (Status, error) {
	_ = ctx
	plistPath, err := b.launchdPlistPath()
	if err != nil {
		return Status{}, err
	}
	_, statErr := os.Stat(plistPath)
	enabled := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return Status{}, fmt.Errorf("inspect launchd plist %q: %w", plistPath, statErr)
	}
	return Status{
		Enabled:    enabled,
		Supported:  true,
		Backend:    darwinBackendName,
		ConfigPath: plistPath,
	}, nil
}

func (b *launchdBackend) enable(ctx context.Context, cfg resolvedEnableConfig) (Status, error) {
	plistPath, err := b.launchdPlistPath()
	if err != nil {
		return Status{}, err
	}
	logDir, err := b.launchdLogDir()
	if err != nil {
		return Status{}, err
	}
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return Status{}, fmt.Errorf("create launchd log dir %q: %w", logDir, err)
	}
	content, err := renderLaunchdPlist(cfg, logDir)
	if err != nil {
		return Status{}, err
	}
	if err := securefile.WriteOwnerOnlyFile(plistPath, []byte(content)); err != nil {
		return Status{}, fmt.Errorf("write launchd plist %q: %w", plistPath, err)
	}
	// Best-effort clear of any prior launchctl disable override; do not bootstrap
	// immediately so an active foreground TUI keeps its local SOCKS5 listener.
	_ = b.cfg.runner.Run(ctx, "launchctl", "enable", b.launchdDomainTarget())
	return Status{
		Enabled:    true,
		Supported:  true,
		Backend:    darwinBackendName,
		ConfigPath: plistPath,
		LinkFile:   cfg.linkFile,
	}, nil
}

func (b *launchdBackend) start(ctx context.Context, st Status) error {
	plistPath := strings.TrimSpace(st.ConfigPath)
	if plistPath == "" {
		var err error
		plistPath, err = b.launchdPlistPath()
		if err != nil {
			return err
		}
	}
	domain := fmt.Sprintf("gui/%s", b.cfg.resolveUID())
	_ = b.cfg.runner.Run(ctx, "launchctl", "bootout", b.launchdDomainTarget())
	if res := b.cfg.runner.Run(ctx, "launchctl", "bootstrap", domain, plistPath); res.Err != nil || res.ExitCode != 0 {
		return formatCmdErr("launchctl bootstrap", res)
	}
	return nil
}

func (b *launchdBackend) disable(ctx context.Context) (Status, error) {
	plistPath, err := b.launchdPlistPath()
	if err != nil {
		return Status{}, err
	}
	_ = b.cfg.runner.Run(ctx, "launchctl", "disable", b.launchdDomainTarget())
	if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Status{}, fmt.Errorf("remove launchd plist %q: %w", plistPath, err)
	}
	return Status{
		Enabled:    false,
		Supported:  true,
		Backend:    darwinBackendName,
		ConfigPath: plistPath,
	}, nil
}

func renderLaunchdPlist(cfg resolvedEnableConfig, logDir string) (string, error) {
	if err := validateSafeArgPath(logDir, "log directory"); err != nil {
		return "", err
	}
	args := append([]string{cfg.execPath}, cfg.daemonArgs()...)
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString(`<dict>` + "\n")
	b.WriteString("  <key>Label</key>\n")
	b.WriteString("  <string>" + ServiceLabel + "</string>\n")
	b.WriteString("  <key>ProgramArguments</key>\n")
	b.WriteString("  <array>\n")
	for _, arg := range args {
		esc, err := xmlEscapeString(arg)
		if err != nil {
			return "", err
		}
		b.WriteString("    <string>" + esc + "</string>\n")
	}
	b.WriteString("  </array>\n")
	b.WriteString("  <key>RunAtLoad</key>\n")
	b.WriteString("  <true/>\n")
	b.WriteString("  <key>KeepAlive</key>\n")
	b.WriteString("  <dict>\n")
	b.WriteString("    <key>SuccessfulExit</key>\n")
	b.WriteString("    <false/>\n")
	b.WriteString("  </dict>\n")
	// Restrict launchd-created stdout/stderr log files (and process default umask) to owner-only 0077 (decimal 63).
	b.WriteString("  <key>Umask</key>\n")
	b.WriteString("  <integer>63</integer>\n")

	outEsc, err := xmlEscapeString(joinLaunchdLogPath(logDir, "rdp-broker-client.out.log"))
	if err != nil {
		return "", err
	}
	errEsc, err := xmlEscapeString(joinLaunchdLogPath(logDir, "rdp-broker-client.err.log"))
	if err != nil {
		return "", err
	}
	b.WriteString("  <key>StandardOutPath</key>\n")
	b.WriteString("  <string>" + outEsc + "</string>\n")
	b.WriteString("  <key>StandardErrorPath</key>\n")
	b.WriteString("  <string>" + errEsc + "</string>\n")
	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return b.String(), nil
}

func joinLaunchdLogPath(logDir, name string) string {
	if strings.HasPrefix(logDir, "/") {
		return path.Join(logDir, name)
	}
	return filepath.Join(logDir, name)
}
