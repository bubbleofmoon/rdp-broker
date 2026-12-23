package autostart

import (
	"bytes"
	"context"
	"encoding/xml"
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
	cfg               adapterConfig
	resolveExecutable func() (string, error)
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

// Only an unmodified registration generated for this exact executable is
// eligible for replacement, shutdown or removal. A matching label alone
// does not prove ownership. Re-rendering also rejects duplicate plist keys.
func (b *launchdBackend) readRegistration() (string, []byte, error) {
	file, err := b.launchdPlistPath()
	if err != nil {
		return "", nil, err
	}
	raw, err := securefile.ReadOwnerOnlyFile(file, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return file, nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("inspect launchd plist: %w", err)
	}
	exe, err := b.resolveExecutable()
	if err != nil {
		return "", nil, err
	}
	logDir, err := b.launchdLogDir()
	if err != nil {
		return "", nil, err
	}
	var job struct {
		Args []string `xml:"dict>array>string"`
	}
	foreign := fmt.Errorf("%w: the login agent belongs to a different installation or was modified", ErrInvalidConfig)
	if xml.Unmarshal(raw, &job) != nil || len(job.Args) < 6 || job.Args[0] != exe ||
		job.Args[1] != "-daemon" || job.Args[2] != "-link-file" || job.Args[4] != "-socks" {
		return "", nil, foreign
	}
	expected, err := launchdPlist(job.Args, logDir)
	if err != nil || !bytes.Equal(raw, []byte(expected)) {
		return "", nil, foreign
	}
	return file, raw, nil
}

func (b *launchdBackend) status(ctx context.Context) (Status, error) {
	file, saved, err := b.readRegistration()
	if err != nil {
		return Status{}, err
	}
	st := Status{Supported: true, Backend: darwinBackendName, ConfigPath: file}
	if saved == nil {
		return st, nil
	}
	res := b.cfg.runner.Run(ctx, "launchctl", "print-disabled", "gui/"+b.cfg.resolveUID())
	if res.Err != nil || res.ExitCode != 0 {
		return Status{}, formatCmdErr("launchctl print-disabled", res)
	}
	// launchd has used both disabled/enabled and boolean overrides. The
	// default for an installed plist without a Disabled key is enabled.
	st.Enabled = true
	for line := range strings.SplitSeq(string(res.Output), "\n") {
		label, state, ok := strings.Cut(line, "=>")
		if !ok || strings.Trim(strings.TrimSpace(label), `"`) != ServiceLabel {
			continue
		}
		switch strings.TrimSpace(state) {
		case "true", "disabled":
			st.Enabled = false
		case "false", "enabled":
		default:
			return Status{}, errors.New("unknown launchd login agent state")
		}
	}
	return st, nil
}

func (b *launchdBackend) enable(ctx context.Context, cfg resolvedEnableConfig) (Status, error) {
	plistPath, prior, err := b.readRegistration()
	if err != nil {
		return Status{}, err
	}
	logDir, err := b.launchdLogDir()
	if err != nil {
		return Status{}, err
	}
	if _, err := securefile.EnsurePrivateDir(logDir); err != nil {
		return Status{}, fmt.Errorf("create launchd log dir %q: %w", logDir, err)
	}
	for _, name := range []string{agentOutput, agentErrors} {
		if err := securefile.ValidateSafeTargetFile(joinLaunchdLogPath(logDir, name)); err != nil {
			return Status{}, fmt.Errorf("unsafe launchd log destination: %w", err)
		}
	}
	content, err := renderLaunchdPlist(cfg, logDir)
	if err != nil {
		return Status{}, err
	}
	if err := securefile.WriteOwnerOnlyFile(plistPath, []byte(content)); err != nil {
		return Status{}, fmt.Errorf("write launchd plist %q: %w", plistPath, err)
	}
	// Registration alone must not compete with a foreground listener.
	if res := b.cfg.runner.Run(ctx, "launchctl", "enable", b.launchdDomainTarget()); res.Err != nil || res.ExitCode != 0 {
		var rollback error
		if prior == nil {
			rollback = os.Remove(plistPath)
		} else {
			rollback = securefile.WriteOwnerOnlyFile(plistPath, prior)
		}
		return Status{}, errors.Join(formatCmdErr("launchctl enable", res), rollback)
	}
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
	if err := b.bootout(ctx, plistPath); err != nil {
		return err
	}
	if res := b.cfg.runner.Run(ctx, "launchctl", "bootstrap", domain, plistPath); res.Err != nil || res.ExitCode != 0 {
		return formatCmdErr("launchctl bootstrap", res)
	}
	return nil
}

// RemoveLoginAgent unloads only the current Mac installation. Disabling
// future startup from the TUI is separate and leaves a live client alone.
func (m *Manager) RemoveLoginAgent(ctx context.Context) error {
	b, ok := m.backend.(*launchdBackend)
	if !ok {
		return ErrUnsupported
	}
	plist, data, err := b.readRegistration()
	if err != nil || data == nil {
		return err
	}
	if err := b.bootout(ctx, plist); err != nil {
		return err
	}
	_, err = b.disable(ctx)
	return err
}

type loadedAgent struct {
	path, program, pid string
}

func (b *launchdBackend) loaded(ctx context.Context) (*loadedAgent, error) {
	target := b.launchdDomainTarget()
	res := b.cfg.runner.Run(ctx, "launchctl", "print", target)
	// ESRCH and launchd's service-not-found code both mean that no job
	// is loaded. Other failures must not be mistaken for a stopped job.
	if res.ExitCode == 113 || res.ExitCode == 3 {
		return nil, nil
	}
	if res.Err != nil || res.ExitCode != 0 {
		return nil, errors.New("could not inspect the loaded login agent")
	}
	// A user may have loaded a different job with the same label, or
	// replaced a plist on disk. Do not stop the job on the label alone.
	var job loadedAgent
	for line := range strings.SplitSeq(string(res.Output), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok {
			continue
		}
		switch key {
		case "program":
			if job.program == "" {
				job.program = value
			}
		case "path":
			if job.path == "" {
				job.path = value
			}
		case "pid":
			if job.pid == "" {
				job.pid = value
			}
		}
	}
	return &job, nil
}

func (b *launchdBackend) bootout(ctx context.Context, file string) error {
	job, err := b.loaded(ctx)
	if err != nil || job == nil {
		return err
	}
	exe, err := b.resolveExecutable()
	if err != nil {
		return err
	}
	if job.program != exe || job.path != file {
		return fmt.Errorf("%w: loaded login agent does not match this installation", ErrInvalidConfig)
	}
	if res := b.cfg.runner.Run(ctx, "launchctl", "bootout", b.launchdDomainTarget()); res.Err != nil || res.ExitCode != 0 {
		return formatCmdErr("launchctl bootout", res)
	}
	return nil
}

func (b *launchdBackend) disable(ctx context.Context) (Status, error) {
	plistPath, saved, err := b.readRegistration()
	if err != nil {
		return Status{}, err
	}
	if saved == nil {
		return Status{Supported: true, Backend: darwinBackendName, ConfigPath: plistPath}, nil
	}
	if res := b.cfg.runner.Run(ctx, "launchctl", "disable", b.launchdDomainTarget()); res.Err != nil || res.ExitCode != 0 {
		return Status{}, formatCmdErr("launchctl disable", res)
	}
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
	return launchdPlist(append([]string{cfg.execPath}, cfg.daemonArgs()...), logDir)
}

func launchdPlist(args []string, logDir string) (string, error) {
	if err := validateSafeArgPath(logDir, "log directory"); err != nil {
		return "", err
	}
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

	outEsc, err := xmlEscapeString(joinLaunchdLogPath(logDir, agentOutput))
	if err != nil {
		return "", err
	}
	errEsc, err := xmlEscapeString(joinLaunchdLogPath(logDir, agentErrors))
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

const (
	agentOutput = "rdp-broker-client.out.log"
	agentErrors = "rdp-broker-client.err.log"
)

func joinLaunchdLogPath(logDir, name string) string {
	if strings.HasPrefix(logDir, "/") {
		return path.Join(logDir, name)
	}
	return filepath.Join(logDir, name)
}
