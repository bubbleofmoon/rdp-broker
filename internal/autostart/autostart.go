// Package autostart manages OS-native start-on-boot / login service
// registration for rdp-broker-client without embedding secrets in service
// definitions or process arguments.
//
//go:generate go test -run ^TestClientServiceTemplatesMatchAdapters$ -update-service-templates
package autostart

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

const (
	// ServiceLabel is the macOS launchd user agent label.
	ServiceLabel = "com.bubbleofmoon.rdp-broker-client"
	// LinuxUnitName is the Linux systemd --user service unit name.
	LinuxUnitName = "rdp-broker-client.service"
	// WindowsTaskName is the Windows Task Scheduler task name.
	WindowsTaskName = "rdp-broker-client"

	// DefaultSOCKSAddr is the default local SOCKS5 listen address registered for autostart.
	DefaultSOCKSAddr = "127.0.0.1:1080"
)

var (
	// ErrUnsupported indicates start-on-boot is not supported on this OS.
	ErrUnsupported = errors.New("start on boot is not supported on this platform")
	// ErrLinkRequired indicates no valid connection link file is available.
	ErrLinkRequired = errors.New("connection link file is required to enable start on boot")
	// ErrInsecureUnsupported indicates -insecure cannot be used with start-on-boot.
	ErrInsecureUnsupported = errors.New("start on boot requires a pinned connection link (-insecure is unsupported)")
	// ErrInvalidConfig indicates invalid paths, mode, or listener settings for autostart.
	ErrInvalidConfig = errors.New("invalid autostart configuration")
)

// Mode identifies the autostart action requested via -autostart or Manager.Apply.
type Mode string

const (
	ModeUnset    Mode = ""
	ModeOn       Mode = "on"
	ModeOff      Mode = "off"
	ModeStatus   Mode = "status"
	ModeStart    Mode = "start"
	ModeSaveLink Mode = "save-link"
)

// ParseMode validates and normalizes an autostart mode string ("on", "off",
// "status", "start", "save-link", or empty for ModeUnset).
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ModeUnset, nil
	case string(ModeOn):
		return ModeOn, nil
	case string(ModeOff):
		return ModeOff, nil
	case string(ModeStatus):
		return ModeStatus, nil
	case string(ModeStart):
		return ModeStart, nil
	case string(ModeSaveLink):
		return ModeSaveLink, nil
	default:
		return "", fmt.Errorf("%w: invalid -autostart %q (want on, off, status, start, or save-link)", ErrInvalidConfig, raw)
	}
}

// Config describes an autostart operation, listener settings, and link-file
// resolution policy.
type Config struct {
	PoolSize              int
	StreamIdle            transport.StreamIdle
	Mode                  Mode
	SOCKSAddr             string
	AllowNonLoopbackSOCKS bool
	Insecure              bool
	CanonicalLink         string
	LinkFilePath          string
	AllowSave             bool
}

// Validate checks Config fields for the requested Mode, enforcing the shared
// SOCKS5 loopback rule and connection-link syntax before touching OS backends
// or disk state.
func (c Config) Validate() error {
	if c.PoolSize < 0 || c.PoolSize > transport.MaxPoolSize {
		return fmt.Errorf("%w: invalid pool limit", ErrInvalidConfig)
	}
	if _, err := c.StreamIdle.Duration(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	switch c.Mode {
	case ModeOn, ModeOff, ModeStatus, ModeStart, ModeSaveLink:
	default:
		return fmt.Errorf("%w: invalid autostart mode %q", ErrInvalidConfig, c.Mode)
	}

	if strings.TrimSpace(c.LinkFilePath) != "" {
		if err := validateSafeArgPath(c.LinkFilePath, "link file path"); err != nil {
			return err
		}
	}
	if canonical := strings.TrimSpace(c.CanonicalLink); canonical != "" {
		if _, err := proto.ParseConnectionLink(canonical); err != nil {
			return fmt.Errorf("%w: invalid canonical connection link: %s", ErrInvalidConfig, redactLinkError(err, canonical))
		}
	}

	if c.Insecure && (c.Mode == ModeOn || c.Mode == ModeStart || c.Mode == ModeSaveLink) {
		return ErrInsecureUnsupported
	}
	if c.Mode == ModeSaveLink && strings.TrimSpace(c.CanonicalLink) == "" {
		return ErrLinkRequired
	}
	if c.Mode == ModeOn || c.Mode == ModeStart {
		if _, err := normalizeSOCKSAddr(c.SOCKSAddr, c.AllowNonLoopbackSOCKS); err != nil {
			return err
		}
	}
	return nil
}

// CommandResult captures the exit status and combined output of an OS tool call.
type CommandResult struct {
	Output   []byte
	ExitCode int
	Err      error
}

// CommandRunner abstracts external OS service CLI calls (launchctl, systemctl, schtasks).
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) CommandResult
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, name string, args ...string) CommandResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if runtime.GOOS == "darwin" && name == "launchctl" {
		name = "/bin/launchctl"
	}
	cmd := exec.CommandContext(ctx, name, args...)
	env := os.Environ()
	filtered := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(strings.ToUpper(kv), "RDP_BROKER_") {
			continue
		}
		filtered = append(filtered, kv)
	}
	cmd.Env = filtered
	out, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return CommandResult{
		Output:   out,
		ExitCode: exitCode,
		Err:      err,
	}
}

// Status describes the current OS start-on-boot registration state and link readiness.
type Status struct {
	Enabled       bool
	Supported     bool
	Backend       string
	ConfigPath    string
	LinkFile      string
	NeedsSaveLink bool
	SaveLinkPath  string
	BlockedReason string
}

// Options configures a Manager instance (all fields optional).
type Options struct {
	Runner        CommandRunner
	ExecPath      string
	HomeDir       string
	ConfigDir     string
	UID           string
	OS            string
	Getenv        func(string) string
	UserConfigDir func() (string, error)
	GetUID        func() int
}

// Manager inspects, enables, and disables OS start-on-boot registration.
type Manager struct {
	execPath string
	backend  backend
}

type hostEnv struct {
	getenv        func(string) string
	userHomeDir   func() (string, error)
	userConfigDir func() (string, error)
	getuid        func() int
}

func defaultHostEnv() hostEnv {
	return hostEnv{
		getenv:        os.Getenv,
		userHomeDir:   os.UserHomeDir,
		userConfigDir: os.UserConfigDir,
		getuid:        os.Getuid,
	}
}

func (e hostEnv) withDefaults() hostEnv {
	def := defaultHostEnv()
	if e.getenv == nil {
		e.getenv = def.getenv
	}
	if e.userHomeDir == nil {
		e.userHomeDir = def.userHomeDir
	}
	if e.userConfigDir == nil {
		e.userConfigDir = def.userConfigDir
	}
	if e.getuid == nil {
		e.getuid = def.getuid
	}
	return e
}

type adapterConfig struct {
	runner    CommandRunner
	homeDir   string
	configDir string
	uid       string
	env       hostEnv
}

func (c adapterConfig) getenv(key string) string {
	return c.env.getenv(key)
}

func (c adapterConfig) userConfigDir() (string, error) {
	return c.env.userConfigDir()
}

func (c adapterConfig) resolveHomeDir() (string, error) {
	if c.homeDir != "" {
		return filepath.Clean(c.homeDir), nil
	}
	home, err := c.env.userHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Clean(home), nil
}

func (c adapterConfig) resolveUID() string {
	if c.uid != "" {
		return c.uid
	}
	return strconv.Itoa(c.env.getuid())
}

// backend is the internal start-on-boot port implemented by OS-specific adapters.
type backend interface {
	supported() bool
	defaultLinkFilePath() (string, error)
	candidateLinkFilePaths() []string
	status(ctx context.Context) (Status, error)
	enable(ctx context.Context, cfg resolvedEnableConfig) (Status, error)
	start(ctx context.Context, st Status) error
	disable(ctx context.Context) (Status, error)
}

// New constructs a Manager with OS defaults applied for omitted options.
func New(opts Options) *Manager {
	runner := opts.Runner
	if runner == nil {
		runner = execCommandRunner{}
	}
	goos := strings.TrimSpace(opts.OS)
	if goos == "" {
		goos = runtime.GOOS
	}
	m := &Manager{
		execPath: strings.TrimSpace(opts.ExecPath),
	}
	cfg := adapterConfig{
		runner:    runner,
		homeDir:   strings.TrimSpace(opts.HomeDir),
		configDir: strings.TrimSpace(opts.ConfigDir),
		uid:       strings.TrimSpace(opts.UID),
		env: hostEnv{
			getenv:        opts.Getenv,
			userConfigDir: opts.UserConfigDir,
			getuid:        opts.GetUID,
		}.withDefaults(),
	}
	switch goos {
	case "linux":
		m.backend = newSystemdBackend(cfg)
	case "darwin":
		m.backend = &launchdBackend{cfg: cfg, resolveExecutable: m.resolveExecPath}
	case "windows":
		var sched taskScheduler
		if opts.Runner != nil {
			sched = newRunnerTaskScheduler(runner, "schtasks.exe")
		} else {
			sched = newPlatformTaskScheduler(runner)
		}
		m.backend = &schtasksBackend{cfg: cfg, resolveExecutable: m.resolveExecPath, scheduler: sched}
	default:
		m.backend = newUnsupportedBackend()
	}
	return m
}

func (m *Manager) resolveExecPath() (string, error) {
	exe := m.execPath
	if exe == "" {
		// ValidateExecutablePath resolves symlinks and checks both directory chains.
		// check:allow-raw-executable
		raw, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("resolve executable path: %w", err)
		}
		exe = raw
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return "", fmt.Errorf("resolve absolute executable path: %w", err)
	}
	if err := validateSafeArgPath(abs, "executable path"); err != nil {
		return "", err
	}
	resolved, err := securefile.ValidateExecutablePath(abs)
	if err != nil {
		return "", fmt.Errorf("%w: unsafe autostart executable %q: %w", ErrInvalidConfig, abs, err)
	}
	if err := validateSafeArgPath(resolved, "executable path"); err != nil {
		return "", err
	}
	return resolved, nil
}

func validateSafeArgPath(p, label string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("%w: empty %s", ErrInvalidConfig, label)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return fmt.Errorf("%w: %s contains invalid control characters", ErrInvalidConfig, label)
		}
	}
	return nil
}

func normalizeSOCKSAddr(raw string, allowNonLoopback bool) (string, error) {
	addr := strings.TrimSpace(raw)
	if strings.ContainsAny(addr, " \t\r\n\x00\"") {
		return "", fmt.Errorf("%w: invalid SOCKS address %q", ErrInvalidConfig, raw)
	}
	validated, err := client.ValidateSOCKSAddr(addr, allowNonLoopback)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	host, portStr, err := net.SplitHostPort(validated)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("%w: invalid SOCKS address %q", ErrInvalidConfig, validated)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%w: invalid SOCKS port in %q", ErrInvalidConfig, validated)
	}
	return validated, nil
}

// DefaultLinkFilePath returns the canonical per-user client.link path.
func (m *Manager) DefaultLinkFilePath() (string, error) {
	return m.backend.defaultLinkFilePath()
}

// FindExistingLinkFile returns the first existing readable client.link path
// whose contents parse as a valid rdpbroker:// connection link, or "".
func (m *Manager) FindExistingLinkFile() string {
	path, _, err := m.findExistingLink()
	if err != nil {
		return ""
	}
	return path
}

// SavedLink returns the validated, owner-only connection link. Unlike
// FindExistingLinkFile it preserves the difference between absence and
// a security or validation failure.
func (m *Manager) SavedLink() (proto.ConnectionLink, error) {
	_, link, err := m.findExistingLink()
	return link, err
}

func (m *Manager) findExistingLink() (string, proto.ConnectionLink, error) {
	for _, candidate := range m.backend.candidateLinkFilePaths() {
		abs, parsed, err := m.readAndValidateLinkFile(candidate)
		if err == nil {
			return abs, parsed, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		return "", proto.ConnectionLink{}, err
	}
	return "", proto.ConnectionLink{}, os.ErrNotExist
}

func redactLinkError(err error, rawLink string) string {
	if err == nil {
		return ""
	}
	var r obs.Redactor
	r.RegisterLink(rawLink, nil)
	var ue *url.Error
	if errors.As(err, &ue) && ue.URL != "" {
		r.RegisterLink(ue.URL, nil)
	}
	return r.SanitizeError(err)
}

func normalizeLinkFilePath(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if err := validateSafeArgPath(trimmed, "link file path"); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve link file path %q: %v", ErrInvalidConfig, trimmed, err)
	}
	abs = filepath.Clean(abs)
	if err := validateSafeArgPath(abs, "link file path"); err != nil {
		return "", err
	}
	return abs, nil
}

func singleLinkCandidate(fn func() (string, error)) []string {
	def, err := fn()
	if err != nil || def == "" {
		return nil
	}
	return []string{def}
}

// SaveLinkFile validates rawLink, writes it atomically to path (or
// DefaultLinkFilePath when path is empty) with 0600 / owner-only ACLs, and
// returns the resolved file path.
func (m *Manager) SaveLinkFile(path, rawLink string) (string, error) {
	trimmed := proto.TrimConnectionLink(rawLink)
	if int64(len(trimmed)+1) > proto.MaxLinkFileBytes {
		return "", fmt.Errorf("%w: connection link exceeds maximum size (%d bytes)", ErrInvalidConfig, proto.MaxLinkFileBytes)
	}
	if _, err := proto.ParseConnectionLink(trimmed); err != nil {
		return "", fmt.Errorf("%w: %s", ErrInvalidConfig, redactLinkError(err, trimmed))
	}
	target := strings.TrimSpace(path)
	if target == "" {
		def, err := m.DefaultLinkFilePath()
		if err != nil {
			return "", err
		}
		target = def
	}
	abs, err := normalizeLinkFilePath(target)
	if err != nil {
		return "", err
	}
	if err := securefile.WriteOwnerOnlyFile(abs, []byte(trimmed+"\n")); err != nil {
		return "", fmt.Errorf("write link file %q: %w", abs, err)
	}
	return abs, nil
}

func (m *Manager) readAndValidateLinkFile(path string) (string, proto.ConnectionLink, error) {
	rawPath := strings.TrimSpace(path)
	if rawPath == "" {
		return "", proto.ConnectionLink{}, ErrLinkRequired
	}
	abs, err := normalizeLinkFilePath(rawPath)
	if err != nil {
		return "", proto.ConnectionLink{}, err
	}
	data, err := securefile.ReadOwnerOnlyFile(abs, proto.MaxLinkFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", proto.ConnectionLink{}, fmt.Errorf("%w: read link file %q: %w", ErrLinkRequired, abs, err)
		}
		return "", proto.ConnectionLink{}, fmt.Errorf("read link file %q: %w", abs, err)
	}
	parsed, err := proto.ParseConnectionLink(string(data))
	if err != nil {
		return "", proto.ConnectionLink{}, fmt.Errorf("%w: invalid link in %q: %s", ErrInvalidConfig, abs, redactLinkError(err, string(data)))
	}
	return abs, parsed, nil
}

// Apply validates cfg and executes the requested autostart operation, owning
// link-file resolution and consent checks once.
func (m *Manager) Apply(ctx context.Context, cfg Config) (Status, error) {
	if err := cfg.Validate(); err != nil {
		return Status{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	switch cfg.Mode {
	case ModeStatus:
		return m.statusForConfig(ctx, cfg)
	case ModeSaveLink:
		return m.saveLinkForConfig(cfg)
	case ModeOn:
		return m.enableForConfig(ctx, cfg)
	case ModeStart:
		st, err := m.enableForConfig(ctx, cfg)
		if err != nil {
			return Status{}, err
		}
		if err := m.backend.start(ctx, st); err != nil {
			return Status{}, err
		}
		return st, nil
	default:
		return m.Disable(ctx)
	}
}

func (m *Manager) saveLinkForConfig(cfg Config) (Status, error) {
	if strings.TrimSpace(cfg.CanonicalLink) == "" {
		return Status{}, ErrLinkRequired
	}
	saved, err := m.SaveLinkFile(cfg.LinkFilePath, cfg.CanonicalLink)
	if err != nil {
		return Status{}, err
	}
	return Status{
		Supported:    m.backend.supported(),
		LinkFile:     saved,
		SaveLinkPath: saved,
	}, nil
}

// Status reports whether start-on-boot is currently registered/enabled on this host.
func (m *Manager) Status(ctx context.Context) (Status, error) {
	return m.Apply(ctx, Config{Mode: ModeStatus})
}

func blockedReasonForEnableConfig(cfg Config) string {
	if cfg.Insecure {
		return ErrInsecureUnsupported.Error()
	}
	if strings.TrimSpace(cfg.SOCKSAddr) != "" {
		if _, err := normalizeSOCKSAddr(cfg.SOCKSAddr, cfg.AllowNonLoopbackSOCKS); err != nil {
			return err.Error()
		}
	}
	return ""
}

func (m *Manager) statusForConfig(ctx context.Context, cfg Config) (Status, error) {
	st, err := m.backend.status(ctx)
	if err != nil {
		return Status{}, err
	}
	if !st.Supported {
		return st, nil
	}
	explicit := strings.TrimSpace(cfg.LinkFilePath)
	var (
		hasExisting  bool
		existingLink proto.ConnectionLink
		linkErr      error
	)
	if explicit != "" {
		var abs string
		abs, _, linkErr = m.readAndValidateLinkFile(explicit)
		if linkErr == nil {
			st.LinkFile = abs
		}
	} else {
		var existingPath string
		existingPath, existingLink, linkErr = m.findExistingLink()
		hasExisting = linkErr == nil
		if hasExisting {
			st.LinkFile = existingPath
		}
	}

	if st.Enabled {
		return st, nil
	}
	if reason := blockedReasonForEnableConfig(cfg); reason != "" {
		st.BlockedReason = obs.SanitizeTerminal(reason)
		return st, nil
	}
	if explicit != "" {
		if linkErr != nil {
			st.BlockedReason = obs.SanitizeTerminal(linkErr.Error())
		}
		return st, nil
	}
	if linkErr != nil && !errors.Is(linkErr, os.ErrNotExist) {
		st.BlockedReason = obs.SanitizeTerminal(linkErr.Error())
		return st, nil
	}
	if canonical := strings.TrimSpace(cfg.CanonicalLink); canonical != "" {
		memLink, err := proto.ParseConnectionLink(canonical)
		if err != nil {
			st.BlockedReason = redactLinkError(err, canonical)
			return st, nil
		}
		if hasExisting && existingLink.Equal(memLink) {
			return st, nil
		}
		defPath, derr := m.DefaultLinkFilePath()
		if derr != nil {
			st.BlockedReason = obs.SanitizeTerminal(derr.Error())
			return st, nil
		}
		st.NeedsSaveLink = true
		st.SaveLinkPath = defPath
		return st, nil
	}
	if hasExisting {
		return st, nil
	}
	defPath, _ := m.DefaultLinkFilePath()
	if defPath != "" {
		st.BlockedReason = obs.SanitizeTerminal(fmt.Sprintf("Save connection link to %s first (or run with -link-file)", defPath))
	} else {
		st.BlockedReason = ErrLinkRequired.Error()
	}
	return st, nil
}

// Enable registers and enables the non-forking client daemon to start on boot/login.
func (m *Manager) Enable(ctx context.Context, cfg Config) (Status, error) {
	if cfg.Mode == ModeUnset {
		cfg.Mode = ModeOn
	} else if cfg.Mode != ModeOn {
		return Status{}, fmt.Errorf("%w: Enable requires ModeOn, got %q", ErrInvalidConfig, cfg.Mode)
	}
	return m.Apply(ctx, cfg)
}

func (m *Manager) enableForConfig(ctx context.Context, cfg Config) (Status, error) {
	if !m.backend.supported() {
		return Status{Supported: false}, ErrUnsupported
	}
	exePath, err := m.resolveExecPath()
	if err != nil {
		return Status{}, err
	}
	socksAddr, err := normalizeSOCKSAddr(cfg.SOCKSAddr, cfg.AllowNonLoopbackSOCKS)
	if err != nil {
		return Status{}, err
	}
	// Do not replace a saved link until we know the registration is ours.
	if agent, ok := m.backend.(*launchdBackend); ok {
		if _, _, err := agent.readRegistration(); err != nil {
			return Status{}, err
		}
	}
	if agent, ok := m.backend.(*schtasksBackend); ok {
		if err := agent.checkOwnershipForEnable(ctx); err != nil {
			return Status{}, err
		}
	}
	linkFile, err := m.resolveEnableLinkFile(cfg)
	if err != nil {
		return Status{}, err
	}
	return m.backend.enable(ctx, resolvedEnableConfig{
		execPath:              exePath,
		linkFile:              linkFile,
		socksAddr:             socksAddr,
		poolSize:              cfg.PoolSize,
		streamIdle:            cfg.StreamIdle,
		allowNonLoopbackSOCKS: cfg.AllowNonLoopbackSOCKS,
	})
}

func (m *Manager) resolveEnableLinkFile(cfg Config) (string, error) {
	if explicit := strings.TrimSpace(cfg.LinkFilePath); explicit != "" {
		abs, _, err := m.readAndValidateLinkFile(explicit)
		return abs, err
	}
	if canonical := strings.TrimSpace(cfg.CanonicalLink); canonical != "" {
		memLink, err := proto.ParseConnectionLink(canonical)
		if err != nil {
			return "", fmt.Errorf("%w: %s", ErrInvalidConfig, redactLinkError(err, canonical))
		}
		existingPath, existingLink, findErr := m.findExistingLink()
		if findErr != nil && !errors.Is(findErr, os.ErrNotExist) {
			return "", findErr
		}
		if findErr == nil && existingLink.Equal(memLink) {
			return existingPath, nil
		}
		if !cfg.AllowSave {
			return "", ErrLinkRequired
		}
		return m.SaveLinkFile("", canonical)
	}
	existingPath, _, findErr := m.findExistingLink()
	if findErr == nil {
		return existingPath, nil
	}
	if !errors.Is(findErr, os.ErrNotExist) {
		return "", findErr
	}
	defPath, _ := m.DefaultLinkFilePath()
	if defPath != "" {
		return "", fmt.Errorf("%w: no connection link file found (pass -link-file or RDP_BROKER_LINK to save to %s)", ErrLinkRequired, defPath)
	}
	return "", ErrLinkRequired
}

// Disable disables and removes the OS start-on-boot registration.
func (m *Manager) Disable(ctx context.Context) (Status, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := m.backend.disable(ctx)
	if err != nil {
		return Status{}, err
	}
	if st.Supported {
		st.LinkFile = m.FindExistingLinkFile()
	}
	return st, nil
}

type resolvedEnableConfig struct {
	poolSize              int
	streamIdle            transport.StreamIdle
	execPath              string
	linkFile              string
	socksAddr             string
	allowNonLoopbackSOCKS bool
}

func (c resolvedEnableConfig) daemonArgs() []string {
	args := []string{
		"-daemon",
		"-link-file", c.linkFile,
		"-socks", c.socksAddr,
	}
	if c.allowNonLoopbackSOCKS {
		args = append(args, "-socks-allow-non-loopback")
	}
	if c.poolSize > 0 {
		args = append(args, "-pool", strconv.Itoa(c.poolSize))
	}
	if c.streamIdle != "" {
		args = append(args, "-stream-idle", c.streamIdle.String())
	}
	return args
}

func formatCmdErr(op string, res CommandResult) error {
	out := strings.TrimSpace(string(res.Output))
	if out != "" {
		return fmt.Errorf("%s failed (exit %d): %s", op, res.ExitCode, out)
	}
	if res.Err != nil {
		return fmt.Errorf("%s failed: %w", op, res.Err)
	}
	return fmt.Errorf("%s failed with exit code %d", op, res.ExitCode)
}

func xmlEscapeString(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}
