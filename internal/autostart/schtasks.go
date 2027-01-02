package autostart

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const windowsBackendName = "Task Scheduler"

type schtasksBackend struct {
	cfg               adapterConfig
	resolveExecutable func() (string, error)
	scheduler         taskScheduler
	taskNameOverride  string
}

func (b *schtasksBackend) taskName() string {
	if b.taskNameOverride != "" {
		return b.taskNameOverride
	}
	return WindowsTaskName
}

func (b *schtasksBackend) taskPath() string {
	return `\` + b.taskName()
}

func (b *schtasksBackend) execPath() (string, error) {
	if b.resolveExecutable != nil {
		return b.resolveExecutable()
	}
	return "", errors.New("missing executable resolver")
}

func (*schtasksBackend) supported() bool { return true }

func (b *schtasksBackend) appConfigDir() (string, error) {
	if b.cfg.configDir != "" {
		return filepath.Join(filepath.Clean(b.cfg.configDir), "rdp-broker"), nil
	}
	cfgDir, err := b.cfg.userConfigDir()
	if err != nil || strings.TrimSpace(cfgDir) == "" {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(filepath.Clean(cfgDir), "rdp-broker"), nil
}

func (b *schtasksBackend) defaultLinkFilePath() (string, error) {
	dir, err := b.appConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "client.link"), nil
}

func (b *schtasksBackend) candidateLinkFilePaths() []string {
	return singleLinkCandidate(b.defaultLinkFilePath)
}

func decodeSchtasksOutput(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		u16 := make([]uint16, 0, (len(raw)-2)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			u16 = append(u16, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
		return string(utf16.Decode(u16))
	}
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		u16 := make([]uint16, 0, (len(raw)-2)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			u16 = append(u16, uint16(raw[i])<<8|uint16(raw[i+1]))
		}
		return string(utf16.Decode(u16))
	}
	// Handle BOM-less UTF-16LE output from Windows console tools.
	if bytes.IndexByte(raw, 0) >= 0 && len(raw)%2 == 0 {
		u16 := make([]uint16, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			u16 = append(u16, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
		return string(utf16.Decode(u16))
	}
	return string(raw)
}

func isSchtasksDisabledXML(xmlText string) bool {
	lower := strings.ToLower(xmlText)
	if start := strings.Index(lower, "<settings>"); start >= 0 {
		if end := strings.Index(lower[start:], "</settings>"); end >= 0 {
			lower = lower[start : start+end]
		}
	}
	return strings.Contains(lower, "<enabled>false</enabled>")
}

func isSchtasksNotFound(decoded string) bool {
	lower := strings.ToLower(decoded)
	return strings.Contains(lower, "cannot find the file") ||
		strings.Contains(lower, "cannot find the path") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "0x80070002") ||
		strings.Contains(lower, "error_file_not_found") ||
		strings.Contains(decoded, "找不到指定的文件") ||
		strings.Contains(decoded, "找不到指定的路径") ||
		strings.Contains(decoded, "系统找不到指定的文件")
}

func extractUnambiguousSchtasksCommand(xmlText string) (cmd string, hasActions bool, unambiguous bool) {
	var parsed struct {
		XMLName xml.Name `xml:"Task"`
		Actions struct {
			Items []struct {
				XMLName  xml.Name
				Commands []string `xml:"Command"`
			} `xml:",any"`
		} `xml:"Actions"`
	}
	dec := xml.NewDecoder(strings.NewReader(xmlText))
	dec.CharsetReader = func(name string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(name, "UTF-16") || strings.EqualFold(name, "UTF-8") {
			return input, nil
		}
		return nil, errors.New("unknown task encoding")
	}
	if err := dec.Decode(&parsed); err != nil {
		return "", false, false
	}
	if len(parsed.Actions.Items) == 0 {
		return "", false, true
	}
	if len(parsed.Actions.Items) != 1 || parsed.Actions.Items[0].XMLName.Local != "Exec" || len(parsed.Actions.Items[0].Commands) != 1 {
		return "", true, false
	}
	cmd = strings.Trim(strings.TrimSpace(parsed.Actions.Items[0].Commands[0]), `"`)
	return cmd, true, cmd != ""
}

func resolveComparablePath(p string) string {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" {
		return ""
	}
	if resolved, err := securefile.ResolveAliasPath(clean); err == nil && strings.TrimSpace(resolved) != "" {
		return filepath.Clean(resolved)
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil && strings.TrimSpace(resolved) != "" {
		return filepath.Clean(resolved)
	}
	return clean
}

func isOwnedSchtasksCommand(cmdPath, ownExe string) bool {
	rawCmd := strings.TrimSpace(cmdPath)
	rawOwn := strings.TrimSpace(ownExe)
	if rawCmd == "" || rawOwn == "" || !filepath.IsAbs(rawCmd) || !filepath.IsAbs(rawOwn) {
		return false
	}
	cmdClean := resolveComparablePath(rawCmd)
	ownClean := resolveComparablePath(rawOwn)
	if cmdClean == "" || ownClean == "" {
		return false
	}
	if strings.EqualFold(cmdClean, ownClean) {
		return true
	}
	ownDir := filepath.Dir(ownClean)
	for _, name := range []string{"rdp-broker.exe", "rdp-broker-background.exe", "rdp-broker-client.exe"} {
		if strings.EqualFold(cmdClean, filepath.Join(ownDir, name)) {
			return true
		}
	}
	return false
}

func (b *schtasksBackend) checkOwnershipForEnable(ctx context.Context) error {
	xmlText, exists, err := b.scheduler.QueryXML(ctx, b.taskName())
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	cmdPath, hasActions, unambiguous := extractUnambiguousSchtasksCommand(xmlText)
	if !hasActions || !unambiguous {
		return fmt.Errorf("%w: the login task belongs to a different installation", ErrInvalidConfig)
	}
	ownExe, err := b.execPath()
	if err != nil {
		return err
	}
	if !isOwnedSchtasksCommand(cmdPath, ownExe) {
		return fmt.Errorf("%w: the login task belongs to a different installation", ErrInvalidConfig)
	}
	return nil
}

func (b *schtasksBackend) status(ctx context.Context) (Status, error) {
	xmlText, exists, err := b.scheduler.QueryXML(ctx, b.taskName())
	if err != nil {
		return Status{}, err
	}
	return Status{
		Enabled:    exists && !isSchtasksDisabledXML(xmlText),
		Supported:  true,
		Backend:    windowsBackendName,
		ConfigPath: b.taskPath(),
	}, nil
}

func (b *schtasksBackend) currentSID() (string, error) {
	sid := b.cfg.uid
	if sid == "" {
		u, err := user.Current()
		if err != nil {
			return "", err
		}
		sid = u.Uid
	}
	if !windowsSID.MatchString(sid) {
		return "", ErrInvalidConfig
	}
	return sid, nil
}

func (b *schtasksBackend) enable(ctx context.Context, cfg resolvedEnableConfig) (Status, error) {
	if strings.EqualFold(filepath.Base(cfg.execPath), "rdp-broker.exe") {
		launcher := filepath.Join(filepath.Dir(cfg.execPath), "rdp-broker-background.exe")
		if err := securefile.ValidateSafeTargetFile(launcher); err != nil {
			return Status{}, err
		}
		if _, err := securefile.ValidateExecutablePath(launcher); err != nil {
			return Status{}, fmt.Errorf("install the Windows background launcher with the rdp-broker installer: %w", err)
		}
		cfg.execPath = launcher
	}
	sid, err := b.currentSID()
	if err != nil {
		return Status{}, err
	}
	xmlText, err := renderWindowsTaskXML(cfg, sid)
	if err != nil {
		return Status{}, err
	}
	appDir, err := b.appConfigDir()
	if err != nil {
		return Status{}, err
	}
	safeAppDir, err := securefile.EnsurePrivateDir(appDir)
	if err != nil {
		return Status{}, fmt.Errorf("prepare Task Scheduler config dir: %w", err)
	}
	if _, err := securefile.ValidateRegistrationDir(safeAppDir); err != nil {
		return Status{}, fmt.Errorf("validate Task Scheduler config dir: %w", err)
	}
	tmpXML, err := securefile.StageFile(safeAppDir, ".rdp-broker-task-*.xml.tmp", encodeWindowsTask(xmlText), 0o600)
	if err != nil {
		return Status{}, fmt.Errorf("write temporary Task Scheduler XML: %w", err)
	}
	defer func() { _ = os.Remove(tmpXML) }()

	if err := b.scheduler.CreateXML(ctx, b.taskName(), tmpXML); err != nil {
		return Status{}, err
	}
	return Status{
		Enabled:    true,
		Supported:  true,
		Backend:    windowsBackendName,
		ConfigPath: b.taskPath(),
		LinkFile:   cfg.linkFile,
	}, nil
}

func (b *schtasksBackend) start(ctx context.Context, _ Status) error {
	return b.scheduler.Run(ctx, b.taskName())
}

func (b *schtasksBackend) startChecked(ctx context.Context, expectedFingerprint string) error {
	return b.scheduler.RunChecked(ctx, b.taskName(), expectedFingerprint)
}

func (b *schtasksBackend) disable(ctx context.Context) (Status, error) {
	xmlText, exists, err := b.scheduler.QueryXML(ctx, b.taskName())
	if err != nil {
		return Status{}, err
	}
	if !exists {
		return Status{
			Enabled:    false,
			Supported:  true,
			Backend:    windowsBackendName,
			ConfigPath: b.taskPath(),
		}, nil
	}
	enabled := !isSchtasksDisabledXML(xmlText)
	cmdPath, hasActions, unambiguous := extractUnambiguousSchtasksCommand(xmlText)
	if !hasActions && unambiguous && !enabled {
		return Status{
			Enabled:    false,
			Supported:  true,
			Backend:    windowsBackendName,
			ConfigPath: b.taskPath(),
		}, nil
	}
	if !unambiguous {
		return Status{}, fmt.Errorf("%w: the login task belongs to a different installation", ErrInvalidConfig)
	}
	ownExe, err := b.execPath()
	if err != nil {
		return Status{}, err
	}
	if !isOwnedSchtasksCommand(cmdPath, ownExe) {
		return Status{}, fmt.Errorf("%w: the login task belongs to a different installation", ErrInvalidConfig)
	}
	fp := taskXMLFingerprint(xmlText)
	if err := b.scheduler.DeleteChecked(ctx, b.taskName(), fp); err != nil {
		if errors.Is(err, errTaskNotFound) {
			return Status{
				Enabled:    false,
				Supported:  true,
				Backend:    windowsBackendName,
				ConfigPath: b.taskPath(),
			}, nil
		}
		return Status{}, err
	}
	return Status{
		Enabled:    false,
		Supported:  true,
		Backend:    windowsBackendName,
		ConfigPath: b.taskPath(),
	}, nil
}

func windowsTaskQuote(arg string) (string, error) {
	if strings.ContainsAny(arg, "\"\r\n\x00") {
		return "", fmt.Errorf("%w: Windows Task Scheduler argument %q contains unsupported characters", ErrInvalidConfig, arg)
	}
	if strings.ContainsAny(arg, " \t%") {
		return `"` + arg + `"`, nil
	}
	return arg, nil
}

var windowsSID = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+){1,15}$`)

// schtasks reads task files as Windows Unicode. The declaration, byte
// order mark and payload must all agree, including non-ASCII profile paths.
func encodeWindowsTask(body string) []byte {
	const header = "\ufeff" + `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n"
	units := utf16.Encode([]rune(header + body))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[i*2:], u)
	}
	return out
}

func renderWindowsTaskXML(cfg resolvedEnableConfig, sid string) (string, error) {
	if strings.ContainsAny(cfg.execPath, "\"\r\n\x00") {
		return "", fmt.Errorf("%w: executable path %q contains unsupported characters", ErrInvalidConfig, cfg.execPath)
	}
	rawArgs := cfg.daemonArgs()
	quotedArgs := make([]string, len(rawArgs))
	for i, arg := range rawArgs {
		q, err := windowsTaskQuote(arg)
		if err != nil {
			return "", err
		}
		quotedArgs[i] = q
	}
	cmdEsc, err := xmlEscapeString(cfg.execPath)
	if err != nil {
		return "", err
	}
	argsEsc, err := xmlEscapeString(strings.Join(quotedArgs, " "))
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString(`<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")
	b.WriteString("  <RegistrationInfo>\n")
	b.WriteString("    <Description>Start the rdp-broker client at sign-in for the registered user</Description>\n")
	b.WriteString("  </RegistrationInfo>\n")
	b.WriteString("  <Triggers>\n")
	b.WriteString("    <LogonTrigger>\n")
	b.WriteString("      <Enabled>true</Enabled>\n")
	b.WriteString("      <UserId>" + sid + "</UserId>\n")
	b.WriteString("    </LogonTrigger>\n")
	b.WriteString("  </Triggers>\n")
	b.WriteString("  <Principals>\n")
	b.WriteString(`    <Principal id="Author">` + "\n")
	b.WriteString("      <UserId>" + sid + "</UserId>\n")
	b.WriteString("      <LogonType>InteractiveToken</LogonType>\n")
	b.WriteString("      <RunLevel>LeastPrivilege</RunLevel>\n")
	b.WriteString("    </Principal>\n")
	b.WriteString("  </Principals>\n")
	b.WriteString("  <Settings>\n")
	b.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n")
	b.WriteString("    <AllowHardTerminate>true</AllowHardTerminate>\n")
	b.WriteString("    <StartWhenAvailable>true</StartWhenAvailable>\n")
	b.WriteString("    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>\n")
	b.WriteString("    <AllowStartOnDemand>true</AllowStartOnDemand>\n")
	b.WriteString("    <Enabled>true</Enabled>\n")
	b.WriteString("    <Hidden>false</Hidden>\n")
	b.WriteString("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n")
	b.WriteString("    <RestartOnFailure>\n")
	b.WriteString("      <Interval>PT1M</Interval>\n")
	b.WriteString("      <Count>3</Count>\n")
	b.WriteString("    </RestartOnFailure>\n")
	b.WriteString("  </Settings>\n")
	b.WriteString(`  <Actions Context="Author">` + "\n")
	b.WriteString("    <Exec>\n")
	b.WriteString("      <Command>" + cmdEsc + "</Command>\n")
	b.WriteString("      <Arguments>" + argsEsc + "</Arguments>\n")
	b.WriteString("    </Exec>\n")
	b.WriteString("  </Actions>\n")
	b.WriteString("</Task>\n")
	return b.String(), nil
}
