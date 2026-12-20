package autostart

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"flag"
	"io"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

// LoginTask is a snapshot of an existing registration for the current user.
// Resuming it must not rebuild the XML or copy secrets to process arguments.
type LoginTask struct {
	Application string
	Address     string
	LinkFile    string
	PoolSize    int
	StreamIdle  transport.StreamIdle
	Fingerprint string
	owner       *Manager
}

type scheduledTask struct {
	XMLName  xml.Name `xml:"Task"`
	Enabled  *bool    `xml:"Settings>Enabled"`
	OnDemand *bool    `xml:"Settings>AllowStartOnDemand"`
	Logons   []struct {
		User    string `xml:"UserId"`
		Enabled *bool  `xml:"Enabled"`
	} `xml:"Triggers>LogonTrigger"`
	Principals []struct {
		User  string `xml:"UserId"`
		Logon string `xml:"LogonType"`
		Level string `xml:"RunLevel"`
	} `xml:"Principals>Principal"`
	Actions struct {
		Items []struct {
			XMLName   xml.Name
			Command   string
			Arguments string
		} `xml:",any"`
	}
}

// LoginTask returns nil for a missing, disabled or unrelated task. A task
// name alone is never sufficient authority to start it during an update.
func (m *Manager) LoginTask(ctx context.Context) (*LoginTask, error) {
	b, ok := m.backend.(*schtasksBackend)
	if !ok {
		return nil, ErrUnsupported
	}
	result := b.cfg.runner.Run(ctx, "schtasks.exe", "/Query", "/TN", WindowsTaskName, "/XML")
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(result.Err, exec.ErrNotFound) {
		return nil, errors.New("Task Scheduler unavailable")
	}
	if result.Err != nil || result.ExitCode != 0 {
		return nil, nil
	}
	if len(result.Output) > 256<<10 {
		return nil, errors.New("oversized login task")
	}
	raw := strings.TrimSpace(strings.TrimPrefix(decodeSchtasksOutput(result.Output), "\ufeff"))
	decoder := xml.NewDecoder(strings.NewReader(raw))
	decoder.CharsetReader = func(name string, r io.Reader) (io.Reader, error) {
		// The scheduler may have already converted the UTF-16 document.
		if strings.EqualFold(name, "UTF-16") {
			return r, nil
		}
		return nil, errors.New("unknown task encoding")
	}
	var task scheduledTask
	if err := decoder.Decode(&task); err != nil {
		return nil, errors.New("cannot read Windows login task")
	}
	if task.Enabled != nil && !*task.Enabled || task.OnDemand != nil && !*task.OnDemand || len(task.Principals) != 1 || len(task.Actions.Items) != 1 {
		return nil, nil
	}
	sid, err := b.currentSID()
	if err != nil {
		return nil, err
	}
	if len(task.Logons) != 1 || task.Logons[0].User != sid || (task.Logons[0].Enabled != nil && !*task.Logons[0].Enabled) {
		return nil, nil
	}
	p := task.Principals[0]
	if p.User != sid || p.Logon != "InteractiveToken" || (p.Level != "" && p.Level != "LeastPrivilege") {
		return nil, nil
	}
	a := task.Actions.Items[0]
	if a.XMLName.Local != "Exec" {
		return nil, nil
	}
	exe, err := m.resolveExecPath()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(filepath.Base(exe), "rdp-broker.exe") {
		return nil, nil
	}
	launcher := filepath.Join(filepath.Dir(exe), "rdp-broker-background.exe")
	if !strings.EqualFold(a.Command, launcher) && !strings.EqualFold(a.Command, exe) {
		return nil, nil
	}
	if err := securefile.ValidateSafeTargetFile(a.Command); err != nil {
		return nil, err
	}
	if _, err := securefile.ValidateExecutablePath(a.Command); err != nil {
		return nil, err
	}
	args, err := windows.DecomposeCommandLine("client " + a.Arguments)
	if err != nil || len(args) < 2 || args[1] != "-daemon" {
		return nil, nil
	}
	t := &LoginTask{Application: exe, owner: m}
	flags := flag.NewFlagSet("login", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&t.LinkFile, "link-file", "", "")
	flags.StringVar(&t.Address, "socks", DefaultSOCKSAddr, "")
	flags.IntVar(&t.PoolSize, "pool", transport.DefaultPoolSize, "")
	flags.Var(&t.StreamIdle, "stream-idle", "")
	if err := flags.Parse(args[2:]); err != nil || flags.NArg() != 0 || !filepath.IsAbs(t.LinkFile) || t.PoolSize < 1 || t.PoolSize > transport.MaxPoolSize {
		return nil, nil
	}
	if _, err = normalizeSOCKSAddr(t.Address, false); err != nil {
		return nil, nil
	}
	if _, _, err = m.readAndValidateLinkFile(t.LinkFile); err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(raw))
	t.Fingerprint = hex.EncodeToString(digest[:])
	return t, nil
}

// Start asks the scheduler to run only the original login task, after
// rechecking its ownership, settings, private link and listening address.
func (t *LoginTask) Start(ctx context.Context) error {
	current, err := t.owner.LoginTask(ctx)
	if err != nil {
		return err
	}
	if current == nil || *current != *t {
		return errors.New("login task changed, reopen the dashboard to review it")
	}
	if err := client.CheckLocalPort(t.Address); err != nil {
		return err
	}
	return t.owner.backend.start(ctx, Status{Enabled: true})
}

// Running checks Task Scheduler's numeric state. The XML's Enabled flag
// is not evidence that this registration currently owns a process.
func (t *LoginTask) Running(ctx context.Context) (bool, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return false, err
	}
	shell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	const query = `$ErrorActionPreference = 'Stop'
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$scheduler.GetFolder('\').GetTask('` + WindowsTaskName + `').State`
	res := t.owner.backend.(*schtasksBackend).cfg.runner.Run(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", query)
	if res.ExitCode != 0 || res.Err != nil {
		return false, errors.New("could not read the login task state")
	}
	switch strings.TrimSpace(decodeSchtasksOutput(res.Output)) {
	case "4":
		return true, nil
	case "1", "3":
		return false, nil
	default:
		return false, errors.New("login task state is changing, reopen the dashboard")
	}
}
