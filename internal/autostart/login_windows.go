package autostart

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"flag"
	"io"
	"os/user"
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

var (
	ErrTaskMismatch = errors.New("login task does not match this installation or user, check Task Scheduler")
	ErrTaskDisabled = errors.New("login task disabled, review its settings in Task Scheduler")
)

type scheduledTask struct {
	XMLName  xml.Name `xml:"Task"`
	Enabled  *bool    `xml:"Settings>Enabled"`
	OnDemand *bool    `xml:"Settings>AllowStartOnDemand"`
	Triggers struct {
		Items []struct {
			XMLName xml.Name
			User    string `xml:"UserId"`
			Enabled *bool  `xml:"Enabled"`
		} `xml:",any"`
	}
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

// Task Scheduler sometimes exports the logon trigger as DOMAIN\user
// while retaining the principal SID. Compare with the process owner's
// qualified name, never resolve a name supplied by an unrelated task.
func matchesLogonUser(trigger, sid string) bool {
	if trigger == sid {
		return true
	}
	current, err := user.Current()
	if err != nil || current.Uid != sid {
		return false
	}
	domain, name, _ := strings.Cut(current.Username, "\\")
	return domain != "" && name != "" && strings.EqualFold(trigger, current.Username)
}

// LoginTask returns nil for a missing registration. A task
// name alone is never sufficient authority to start it during an update.
func (m *Manager) LoginTask(ctx context.Context) (*LoginTask, error) {
	b, ok := m.backend.(*schtasksBackend)
	if !ok {
		return nil, ErrUnsupported
	}
	raw, err := b.queryTask(ctx, taskXML)
	if err != nil {
		return nil, err
	}
	if raw == string(taskMissing) {
		return nil, nil
	}
	decoder := xml.NewDecoder(strings.NewReader(raw))
	decoder.CharsetReader = func(name string, r io.Reader) (io.Reader, error) {
		// COM returns a Unicode string with the original XML declaration.
		if strings.EqualFold(name, "UTF-16") {
			return r, nil
		}
		return nil, errors.New("unknown task encoding")
	}
	var task scheduledTask
	if err := decoder.Decode(&task); err != nil {
		return nil, errors.New("cannot read Windows login task")
	}
	if len(task.Principals) != 1 || len(task.Actions.Items) != 1 {
		return nil, ErrTaskMismatch
	}
	sid, err := b.currentSID()
	if err != nil {
		return nil, err
	}
	if len(task.Triggers.Items) != 1 || task.Triggers.Items[0].XMLName.Local != "LogonTrigger" ||
		!matchesLogonUser(task.Triggers.Items[0].User, sid) {
		return nil, ErrTaskMismatch
	}
	p := task.Principals[0]
	if p.User != sid || p.Logon != "InteractiveToken" || (p.Level != "" && p.Level != "LeastPrivilege") {
		return nil, ErrTaskMismatch
	}
	a := task.Actions.Items[0]
	if a.XMLName.Local != "Exec" {
		return nil, ErrTaskMismatch
	}
	exe, err := m.resolveExecPath()
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(filepath.Base(exe), "rdp-broker.exe") {
		return nil, ErrTaskMismatch
	}
	launcher := filepath.Join(filepath.Dir(exe), "rdp-broker-background.exe")
	if !filepath.IsAbs(a.Command) || filepath.Clean(a.Command) != a.Command ||
		!strings.EqualFold(filepath.VolumeName(a.Command), filepath.VolumeName(exe)) {
		return nil, ErrTaskMismatch
	}
	// Compare only checked executables, including 8.3 spellings returned
	// by Task Scheduler. An invalid action cannot establish ownership.
	command, err := securefile.ValidateExecutablePathNoFollow(a.Command)
	if err != nil || (!strings.EqualFold(command, launcher) && !strings.EqualFold(command, exe)) {
		return nil, ErrTaskMismatch
	}
	// Establish registration ownership before reporting the enabled state.
	if (task.Enabled != nil && !*task.Enabled) || (task.OnDemand != nil && !*task.OnDemand) || (task.Triggers.Items[0].Enabled != nil && !*task.Triggers.Items[0].Enabled) {
		return nil, ErrTaskDisabled
	}
	args, err := windows.DecomposeCommandLine("client " + a.Arguments)
	if err != nil || len(args) < 2 || args[1] != "-daemon" {
		return nil, ErrTaskMismatch
	}
	t := &LoginTask{Application: exe, owner: m}
	flags := flag.NewFlagSet("login", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&t.LinkFile, "link-file", "", "")
	flags.StringVar(&t.Address, "socks", DefaultSOCKSAddr, "")
	flags.IntVar(&t.PoolSize, "pool", transport.DefaultPoolSize, "")
	flags.Var(&t.StreamIdle, "stream-idle", "")
	if err := flags.Parse(args[2:]); err != nil || flags.NArg() != 0 || !filepath.IsAbs(t.LinkFile) || t.PoolSize < 1 || t.PoolSize > transport.MaxPoolSize {
		return nil, ErrTaskMismatch
	}
	if _, err = normalizeSOCKSAddr(t.Address, false); err != nil {
		return nil, ErrTaskMismatch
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

type taskStatus string

const (
	taskMissing  taskStatus = "missing"
	taskDisabled taskStatus = "1"
	taskReady    taskStatus = "3"
	taskRunning  taskStatus = "4"
)

// Running checks Task Scheduler's numeric state. The XML's Enabled flag
// is not evidence that this registration currently owns a process.
func (t *LoginTask) Running(ctx context.Context) (bool, error) {
	state, err := t.owner.backend.(*schtasksBackend).taskState(ctx)
	if err != nil {
		return false, err
	}
	if state == taskMissing {
		return false, ErrTaskMismatch
	}
	return state == taskRunning, nil
}

type taskProperty int

const (
	taskXML taskProperty = iota
	taskState
)

// Query the fixed task through the system scheduler. Piped schtasks XML
// can lose characters in names and directories under a legacy code page.
// Write the COM string as UTF-8, independent of the console encoding.
func (b *schtasksBackend) queryTask(ctx context.Context, property taskProperty) (string, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	shell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	const query = `$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
try {
    $task = $folder.GetTask('` + WindowsTaskName + `')
} catch {
    if ($_.Exception.GetBaseException().HResult -eq -2147024894) { 'missing'; exit 0 }
    throw
}
`
	command := query + "$task.Xml"
	if property == taskState {
		command = query + "$task.State"
	}
	res := b.cfg.runner.Run(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", command)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if res.ExitCode != 0 || res.Err != nil {
		return "", errors.New("could not read the Windows login task, check Task Scheduler")
	}
	if len(res.Output) > 256<<10 {
		return "", errors.New("oversized login task")
	}
	return strings.TrimSpace(strings.TrimPrefix(string(res.Output), "\ufeff")), nil
}

func (b *schtasksBackend) taskState(ctx context.Context) (taskStatus, error) {
	value, err := b.queryTask(ctx, taskState)
	if err != nil {
		return "", err
	}
	state := taskStatus(value)
	switch state {
	case taskMissing, taskDisabled, taskReady, taskRunning:
		return state, nil
	default:
		return "", errors.New("login task state is changing, reopen the dashboard")
	}
}
