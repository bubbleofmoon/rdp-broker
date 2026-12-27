package winservice

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	serviceArg     = "-windows-service"
	serviceAccount = `NT AUTHORITY\LocalService`
)

// ErrDeclined distinguishes an explicit UAC cancellation from other errors.
// An unexpected installation failure must not silently register another task.
var ErrDeclined = errors.New("Windows service installation declined")

func servicePath() (string, error) {
	parent, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	parent, err = securefile.ValidateExistingSafeDir(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, "rdp-broker", "rdp-broker.exe"), nil
}

// InstalledImage identifies the fixed, protected service copy even when
// the service is stopped. Never run a path supplied by a configuration.
func InstalledImage() (string, error) {
	if !Installed() {
		return "", errors.New("the Windows service belongs to another account")
	}
	path, err := servicePath()
	if err != nil {
		return "", err
	}
	return securefile.ValidateExecutablePathNoFollow(path)
}

func currentImage() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

func stageImage(target string) (string, error) {
	source, err := currentImage()
	if err != nil {
		return "", err
	}
	in, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer in.Close()
	dir, err := securefile.ValidateExistingSafeDir(filepath.Dir(target))
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".rdp-broker-*.tmp")
	if err != nil {
		return "", err
	}
	_, err = io.Copy(tmp, in)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

func install(m *mgr.Mgr, target, sid string) (err error) {
	// A new, administrator-controlled directory ensures the SCM never
	// executes a user-writable image from the per-user installation.
	dir := filepath.Dir(target)
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(target)
			_ = os.Remove(dir)
		}
	}()
	stage, err := stageImage(target)
	if err != nil {
		return err
	}
	defer os.Remove(stage)
	if err := os.Rename(stage, target); err != nil {
		return err
	}
	s, err := m.CreateService(Name, target, mgr.Config{
		DisplayName: "rdp-broker", Description: "Maintains the configured local connection for rdp-broker.",
		ServiceStartName: serviceAccount, StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal,
		SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, serviceArg)
	if err != nil {
		return err
	}
	defer s.Close()
	defer func() {
		if err != nil {
			_ = s.Delete()
		}
	}()
	serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+Name)
	if err != nil {
		return err
	}
	// The installing user can query/start/stop, never reconfigure the
	// service executable. Keep it visible in the Services console.
	acl := "(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;LCRPWP;;;" + sid + ")"
	if err := setACL(s.Handle, windows.SE_SERVICE, acl); err != nil {
		return err
	}
	return createStore(sid, serviceSID.String())
}

// UpdateStopped replaces a service image without permission to restart it.
const UpdateStopped = "update-stopped"

// Admin handles only fixed service operations and paths. The caller never
// supplies a program, command line, file destination or connection secret.
func Admin(action, sid string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return windows.ERROR_ACCESS_DENIED
	}
	parsed, err := windows.StringToSid(sid)
	if err != nil || parsed.String() != sid {
		return errors.New("invalid service owner SID")
	}
	if _, _, kind, err := parsed.LookupAccount(""); err != nil || kind != windows.SidTypeUser {
		return errors.New("service owner must be a Windows user")
	}
	target, err := servicePath()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if action == "install" {
		return install(m, target, sid)
	}
	if action != "remove" && action != "update" && action != UpdateStopped {
		return errors.New("unknown service action")
	}
	if registered, err := owner(); err != nil || registered != sid {
		return errors.New("Windows service owner mismatch")
	}
	if _, err := securefile.ValidateExecutablePath(target); err != nil {
		return err
	}
	s, err := m.OpenService(Name)
	if err != nil {
		return err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	if !strings.EqualFold(cfg.BinaryPathName, syscall.EscapeArg(target)+" "+serviceArg) || !strings.EqualFold(cfg.ServiceStartName, serviceAccount) {
		return errors.New("refusing to modify an unrelated Windows service")
	}
	if action == "update" || action == UpdateStopped {
		return updateServiceImage(s, target, action == UpdateStopped)
	}
	if err := stop(s); err != nil {
		return err
	}
	if err := s.Delete(); err != nil {
		return err
	}
	if err := deleteStore(); err != nil {
		return err
	}
	if err := os.Remove(target); err != nil {
		return err
	}
	// Never recursively remove unexpected files in Program Files.
	return os.Remove(filepath.Dir(target))
}

func updateServiceImage(s *mgr.Service, target string, stoppedOnly bool) error {
	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running && status.State != svc.Stopped {
		return errors.New("service is changing state, retry after it settles")
	}
	wasRunning := status.State == svc.Running
	if stoppedOnly && wasRunning {
		return errors.New("the Windows service started, check for updates again")
	}
	// The SCM can report Stopped before the process has released
	// its executable. Take a wait-only handle while its PID is valid.
	var process windows.Handle
	if wasRunning {
		process, err = windows.OpenProcess(windows.SYNCHRONIZE, false, status.ProcessId)
		if err != nil {
			return fmt.Errorf("monitor the previous Windows service: %w", err)
		}
		defer windows.CloseHandle(process)
	}
	stage, err := stageImage(target)
	if err != nil {
		return err
	}
	defer os.Remove(stage)
	// Failure to inspect either executable must not interrupt a running
	// service. Bind both identities before sending the stop request.
	swap, err := prepareServiceSwap(stage, target)
	if err != nil {
		return err
	}
	current, err := s.Query()
	if err != nil {
		return err
	}
	if current.State != status.State || wasRunning && current.ProcessId != status.ProcessId {
		return errors.New("the Windows service changed during staging, check for updates again")
	}
	if wasRunning {
		if err := stop(s); err != nil {
			return err
		}
		exit, err := windows.WaitForSingleObject(process, 10000)
		if err != nil {
			return fmt.Errorf("wait for the previous Windows service: %w", err)
		}
		if exit != windows.WAIT_OBJECT_0 {
			return errors.New("the previous Windows service has not exited, retry the update")
		}
	}
	canRestart, swapErr := swap.replaceStoppedImage(s.Query)
	if !wasRunning || !canRestart {
		return swapErr
	}
	if err := s.Start(); err != nil {
		return errors.Join(swapErr, err)
	}
	return errors.Join(swapErr, waitState(s, svc.Running))
}

type serviceImageSwap struct {
	stage, target     string
	candidate, before os.FileInfo
}

func prepareServiceSwap(stage, target string) (*serviceImageSwap, error) {
	before, err := securefile.SnapshotRegularFile(target)
	if err != nil {
		return nil, fmt.Errorf("inspect installed service image: %w", err)
	}
	candidate, err := securefile.SnapshotRegularFile(stage)
	if err != nil {
		return nil, fmt.Errorf("inspect staged service image: %w", err)
	}
	if before == nil || candidate == nil {
		return nil, errors.New("missing service image, check the installation")
	}
	return &serviceImageSwap{stage: stage, target: target, candidate: candidate, before: before}, nil
}

// A service that was already stopped has no process handle to wait on.
// Its image may still be busy beyond the normal MoveFileEx retry window.
// Restart only a committed image or the unchanged original on swap failure.
func (swap *serviceImageSwap) replaceStoppedImage(query func() (svc.Status, error)) (canRestart bool, err error) {
	const maxAttempts = 10
	var last error
	var retry bool
	for attempt := 0; ; attempt++ {
		state, err := query()
		if err != nil {
			return false, err
		}
		if state.State != svc.Stopped {
			return false, errors.New("the Windows service restarted while updating, check again")
		}
		if err := securefile.CheckRegularFileSnapshot(swap.target, swap.before); err != nil {
			return false, err
		}
		if err := securefile.CheckRegularFileSnapshot(swap.stage, swap.candidate); err != nil {
			return false, err
		}
		if last != nil {
			if _, err := securefile.ValidateExecutablePathNoFollow(swap.target); err != nil {
				return false, err
			}
			if _, err := securefile.ValidateExecutablePathNoFollow(swap.stage); err != nil {
				return false, err
			}
			if !retry {
				return true, fmt.Errorf("replace Windows service image: %w", last)
			}
		}
		last = securefile.ReplaceFileDurable(swap.stage, swap.target)
		if last == nil {
			return true, nil
		}
		retry = attempt+1 < maxAttempts && (errors.Is(last, windows.ERROR_ACCESS_DENIED) || errors.Is(last, windows.ERROR_SHARING_VIOLATION))
		if retry {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// Request asks Windows to show the normal UAC dialog and waits for its
// result. The elevated action needs only a non-secret SID and operation.
func Request(action string) error {
	if action != "install" && action != "remove" && action != "update" && action != UpdateStopped {
		return errors.New("unknown service action")
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return Admin(action, u.Uid)
	}
	exe, err := currentImage()
	if err != nil {
		return err
	}
	if _, err := securefile.ValidateExecutablePath(exe); err != nil {
		return err
	}
	return elevate(exe, "-windows-admin "+action+" "+u.Uid)
}

// SHELLEXECUTEINFOW. Keep the returned handle so that cancellation of
// the prompt and a failed service registration cannot be confused.
type shellExecuteInfo struct {
	size, mask            uint32
	hwnd                  windows.Handle
	verb, file, args, dir *uint16
	show                  int32
	instance              windows.Handle
	itemList              uintptr
	class                 *uint16
	classKey              windows.Handle
	hotKey                uint32
	icon, process         windows.Handle
}

func elevate(exe, args string) error {
	const noCloseProcess = 0x40
	var info shellExecuteInfo
	info.size = uint32(unsafe.Sizeof(info))
	info.mask = noCloseProcess
	info.verb, _ = windows.UTF16PtrFromString("runas")
	info.file, _ = windows.UTF16PtrFromString(exe)
	info.args, _ = windows.UTF16PtrFromString(args)
	info.dir, _ = windows.UTF16PtrFromString(filepath.Dir(exe))
	info.show = windows.SW_HIDE
	shell := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
	ok, _, err := shell.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return ErrDeclined
		}
		return err
	}
	if info.process == 0 {
		return errors.New("Windows did not return the installer handle")
	}
	defer windows.CloseHandle(info.process)
	result, err := windows.WaitForSingleObject(info.process, 60000)
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return errors.New("timed out waiting for the service installer")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("Windows service operation failed (exit %d)", code)
	}
	return nil
}
