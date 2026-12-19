package systemd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"golang.org/x/sys/unix"
)

const (
	SettingsExit   = 42
	Executable     = "/usr/local/bin/rdp-broker"
	StateFile      = "/var/lib/rdp-broker/server-daemon.json"
	Unit           = "rdp-broker-server.service"
	Control        = "/usr/bin/systemctl"
	serviceUser    = "rdp-broker-svc"
	serviceUIDFile = "/etc/rdp-broker/service.uid"
	installLock    = "/run/rdp-broker-install.lock"
)

func serviceCredentials() (*syscall.Credential, error) {
	if _, err := securefile.ValidateExistingSafeDir(filepath.Dir(serviceUIDFile)); err != nil {
		return nil, err
	}
	saved, err := securefile.ReadOwnerOnlyFile(serviceUIDFile, 32)
	if err != nil {
		return nil, err
	}
	account, err := user.Lookup(serviceUser)
	if err != nil {
		return nil, err
	}
	group, err := user.LookupGroup("rdp-broker")
	if err != nil {
		return nil, err
	}
	uid, uerr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gerr := strconv.ParseUint(group.Gid, 10, 32)
	if uerr != nil || gerr != nil || uid == 0 || gid == 0 || account.Uid != strings.TrimSpace(string(saved)) || account.Gid != group.Gid {
		return nil, errors.New("the service account does not match this installation")
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

// Dashboard runs the entire interactive client as the service user. Only
// this launcher holds administrator privileges. Its inherited socket accepts
// one operation: apply the exact stable version the user has confirmed.
// No admin token, download URL, executable path or command crosses it.
func Dashboard(ctx context.Context) error {
	cred, err := serviceCredentials()
	if err != nil {
		return err
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	parent, child := os.NewFile(uintptr(pair[0]), "launcher"), os.NewFile(uintptr(pair[1]), "dashboard")
	defer parent.Close()
	defer child.Close()
	cmd := exec.CommandContext(ctx, Executable, "-service-dashboard")
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	cmd.Dir = filepath.Dir(StateFile)
	cmd.Env = []string{"HOME=" + cmd.Dir, "PATH=/usr/bin:/bin"}
	for _, key := range []string{"TERM", "COLORTERM", "LANG", "LC_ALL", "NO_COLOR", "TERM_PROGRAM"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.ExtraFiles = []*os.File{child}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = child.Close()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveUpdates(ctx, parent, Update)
	}()
	err = cmd.Wait()
	canceled := ctx.Err() != nil
	cancel()
	<-done
	if err != nil && !canceled {
		return fmt.Errorf("dashboard: %w", err)
	}
	return nil
}

type updateResponse struct {
	Version string
	Updated bool
	Error   string
}

func serveUpdates(ctx context.Context, conn io.ReadWriter, update func(context.Context, string) (updater.UpdateResult, error)) {
	var buf [65]byte
	for {
		n, err := conn.Read(buf[:])
		if err != nil || n == 0 || n >= len(buf) {
			return
		}
		// Update revalidates the version against the release before any swap.
		expected := string(buf[:n])
		if !strings.HasPrefix(expected, "v") || strings.Trim(expected[1:], "0123456789.") != "" {
			return
		}
		result, err := update(ctx, expected)
		response := updateResponse{Updated: result.Updated, Version: result.LatestVersion}
		if err != nil {
			response.Error = cli.SanitizeError(nil, "", err)
		}
		data, _ := json.Marshal(response)
		if _, err := conn.Write(data); err != nil || result.Updated {
			return
		}
	}
}

// DashboardUpdater checks for releases without privilege and delegates
// installation over the private packet socket supplied by Dashboard.
type DashboardUpdater struct {
	*updater.Updater
	conn net.Conn
}

func NewDashboardUpdater() (*DashboardUpdater, error) {
	unix.CloseOnExec(3)
	fd := os.NewFile(3, "dashboard")
	defer fd.Close()
	conn, err := net.FileConn(fd)
	if err != nil {
		return nil, err
	}
	return &DashboardUpdater{Updater: updater.New(updater.Options{Role: updater.RoleBroker, CurrentVersion: version.Version}), conn: conn}, nil
}

func (u *DashboardUpdater) Close() error { return u.conn.Close() }

func (u *DashboardUpdater) Update(ctx context.Context, _ string, expected string) (updater.UpdateResult, error) {
	var result updater.UpdateResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if expected == "" || len(expected) > 64 {
		return result, errors.New("missing or invalid confirmed version")
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = u.conn.SetDeadline(deadline)
	}
	if _, err := u.conn.Write([]byte(expected)); err != nil {
		return result, err
	}
	var data [8192]byte
	n, err := u.conn.Read(data[:])
	if err != nil {
		return result, err
	}
	var reply updateResponse
	if err := json.Unmarshal(data[:n], &reply); err != nil {
		return result, err
	}
	if reply.Error != "" {
		return result, errors.New(reply.Error)
	}
	if reply.Updated && reply.Version != expected {
		return result, errors.New("unexpected service version")
	}
	result.LatestVersion, result.Updated = reply.Version, reply.Updated
	return result, nil
}
