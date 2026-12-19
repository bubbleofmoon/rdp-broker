package systemd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// Update only operates on the installed system service. Never restart a
// separate daemon, start an inactive unit or elevate the service account.
func Update(ctx context.Context, expected string) (updater.UpdateResult, error) {
	var empty updater.UpdateResult
	if os.Geteuid() != 0 {
		return empty, errors.New("service updates require an administrator")
	}
	if _, err := serviceCredentials(); err != nil {
		return empty, err
	}
	if _, err := securefile.ValidateExistingSafeDir(filepath.Dir(installLock)); err != nil {
		return empty, err
	}
	lock, err := securefile.AcquireFileLock(installLock)
	if err != nil {
		return empty, fmt.Errorf("installation lock: %w", err)
	}
	defer lock.ReleaseWithoutRemove()
	if err := checkActive(ctx); err != nil {
		return empty, err
	}
	updateCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	u := updater.New(updater.Options{
		Role:           updater.RoleBroker,
		CurrentVersion: version.Version,
		TargetPath:     Executable,
		Activate: func() error {
			// Once the binary is committed, finish or roll back even if
			// the operator detaches from the dashboard.
			activateCtx, cancel := context.WithTimeout(context.Background(), reloadTimeout+10*time.Second)
			defer cancel()
			if err := exec.CommandContext(activateCtx, Control, "reload", Unit).Run(); err != nil {
				return fmt.Errorf("systemd reload failed, see journalctl -u %s: %w", Unit, err)
			}
			return checkActive(activateCtx)
		},
	})
	return u.Update(updateCtx, "", expected)
}

func checkActive(ctx context.Context) error {
	query, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(query, Control, "show", "--property=MainPID", "--value", Unit).Output()
	if err != nil {
		return fmt.Errorf("query %s: %w", Unit, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 1 {
		return fmt.Errorf("%s is not running", Unit)
	}
	info, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return fmt.Errorf("identify running server: %w", err)
	}
	installed, err := os.Stat(Executable)
	if err != nil || !os.SameFile(info, installed) {
		return errors.New("the running service does not match the installed binary")
	}
	return nil
}
