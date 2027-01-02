// Package winclient coordinates an existing Windows login task with the
// dashboard and installer. It never creates or rewrites a registration.
package winclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
)

// RunningTask holds the exact instance approved for a short reconnect.
// It cannot stop a replacement that published fresh management credentials.
type RunningTask struct {
	manager *autostart.Manager
	task    *autostart.LoginTask
	state   adminapi.RuntimeState
}

func stateDir() string {
	path, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
	if err != nil {
		return ""
	}
	return filepath.Dir(path)
}

func live() (adminapi.RuntimeState, error) {
	path, err := adminapi.DefaultStatePath(adminapi.ClientStateFile)
	if err != nil {
		return adminapi.RuntimeState{}, err
	}
	state, err := adminapi.LookupLiveRuntimeState(path)
	if errors.Is(err, adminapi.ErrNoRuntimeState) || errors.Is(err, adminapi.ErrStaleRuntimeState) {
		return adminapi.RuntimeState{}, nil
	}
	return state, err
}

// DashboardTask is for interactive discovery only. An inactive, disabled
// or foreign registration cannot authorize a launch or prevent foreground
// use. Keep query errors distinct and retain strict validation for updates.
func DashboardTask(ctx context.Context, mgr *autostart.Manager) (*autostart.LoginTask, error) {
	task, err := mgr.LoginTask(ctx)
	if errors.Is(err, autostart.ErrTaskDisabled) || errors.Is(err, autostart.ErrTaskMismatch) {
		return nil, nil
	}
	return task, err
}

// SwitchLink restarts only a verified running task using the owner's
// default client.link. It never starts an unrelated or stopped task.
func SwitchLink(ctx context.Context, mgr *autostart.Manager) error {
	state, err := live()
	if err != nil {
		return err
	}
	task, err := DashboardTask(ctx, mgr)
	if err != nil {
		return err
	}
	if task != nil {
		path, err := mgr.DefaultLinkFilePath()
		if err != nil {
			return err
		}
		if !strings.EqualFold(filepath.Clean(task.LinkFile), filepath.Clean(path)) {
			return errors.New("the login task uses an external link file, change its registration before switching")
		}
	}
	if state.PID == 0 {
		return nil
	}
	running, err := Running(ctx, mgr)
	if err != nil {
		return err
	}
	if task == nil || running == nil || running.state != state || running.task.Fingerprint != task.Fingerprint {
		return errors.New("stop the separately managed client before switching servers")
	}
	return running.Restart()
}

func matches(task *autostart.LoginTask, st adminapi.RuntimeState) bool {
	return task != nil && st.PID > 0 && st.Token != "" && st.AdminScheme == "https" && st.ClientIdentity != "" && st.CertPin != "" &&
		adminapi.ValidateLoopbackAdminConfig(st.AdminAddr) == nil && st.ExecID == adminapi.ExecutableID(task.Application) &&
		adminapi.NormalizeLoopbackAddr(st.SOCKSAddr) == adminapi.NormalizeLoopbackAddr(task.Address)
}

func management(st adminapi.RuntimeState) (*adminapi.Client, error) {
	return adminapi.NewClient(adminapi.ClientConfig{AdminAddr: st.AdminAddr, RequireHTTPS: true, CertPin: st.CertPin, ClientIdentity: st.ClientIdentity, Token: st.Token, Timeout: 3 * time.Second})
}

func ready(ctx context.Context, st adminapi.RuntimeState) error {
	_, err := backgroundVersion(ctx, st)
	return err
}

func backgroundVersion(ctx context.Context, st adminapi.RuntimeState) (string, error) {
	api, err := management(st)
	if err != nil {
		return "", err
	}
	defer api.Close()
	var status struct {
		Address string `json:"socks_addr"`
		Version string `json:"version"`
	}
	if err := api.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &status); err != nil {
		return "", errors.New("the background client is not ready")
	}
	if status.Address != st.SOCKSAddr {
		return "", errors.New("the background client changed its local address")
	}
	return status.Version, nil
}

// Running requires the protected live lease, the exact installed image
// and listener, and a successful authenticated status request.
func Running(ctx context.Context, mgr *autostart.Manager) (*RunningTask, error) {
	st, err := live()
	if err != nil || st.PID == 0 {
		return nil, err
	}
	task, err := mgr.LoginTask(ctx)
	if errors.Is(err, autostart.ErrTaskMismatch) || errors.Is(err, autostart.ErrTaskDisabled) {
		return nil, nil
	}
	if err != nil || !matches(task, st) {
		return nil, err
	}
	running, err := task.Running(ctx)
	if err != nil || !running {
		return nil, err
	}
	if err := ready(ctx, st); err != nil {
		return nil, err
	}
	return &RunningTask{manager: mgr, task: task, state: st}, nil
}

// Start waits for authenticated local readiness. A successful scheduler
// request alone says nothing about the new process's ability to bind.
func Start(ctx context.Context, task *autostart.LoginTask) error {
	st, err := live()
	if err != nil {
		return err
	}
	if st.PID != 0 {
		if !matches(task, st) {
			return errors.New("another background client already owns this profile")
		}
		return ready(ctx, st)
	}
	watcher := NewDirWatcher(stateDir())
	defer watcher.Close()
	if err := task.Start(ctx); err != nil {
		return err
	}
	for {
		if ctx.Err() != nil {
			return errors.New("login task did not become ready. Check Task Scheduler and the local port, then reopen rdp-broker")
		}
		st, err := live()
		if err != nil {
			return err
		}
		if st.PID != 0 {
			if !matches(task, st) {
				return errors.New("a different background client started")
			}
			if err := ready(ctx, st); err == nil {
				return nil
			}
		}
		if !watcher.Wait(ctx, 150*time.Millisecond) {
			return errors.New("login task did not become ready. Check Task Scheduler and the local port, then reopen rdp-broker")
		}
	}
}

func (r *RunningTask) pause(ctx context.Context) error {
	st, err := live()
	if err != nil {
		return err
	}
	if st != r.state {
		return errors.New("background client changed, reopen the dashboard")
	}
	api, err := management(st)
	if err != nil {
		return err
	}
	defer api.Close()
	watcher := NewDirWatcher(stateDir())
	defer watcher.Close()
	if err := api.DoJSON(ctx, http.MethodPost, "/api/v1/shutdown", struct{}{}, nil); err != nil {
		return errors.New("could not stop the previous client, check its dashboard")
	}
	for {
		if ctx.Err() != nil {
			return errors.New("timed out waiting for the previous client to exit")
		}
		state, err := live()
		if err != nil {
			return err
		}
		if state.PID == 0 {
			running, err := r.task.Running(ctx)
			if err != nil {
				return err
			}
			if !running {
				return nil
			}
		} else if state.PID != st.PID {
			return errors.New("a different background client started")
		}
		if !watcher.Wait(ctx, 100*time.Millisecond) {
			return errors.New("timed out waiting for the previous client to exit")
		}
	}
}

// Restart follows a confirmed binary update or saved-server change.
func (r *RunningTask) Restart() error {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	current, err := Running(ctx, r.manager)
	if err != nil {
		return err
	}
	if current == nil || current.state != r.state || current.task.Fingerprint != r.task.Fingerprint {
		return errors.New("the login task changed, check the dashboard")
	}
	if err := r.pause(ctx); err != nil {
		return err
	}
	return Start(ctx, r.task)
}

// PauseForInstall returns the exact registration digest only after a
// successful, verified stop. Failed preparation must not authorize a
// later automatic start from the installer's cleanup path.
func (r *RunningTask) PauseForInstall(ctx context.Context) (string, error) {
	if err := r.pause(ctx); err != nil {
		return "", err
	}
	return r.task.Fingerprint, nil
}

// InstallerTask is called by the already verified, version-checked installer
// image. Only the matching running task can return a registration digest.
// No task contents, link or management credentials leave this process.
func InstallerTask(ctx context.Context, exe, action string) (string, error) {
	if !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Base(exe), "rdp-broker.exe") {
		return "", errors.New("unexpected installation path")
	}
	marker := filepath.Join(filepath.Dir(exe), ".rdp-broker.install")
	data, err := securefile.ReadRegularFileNoFollow(marker, 64)
	if err != nil || string(data) != "rdp-broker-v1" {
		return "", errors.New("missing installation marker")
	}
	mgr := autostart.New(autostart.Options{ExecPath: exe})
	if action == "prepare" {
		if winservice.Installed() {
			local, err := os.UserCacheDir()
			if err != nil {
				return "", err
			}
			if strings.EqualFold(filepath.Join(local, "rdp-broker", "rdp-broker.exe"), filepath.Clean(exe)) {
				return "service", nil
			}
			return "inactive", nil
		}
		running, err := Running(ctx, mgr)
		if err != nil {
			return "", err
		}
		if running == nil {
			return "inactive", nil
		}
		return running.PauseForInstall(ctx)
	}
	task, err := mgr.LoginTask(ctx)
	if err != nil {
		return "", err
	}
	if task == nil || task.Fingerprint != action {
		return "", errors.New("the original login task is no longer available")
	}
	if err := Start(ctx, task); err != nil {
		return "", fmt.Errorf("restore login task: %w", err)
	}
	return "ready", nil
}
