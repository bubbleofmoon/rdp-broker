package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/clientcmd"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/releaseverify"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"github.com/bubbleofmoon/rdp-broker/internal/winclient"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
)

func installedSettings() profile.Settings { return profile.Settings{} }
func windowsClientInstalled() bool        { return winservice.Installed() }

func platformCommand(args []string, signals <-chan os.Signal) (int, bool, error) {
	if len(args) > 0 && args[0] == "-verify-release" {
		if len(args) != 3 {
			return 1, true, errors.New("usage: -verify-release owner/repository vMAJOR.MINOR.PATCH")
		}
		return 0, true, releaseverify.VerifyFiles(args[1], args[2])
	}
	if len(args) == 3 && args[0] == "-windows-installer-task" {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		result, err := winclient.InstallerTask(ctx, args[1], args[2])
		if err == nil && result != "" {
			fmt.Println(result)
		}
		return 0, true, err
	}
	if len(args) == 1 && args[0] == "-windows-refresh-service" {
		if !winservice.Installed() || !isInstalled() {
			return 1, true, errors.New("no matching Windows service")
		}
		return 0, true, winclient.RefreshService()
	}
	if len(args) == 3 && args[0] == "-windows-admin" {
		return 0, true, winservice.Admin(args[1], args[2])
	}
	if len(args) == 1 && args[0] == "-windows-service" {
		return 0, true, winservice.Run()
	}
	if len(args) == 2 && args[0] == "client" && (args[1] == "-update" || args[1] == "--update") {
		args = args[1:]
	}
	if len(args) != 1 || !winservice.Installed() {
		return 0, false, nil
	}
	switch args[0] {
	case "stop", "-stop":
		return 0, true, winservice.Stop()
	case "-attach":
		d := desktop{signals: signals}
		code, err := d.openWindowsClient(nil)
		return code, true, err
	case "-autostart=status":
		fmt.Println("autostart: enabled (Windows service)")
		return 0, true, nil
	case "-autostart=off":
		return 0, true, removeWindowsClient()
	case "update", "-update", "--update":
		ctx, cancel := cli.SignalContext(signals)
		defer cancel()
		return 0, true, clientcmd.WithUpdateRoute(ctx, "", nil, func(addr string) error {
			u := newWindowsUpdater()
			if addr != "" {
				fmt.Println("Using the local client connection for this update.")
			}
			check, err := u.Check(ctx, addr, true)
			if err != nil {
				return err
			}
			if !check.UpdateAvailable {
				fmt.Println("Already up to date.")
				return nil
			}
			fmt.Printf("Install %s and refresh the Windows service? Active connections will briefly drop. [y/N] ", check.LatestVersion)
			var reply string
			if _, err := fmt.Scanln(&reply); err != nil || !strings.EqualFold(reply, "y") {
				return nil
			}
			_, err = u.Update(ctx, addr, check.LatestVersion)
			return err
		})
	}
	return 0, false, nil
}

func removeWindowsClient() error {
	if winservice.Installed() {
		return winservice.Request("remove")
	}
	return nil
}

type windowsUpdater struct{ *updater.Updater }

func newWindowsUpdater() windowsUpdater {
	return windowsUpdater{updater.New(updater.Options{Role: updater.RoleBroker, CurrentVersion: version.Version})}
}

func (u windowsUpdater) Update(ctx context.Context, socks, expected string) (updater.UpdateResult, error) {
	result, err := u.Updater.Update(ctx, socks, expected)
	if err != nil || !result.Updated {
		return result, err
	}
	if err := winclient.RefreshService(); err != nil {
		return result, fmt.Errorf("app updated, Windows service did not finish updating: %w", err)
	}
	return result, nil
}

// A manual server selection must not install a service or re-prompt for
// elevation. Reuse a service or restart the exact existing login task.
func (d *desktop) switchWindowsServer(link string) error {
	if winservice.Installed() {
		return winservice.Configure(link, d.current.Address(), d.current.PoolSize, d.current.StreamIdle)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mgr := autostart.New(autostart.Options{})
	task, err := mgr.LoginTask(ctx)
	if err != nil {
		return err
	}
	if task != nil && !strings.EqualFold(filepath.Clean(task.LinkFile), filepath.Clean(d.store.LinkPath())) {
		return errors.New("the login task uses an external link file, change its registration before switching")
	}
	live, err := liveState(d.clientState)
	if err != nil || !live {
		return err
	}
	running, err := winclient.Running(ctx, mgr)
	if err != nil {
		return err
	}
	if running == nil {
		return errors.New("stop the separately managed client before switching servers")
	}
	return running.Restart()
}

func (d *desktop) saveWindowsClient(link string) error {
	manager := autostart.New(autostart.Options{})
	if !winservice.Installed() {
		err := winservice.Request("install")
		if errors.Is(err, winservice.ErrDeclined) {
			fmt.Println("Service installation declined. Starting the current user's login task.")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if _, err = manager.Apply(ctx, d.clientRegistration(autostart.ModeStart)); err != nil {
				return err
			}
			return d.waitForClient(ctx)
		}
		if err != nil {
			return err
		}
	}
	if err := winservice.Configure(link, d.current.Address(), d.current.PoolSize, d.current.StreamIdle); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Retire only the old application task after a successful migration.
	if st, err := manager.Status(ctx); err == nil && st.Enabled {
		if _, err := manager.Disable(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (d *desktop) openWindowsClient(session *tui.SetupSession) (int, error) {
	state, err := winservice.Start()
	if err != nil {
		return 1, err
	}
	remote, err := tui.NewRemoteClient(adminapi.ClientConfig{
		AdminAddr: state.AdminAddr, Token: state.Token, RequireHTTPS: true,
		CertPin: state.CertPin, ClientIdentity: state.ClientIdentity,
		LoadState: winservice.LiveState, AllowStateReload: true,
	})
	if err != nil {
		return 1, err
	}
	defer remote.Close()
	ctx, cancel := cli.SignalContext(d.signals)
	defer cancel()
	if err := remote.Sync(ctx); err != nil {
		return 1, errors.New(remote.LogStore().Redactor().SanitizeError(err))
	}
	d.current.AdoptClientAddress(remote.Snapshot().SOCKSAddr)
	return 0, tui.Run(ctx, remote, tui.Options{Unified: true, Settings: session, ServiceUpdate: true, Updater: newWindowsUpdater(), Version: version.Version})
}

// A normal dashboard open is an explicit request to use the registered
// client. Never fall back to a foreground listener after a failed start.
func (d *desktop) startLoginTask() (bool, error) {
	ctx, cancel := cli.SignalContext(d.signals)
	defer cancel()
	lookup, stop := context.WithTimeout(ctx, 5*time.Second)
	task, err := autostart.New(autostart.Options{}).LoginTask(lookup)
	stop()
	if err != nil {
		return false, fmt.Errorf("cannot open your login task: %w", err)
	}
	if task == nil {
		return false, nil
	}
	d.current.AdoptClientAddress(task.Address)
	fmt.Println("Starting the registered login task and attaching to the client…")
	start, finish := context.WithTimeout(ctx, 20*time.Second)
	err = winclient.Start(start, task)
	finish()
	if err != nil {
		return false, fmt.Errorf("login task failed to start: %w", err)
	}
	return true, nil
}

// Registrations created by older installers may use a custom link path
// without any settings.json or default client.link.
func (d *desktop) discoverLoginTask() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	task, err := autostart.New(autostart.Options{}).LoginTask(ctx)
	if err != nil {
		return err
	}
	if task != nil {
		d.current = profile.Settings{Mode: profile.Client, Port: 1080, PoolSize: task.PoolSize, StreamIdle: task.StreamIdle}
		d.current.AdoptClientAddress(task.Address)
	}
	return nil
}
