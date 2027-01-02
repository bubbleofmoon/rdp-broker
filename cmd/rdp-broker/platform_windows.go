package main

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	"github.com/mattn/go-isatty"
)

func installedSettings() profile.Settings { return profile.Settings{} }
func windowsClientInstalled() bool        { return winservice.Installed() }

func platformCommand(args []string, signals <-chan os.Signal) (int, bool, error) {
	if (len(args) == 0 || len(args) == 1 && args[0] == "setup") &&
		isatty.IsTerminal(os.Stdin.Fd()) && tui.ShouldEnableTUI(tui.ModeAuto, os.Stdout, os.Stderr) {
		code, err := windowsDashboard(len(args) == 1, signals)
		return code, true, err
	}
	if len(args) > 0 && args[0] == "-verify-release" {
		emitLauncher := len(args) == 4 && args[3] == "-emit-launcher"
		if len(args) != 3 && !emitLauncher {
			return 1, true, errors.New("usage: -verify-release owner/repository vMAJOR.MINOR.PATCH")
		}
		if err := releaseverify.VerifyFiles(args[1], args[2]); err != nil {
			return 1, true, err
		}
		if emitLauncher {
			if version.Version != args[2] || isatty.IsTerminal(os.Stdout.Fd()) {
				return 1, true, errors.New("the installer needs a matching release and a redirected output stream")
			}
			body, err := launcherImage()
			if err != nil {
				return 1, true, err
			}
			_, err = os.Stdout.Write(body)
			return 0, true, err
		}
		return 0, true, nil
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
		return 0, true, winclient.RefreshService(context.Background(), winclient.ServiceState{}, version.Version)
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
		u := newWindowsUpdater()
		service, err := winclient.InspectService(ctx)
		if err != nil {
			return 1, true, err
		}
		impact := "The service will stay stopped."
		if service.Running {
			impact = "Active connections will briefly drop."
		}
		if updater.StableUpgrade(service.Version, version.Version) {
			fmt.Printf("Sync Windows service %s and launcher to the installed app %s? %s [y/N] ", service.Version, version.Version, impact)
			if !cli.ConfirmUpdate(os.Stdin) {
				fmt.Println("Service sync cancelled.")
				return 0, true, nil
			}
			if err := u.syncService(ctx, service, version.Version); err != nil {
				return 1, true, err
			}
			fmt.Printf("Windows service verified at %s. Run update again to check for a newer release.\n", version.Version)
			return 0, true, nil
		}
		return 0, true, clientcmd.WithUpdateRoute(ctx, "", nil, func(addr string) error {
			if addr != "" {
				fmt.Println("Using the local client connection for this update.")
			}
			check, err := u.Check(ctx, addr, true)
			if err != nil {
				return err
			}
			if !check.UpdateAvailable {
				if service.Version != version.Version {
					return errors.New("app and Windows service versions differ, reopen the installed app")
				}
				fmt.Println("The app is up to date.")
				return nil
			}
			if check.LauncherRepair {
				fmt.Printf("Repair Windows launcher for %s? [y/N] ", check.LatestVersion)
			} else {
				fmt.Printf("Install app, launcher and Windows service %s? %s [y/N] ", check.LatestVersion, impact)
			}
			if !cli.ConfirmUpdate(os.Stdin) {
				return nil
			}
			result, err := u.update(ctx, addr, check.LatestVersion, service)
			if err == nil && result.Updated {
				fmt.Printf("Windows installation verified at %s.\n", result.LatestVersion)
			}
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

func (u windowsUpdater) SyncService(ctx context.Context, running, installed string) error {
	return u.syncService(ctx, winclient.ServiceState{Version: running, Running: true}, installed)
}

func (u windowsUpdater) syncService(ctx context.Context, from winclient.ServiceState, installed string) error {
	if !winservice.Installed() || !installedDashboard() || installed != version.Version || !updater.StableUpgrade(from.Version, installed) {
		return errors.New("use the newer installed app to sync your Windows service")
	}
	launcher, err := launcherImage()
	if err != nil {
		return err
	}
	return u.SyncWindowsPair(ctx, installed, launcher, func() error {
		current, err := winclient.InspectService(ctx)
		if err != nil || current != from {
			return errors.New("Windows service changed, check again")
		}
		return winclient.RefreshService(ctx, from, installed)
	})
}

func (u windowsUpdater) Update(ctx context.Context, socks, expected string) (updater.UpdateResult, error) {
	// The attached service dashboard only offers a running-service update.
	service, err := winclient.InspectService(ctx)
	if err != nil || !service.Running {
		return updater.UpdateResult{}, errors.New("Windows service changed, reopen the installed app and check again")
	}
	return u.update(ctx, socks, expected, service)
}

func (u windowsUpdater) update(ctx context.Context, socks, expected string, approved winclient.ServiceState) (updater.UpdateResult, error) {
	if !winservice.Installed() || !installedDashboard() {
		return updater.UpdateResult{}, errors.New("reopen the installed app to update the Windows service")
	}
	return u.Updater.UpdateWindows(ctx, socks, expected, func(result *updater.UpdateResult) error {
		current, err := winclient.InspectService(ctx)
		if err != nil {
			return err
		}
		if current != approved {
			return errors.New("Windows service changed since confirmation, reopen the installed app and check again")
		}
		if current.Version == expected {
			return nil
		}
		// A repair prompt never authorizes a service restart. The service
		// may have changed while waiting for confirmation.
		if expected == version.Version || !updater.StableUpgrade(current.Version, expected) {
			return errors.New("Windows service changed, reopen the installed app and check again")
		}
		if err := u.CheckInstalledVersion(ctx, expected); err != nil {
			return err
		}
		if err := winclient.RefreshService(ctx, approved, expected); err != nil {
			return fmt.Errorf("app and launcher updated, reopen the app and press u to retry service sync: %w", err)
		}
		result.LauncherOnly = false
		result.Updated = true
		return nil
	})
}

// A manual server selection must not install a service or re-prompt for
// elevation. Reuse a service or restart the exact existing login task.
func (d *desktop) switchWindowsServer(link string) error {
	if winservice.Installed() {
		return winservice.Configure(link, d.current.Address(), d.current.PoolSize, d.current.StreamIdle)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return winclient.SwitchLink(ctx, autostart.New(autostart.Options{}))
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
	if err := remote.SyncStatus(ctx); err != nil {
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
	task, err := winclient.DashboardTask(lookup, autostart.New(autostart.Options{}))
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
	task, err := winclient.DashboardTask(ctx, autostart.New(autostart.Options{}))
	if err != nil {
		return err
	}
	if task != nil {
		d.current = profile.Settings{Mode: profile.Client, Port: 1080, PoolSize: task.PoolSize, StreamIdle: task.StreamIdle}
		d.current.AdoptClientAddress(task.Address)
	}
	return nil
}
