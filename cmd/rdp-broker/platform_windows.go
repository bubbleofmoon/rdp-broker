package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"github.com/bubbleofmoon/rdp-broker/internal/winservice"
)

func installedSettings() profile.Settings { return profile.Settings{} }
func windowsClientInstalled() bool        { return winservice.Installed() }

func platformCommand(args []string, signals <-chan os.Signal) (int, bool, error) {
	if len(args) == 3 && args[0] == "-windows-admin" {
		return 0, true, winservice.Admin(args[1], args[2])
	}
	if len(args) == 1 && args[0] == "-windows-service" {
		return 0, true, winservice.Run()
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
		check, err := u.Check(ctx, "", true)
		if err != nil {
			return 1, true, err
		}
		if !check.UpdateAvailable {
			fmt.Println("Already up to date.")
			return 0, true, nil
		}
		fmt.Printf("Install %s and restart the Windows service? Connections will briefly drop. [y/N] ", check.LatestVersion)
		var reply string
		if _, err := fmt.Scanln(&reply); err != nil || !strings.EqualFold(reply, "y") {
			return 0, true, nil
		}
		_, err = u.Update(ctx, "", check.LatestVersion)
		return 0, true, err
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
	if err := winservice.Request("update"); err != nil {
		return result, fmt.Errorf("app updated, Windows service update needs approval: %w", err)
	}
	_, err = winservice.Start()
	return result, err
}

func (d *desktop) saveWindowsClient(link string) error {
	manager := autostart.New(autostart.Options{})
	if !winservice.Installed() {
		err := winservice.Request("install")
		if errors.Is(err, winservice.ErrDeclined) {
			fmt.Println("Service installation declined. Starting the current user's login task.")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, err = manager.Apply(ctx, autostart.Config{Mode: autostart.ModeStart, LinkFilePath: d.store.LinkPath(), SOCKSAddr: d.current.Address()})
			if err != nil {
				return err
			}
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for {
				if alive, err := liveState(d.clientState); err != nil {
					return err
				} else if alive {
					return nil
				}
				select {
				case <-ctx.Done():
					return errors.New("the login task did not start, check Task Scheduler")
				case <-tick.C:
				}
			}
		}
		if err != nil {
			return err
		}
	}
	if err := winservice.Configure(link, d.current.Address()); err != nil {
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
	return 0, tui.Run(ctx, remote, tui.Options{Unified: true, Settings: session, ServiceUpdate: true, Updater: newWindowsUpdater(), Version: version.Version})
}
