package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/clientcmd"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/servercmd"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/winclient"
)

var errSettings = errors.New("open service settings")

type desktop struct {
	store                    profile.Store
	signals                  <-chan os.Signal
	clientState, serverState string
	current                  profile.Settings
	onceLink                 string
}

func dashboard(setup bool, signals <-chan os.Signal) (int, error) {
	store, err := profile.DefaultStore()
	if err != nil {
		return 1, err
	}
	d := &desktop{store: store, signals: signals}
	if d.clientState, err = adminapi.DefaultStatePath(adminapi.ClientStateFile); err != nil {
		return 1, err
	}
	if d.serverState, err = adminapi.DefaultStatePath(adminapi.ServerStateFile); err != nil {
		return 1, err
	}
	d.current, err = store.Load()
	notice := ""
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := d.discover(); err != nil {
				return 1, err
			}
			// A login task can reference a custom link file.
			// Broken or unrelated registrations must leave setup accessible.
			if d.current.Mode == "" && !setup {
				if err := d.discoverLoginTask(); err != nil {
					notice = cli.SanitizeStartupError(err)
				}
			}
		} else {
			d.current = profile.Settings{}
			notice = "Could not load your settings. Check permissions or set up a connection."
		}
	}
	legacy := legacyService()
	if legacy && d.current.Mode == "" {
		d.current = installedSettings()
	}
	show := setup || d.current.Mode == "" || (legacy && d.current.Mode == profile.Service)
	fromService := false
	privacy := false
	for {
		existing := hasService()
		var serviceSettings profile.Settings
		if existing {
			serviceSettings = installedSettings()
		}
		session := &tui.SetupSession{Options: tui.SetupOptions{
			Temporary: d.onceLink != "",
			Privacy:   privacy,
			LinkPath:  store.LinkPath(), CanInstallService: canInstallService(), ExistingService: existing,
			ServiceSettings: serviceSettings,
			LegacyService:   legacyService(),
			HasSavedLink:    autostart.New(autostart.Options{}).FindExistingLinkFile() != "",
			Installed:       isInstalled(), Current: d.current, Editing: d.current.Mode != "", Notice: notice,
		}}
		if d.current.Mode == profile.Client || d.current.Mode == "" {
			session.Options.Servers = &store
			if d.current.Mode == profile.Client && d.onceLink == "" {
				if list, err := store.Servers(); err == nil {
					session.Options.CurrentServer = profile.CurrentServer(list)
				}
			}
		}
		if runtime.GOOS == "linux" {
			session.Options.BBRIssue = server.BBRPreflight()
		}
		notice = ""
		if show {
			ctx, cancel := cli.SignalContext(signals)
			session.Result, err = tui.RunSetup(ctx, session.Options)
			cancel()
			if err != nil {
				return 1, err
			}
			if session.Result.Action == tui.OpenProfile && session.Result.Settings.Mode == "" {
				if fromService && hasService() {
					show = false
					continue
				}
				return 0, nil
			}
		} else {
			code, err := d.open(session)
			if errors.Is(err, errSettings) {
				fromService = true
				show = true
				continue
			}
			if err != nil || code != 0 {
				notice = "Could not open the saved connection. Check its port and settings."
				if err != nil {
					notice = cli.SanitizeStartupError(err)
				}
				show = true
				fromService = false
				continue
			}
			if session.Result.Action == tui.OpenProfile && session.Result.Settings.Mode == "" {
				return 0, nil
			}
		}
		result := session.Result
		privacy = session.Options.Privacy
		switch result.Action {
		case tui.CheckUpdate:
			return run([]string{"update"}, signals)
		case tui.RemoveInstallation:
			return 0, confirmUninstall(true)
		case tui.OpenSettings:
			show = true
			continue
		}
		if err := d.apply(result); err != nil {
			show = true
			notice = cli.SanitizeStartupError(err)
			continue
		}
		show = false
		fromService = false
		setup = false
	}
}

func (d *desktop) discover() error {
	switch {
	case serviceDefault():
		d.current = installedSettings()
		return nil
	case windowsClientInstalled():
		d.current = profile.Settings{Mode: profile.Client, Port: 1080}
		return nil
	}
	for _, path := range []string{d.clientState, d.serverState} {
		live, err := liveState(path)
		if err != nil {
			return err
		}
		if live {
			d.current = profile.Settings{Mode: profile.Client, Port: 1080}
			if path == d.serverState {
				d.current = profile.Settings{Mode: profile.Server, Port: 3389}
			}
			return nil
		}
	}
	if env := os.Getenv(cli.EnvLink); env != "" {
		d.current = profile.Settings{Mode: profile.Client, Port: 1080}
		d.onceLink = env
	} else if autostart.New(autostart.Options{}).FindExistingLinkFile() != "" {
		d.current = profile.Settings{Mode: profile.Client, Port: 1080}
	}
	return nil
}

func (d *desktop) open(session *tui.SetupSession) (int, error) {
	switch d.current.Mode {
	case profile.Service:
		return 0, manageService("open", d.signals)
	case profile.Server:
		if live, err := liveState(d.serverState); err != nil {
			return 1, err
		} else if live {
			return servercmd.Run([]string{"-attach"}, "", nil, d.signals, session), nil
		}
		args, err := d.store.ServerArgs(d.current, d.serverState)
		if err != nil {
			return 1, err
		}
		return servercmd.Run(args, d.store.ServerDir(), nil, d.signals, session), nil
	case profile.Client:
		if d.onceLink == "" && windowsClientInstalled() {
			return d.openWindowsClient(session)
		}
		if st, err := adminapi.LookupLiveRuntimeState(d.clientState); err == nil {
			d.current.AdoptClientAddress(st.SOCKSAddr)
			return clientcmd.Run([]string{"-attach"}, "", d.signals, session), nil
		} else if !errors.Is(err, adminapi.ErrNoRuntimeState) && !errors.Is(err, adminapi.ErrStaleRuntimeState) {
			return 1, err
		}
		if d.onceLink == "" && runtime.GOOS == "windows" {
			if started, err := d.startLoginTask(); err != nil {
				return 1, err
			} else if started {
				return clientcmd.Run([]string{"-attach"}, "", d.signals, session), nil
			}
		}
		if err := client.CheckLocalPort(d.current.Address()); err != nil {
			return 1, err
		}
		args := []string{"-socks", d.current.Address(), "-stream-idle", d.current.StreamIdle.String()}
		if d.current.PoolSize > 0 {
			args = append(args, "-pool", strconv.Itoa(d.current.PoolSize))
		}
		if d.onceLink == "" {
			path := autostart.New(autostart.Options{}).FindExistingLinkFile()
			if path == "" {
				return 1, errors.New("missing or unreadable saved link, run rdp-broker setup")
			}
			args = append(args, "-link-file", path)
		}
		return clientcmd.Run(args, d.onceLink, d.signals, session), nil
	}
	return 1, errors.New("unknown connection type")
}

func (d *desktop) apply(result tui.SetupResult) error {
	next := result.Settings
	if err := next.Validate(); err != nil {
		return err
	}
	if next.Mode == profile.Client && result.Link == "" && result.Action != tui.SwitchServer {
		path := autostart.New(autostart.Options{}).FindExistingLinkFile()
		if path == "" {
			return errors.New("saved connection is unavailable")
		}
		link, _, err := cli.ResolveLink(path, "", false)
		if err != nil {
			return err
		}
		result.Link = link
	}
	// Catch port conflicts before changing a saved link, disabling a
	// registration or asking the service manager to stop a running process.
	if next.Mode == profile.Client && (d.current.Mode != profile.Client || d.current.Port != next.Port) {
		ln, err := net.Listen("tcp", next.Address())
		if err != nil {
			return fmt.Errorf("local port %d is unavailable, choose another port", next.Port)
		}
		_ = ln.Close()
	}
	next.ManagedService = next.ManagedService || d.current.ManagedService
	if result.Action == tui.SwitchServer || next.Mode == profile.Client && result.Save && d.current.Mode == profile.Client && d.onceLink == "" {
		return d.changeClient(result, next)
	}
	var resumeClient bool
	if d.current.Mode == profile.Service && next.Mode != profile.Service && hasService() {
		if err := manageService("disable", d.signals); err != nil {
			return err
		}
	}
	if d.current.Mode == profile.Client {
		if next.Mode != profile.Client && windowsClientInstalled() {
			if err := removeWindowsClient(); err != nil {
				return err
			}
		}
		live, err := liveState(d.clientState)
		if err != nil {
			return err
		}
		if live {
			resumeClient = true
			if clientcmd.Run([]string{"-stop"}, "", d.signals, nil) != 0 {
				return errors.New("could not stop the background client")
			}
		}
		if next.Mode != profile.Client {
			mgr := autostart.New(autostart.Options{})
			ctx, cancel := cli.SignalContext(d.signals)
			defer cancel()
			if status, err := mgr.Status(ctx); err == nil && status.Enabled {
				if _, err := mgr.Disable(ctx); err != nil {
					return err
				}
			}
		}
	}
	if next.Mode == profile.Service {
		if err := installService(next); err != nil {
			return err
		}
		next = installedSettings()
		next.ManagedService = true
	}
	if result.Save {
		if err := d.store.Save(next, result.Link); err != nil {
			return err
		}
		d.onceLink = ""
	} else {
		d.onceLink = result.Link
	}
	d.current = next
	if next.Mode == profile.Client && result.Save {
		var err error
		if runtime.GOOS == "windows" {
			err = d.saveWindowsClient(result.Link)
		} else {
			err = d.refreshClientRegistration(resumeClient)
		}
		if err != nil {
			return fmt.Errorf("connection saved, background setup failed: %w", err)
		}
	}
	return nil
}

// Persist and validate a client edit before disturbing an existing daemon.
// Applying a pasted replacement and selecting a saved server share the same
// rollback boundary, including any new entry in the private list.
func (d *desktop) changeClient(result tui.SetupResult, next profile.Settings) error {
	if d.current.Mode != "" && d.current.Mode != profile.Client {
		return errors.New("switch servers from a client dashboard")
	}
	previous := d.current
	d.current = next
	activate := func(link string) error {
		if result.Action != tui.SwitchServer && !previous.SameClientOptions(next) {
			return d.reconfigureClient(link)
		}
		if runtime.GOOS == "windows" {
			return d.switchWindowsServer(link)
		}
		return d.reloadClientLink()
	}
	var err error
	if result.Action == tui.SwitchServer {
		err = d.store.SwitchServer(result.Server, next, activate)
	} else {
		err = d.store.ApplyClient(next, result.Link, activate)
	}
	if err != nil {
		d.current = previous
		return err
	}
	d.onceLink = ""
	return nil
}

func (d *desktop) reconfigureClient(link string) error {
	if windowsClientInstalled() {
		return d.switchWindowsServer(link)
	}
	st, err := adminapi.LookupLiveRuntimeState(d.clientState)
	live := err == nil
	if err != nil && !errors.Is(err, adminapi.ErrNoRuntimeState) && !errors.Is(err, adminapi.ErrStaleRuntimeState) {
		return err
	}
	if live {
		if st.ExecID == "" || st.ExecID != adminapi.CurrentExecID() {
			return errors.New("stop the separately managed client before changing its settings")
		}
		if clientcmd.Run([]string{"-stop", "-state-file", d.clientState}, "", d.signals, nil) != 0 {
			return errors.New("could not stop the background client")
		}
	}
	if runtime.GOOS == "windows" {
		return d.saveWindowsClient(link)
	}
	return d.refreshClientRegistration(live)
}

// Request a graceful supervisor restart of the exact instance we checked.
// Neither a foreground session nor an unrelated daemon gets a new unit.
func (d *desktop) reloadClientLink() error {
	st, err := adminapi.LookupLiveRuntimeState(d.clientState)
	if errors.Is(err, adminapi.ErrNoRuntimeState) || errors.Is(err, adminapi.ErrStaleRuntimeState) {
		return nil
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if st.ExecID == "" || st.ExecID != adminapi.CurrentExecID() || adminapi.ValidateLoopbackAdminConfig(st.AdminAddr) != nil ||
		st.SOCKSAddr != d.current.Address() ||
		!autostart.New(autostart.Options{}).SupervisesDefaultLink(ctx, st.PID) {
		return errors.New("stop the separately managed client before switching servers")
	}
	remote, err := tui.NewRemoteClient(adminapi.ClientConfig{
		AdminAddr: st.AdminAddr, Token: st.Token, RequireHTTPS: true, CertPin: st.CertPin, ClientIdentity: st.ClientIdentity,
	})
	if err != nil {
		return errors.New("cannot verify the running client")
	}
	defer remote.Close()
	if err := remote.Shutdown(ctx, true); err != nil {
		return errors.New("could not restart the registered client")
	}
	return d.waitForReplacement(ctx, st)
}

// Only refresh an existing user registration. Saving a foreground profile
// on Unix must never opt the user in to a background service.
func (d *desktop) refreshClientRegistration(wasRunning bool) error {
	mgr := autostart.New(autostart.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, err := mgr.Status(ctx)
	if errors.Is(err, autostart.ErrUnsupported) {
		return nil
	}
	if err != nil || !status.Enabled {
		return err
	}
	mode := autostart.ModeOn
	if wasRunning {
		mode = autostart.ModeStart
	}
	_, err = mgr.Apply(ctx, d.clientRegistration(mode))
	if err != nil || !wasRunning {
		return err
	}
	return d.waitForClient(ctx)
}

func (d *desktop) clientRegistration(mode autostart.Mode) autostart.Config {
	return autostart.Config{
		Mode: mode, LinkFilePath: d.store.LinkPath(), SOCKSAddr: d.current.Address(),
		PoolSize: d.current.PoolSize, StreamIdle: d.current.StreamIdle,
	}
}

func (d *desktop) waitForClient(ctx context.Context) error {
	return d.waitForReplacement(ctx, adminapi.RuntimeState{})
}

func (d *desktop) waitForReplacement(ctx context.Context, previous adminapi.RuntimeState) error {
	watchDir := ""
	if d.clientState != "" {
		watchDir = filepath.Dir(d.clientState)
	}
	watcher := winclient.NewDirWatcher(watchDir)
	defer watcher.Close()
	for {
		st, err := adminapi.LookupLiveRuntimeState(d.clientState)
		// A supervisor can supply the same admin token on every start.
		// Identify the new process by its published lifetime instead.
		if err == nil && (previous.PID == 0 || st.PID != previous.PID || !st.StartedAt.Equal(previous.StartedAt)) {
			if previous.PID != 0 && (st.ExecID != previous.ExecID || st.SOCKSAddr != previous.SOCKSAddr) {
				return errors.New("a different background client started")
			}
			return nil
		} else if err != nil && !errors.Is(err, adminapi.ErrNoRuntimeState) && !errors.Is(err, adminapi.ErrStaleRuntimeState) {
			return err
		}
		if !watcher.Wait(ctx, 100*time.Millisecond) {
			return errors.New("the registered client did not start, check the background service")
		}
	}
}
