package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/clientcmd"
	"github.com/bubbleofmoon/rdp-broker/internal/history"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

func removeInstall(dir string, _ bool) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	store, err := profile.DefaultStore()
	if err != nil {
		return err
	}
	if syscall.Access(dir, 2) != nil {
		return errors.New("this installation is not writable by the current user")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	mgr := autostart.New(autostart.Options{})
	if _, err := mgr.Status(ctx); err != nil {
		return err
	}

	// Never stop another copy just because it happens to use the same
	// default state directory. A foreground server has its own lifetime.
	for _, name := range []string{adminapi.ServerStateFile, adminapi.ClientStateFile} {
		file, err := adminapi.DefaultStatePath(name)
		if err != nil {
			return err
		}
		st, err := adminapi.LookupLiveRuntimeState(file)
		if errors.Is(err, adminapi.ErrNoRuntimeState) || errors.Is(err, adminapi.ErrStaleRuntimeState) {
			continue
		}
		if err != nil {
			return err
		}
		if name == adminapi.ServerStateFile || st.ExecID == "" || st.ExecID != adminapi.CurrentExecID() {
			return errors.New("stop the other running installation before removing this terminal client")
		}
		if clientcmd.Run([]string{"-stop", "-state-file", file}, "", nil, nil) != 0 {
			return errors.New("could not stop the running client, installation retained")
		}
	}
	if err := mgr.RemoveLoginAgent(ctx); err != nil {
		return err
	}
	library := filepath.Join(home, "Library")
	groups := []struct {
		path  string
		files []string
	}{
		{store.ServerDir(), []string{"psk", "rdp-broker-cert.pem", "rdp-broker-key.pem", "replay.log", "replay.log.lock"}},
		{store.Dir, []string{"client.link", "settings.json", "settings.lock", history.FileName, history.FileName + ".lock"}},
		{filepath.Join(library, "Application Support", "rdp-broker"), []string{"client.link"}},
		{filepath.Join(library, "Caches", "rdp-broker"), []string{"update-check.json"}},
		{filepath.Join(library, "Logs"), []string{"rdp-broker-client.err.log", "rdp-broker-client.out.log"}},
	}
	for _, group := range groups {
		if err := removeMacFiles(group.path, group.files); err != nil {
			return err
		}
	}
	return removeUserFiles("--finish-mac-uninstall", dir)
}

func removeMacFiles(dir string, names []string) error {
	safe, err := securefile.ValidateExistingSafeDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(safe)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range names {
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		raw, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || raw.Nlink != 1 || raw.Uid != uint32(os.Geteuid()) {
			continue
		}
		if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
