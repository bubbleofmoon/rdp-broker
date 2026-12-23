package main

import (
	"context"
	"errors"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/clientcmd"
)

func removeInstall(dir string, _ bool) error {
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
	return removeUserFiles("--finish-mac-uninstall", dir)
}
