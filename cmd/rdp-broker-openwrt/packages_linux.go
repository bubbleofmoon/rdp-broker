package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/router"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const resumeFile = "/tmp/rdp-broker-maintenance/resume"

func installedCore() bool {
	// ValidateExecutablePath resolves symlinks and checks both parent chains.
	// check:allow-raw-executable
	current, err := os.Executable()
	if err != nil || os.Geteuid() != 0 {
		return false
	}
	path, err := securefile.ValidateExecutablePath(current)
	return err == nil && path == "/usr/bin/rdp-broker-core"
}

func maintenance(action string) error {
	if !installedCore() {
		return errors.New("run maintenance from the installed core as administrator")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	switch action {
	case "before-upgrade":
		// opkg calls the outgoing prerm first, apk calls the incoming pre-upgrade.
		// Record the actual state before either default script can stop the service.
		state, err := (router.Procd{}).Status(ctx)
		if err != nil {
			return err
		}
		intent := "stopped"
		if state.PID > 0 {
			intent = "running"
		}
		if err := securefile.WriteOwnerOnlyFile(resumeFile, []byte(intent)); err != nil {
			return router.ErrStorage
		}
		if state.PID > 0 {
			return (router.Procd{}).Stop(ctx)
		}
		return nil
	case "resume-upgrade":
		if _, err := securefile.ValidateExistingSafeDir(filepath.Dir(resumeFile)); err != nil {
			return router.ErrStorage
		}
		b, err := securefile.ReadOwnerOnlyFile(resumeFile, 16)
		if err != nil || os.Remove(resumeFile) != nil || string(b) != "running" {
			return errors.New("no running client to restore")
		}
		return nil
	case "before-remove", "uninstall":
		if err := clearOwned(ctx); err != nil {
			return err
		}
		if action == "uninstall" {
			return removePackages()
		}
		return nil
	}
	return errors.New("unsupported maintenance operation")
}

func clearOwned(ctx context.Context) error {
	api := router.Controller{Store: router.Store{Dir: router.ConfigDir}, Service: router.Procd{}, Network: router.OpenWrtPolicy{}}
	p, err := api.Store.Load()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	reply := api.Call(ctx, "forget", router.Request{Revision: p.Revision, Confirm: true})
	if reply.OK {
		_ = os.Remove(router.ConfigDir) // Only if empty.
		return nil
	}
	if reply.Error == "node_in_use" {
		return errors.New("switch devices and policies away from the RDP Broker node in PassWall before removal")
	}
	return fmt.Errorf("cannot remove the connection (%s), review LuCI first", reply.Error)
}

func removePackages() error {
	name := "/bin/opkg"
	args := []string{"remove"}
	if _, err := os.Stat("/usr/bin/apk"); err == nil {
		name = "/usr/bin/apk"
		args = []string{"--no-network", "del"}
	}
	if _, err := os.Stat("/usr/libexec/rpcd/rdp-broker"); err == nil {
		args = append(args, "luci-app-rdp-broker")
	}
	cmd := exec.Command(name, append(args, "rdp-broker-core")...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
