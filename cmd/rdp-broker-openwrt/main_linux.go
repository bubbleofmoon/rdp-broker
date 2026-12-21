// A small, supervised entry point for the router package. Only startup
// reads the root-owned configuration. All networking runs as rdpbroker.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/router"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "rdp-broker:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "list" {
		return json.NewEncoder(os.Stdout).Encode(router.Methods())
	}
	if len(args) == 2 && args[0] == "call" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		api := router.Controller{Store: router.Store{Dir: router.ConfigDir}, Service: router.Procd{}, Network: router.OpenWrtPolicy{}}
		_, err := os.Stdout.Write(api.Handle(ctx, args[1], os.Stdin))
		return err
	}
	if len(args) == 2 && args[0] == "uninstall" && args[1] == "--yes" {
		return maintenance("uninstall")
	}
	if len(args) != 1 {
		return errors.New("use run, status, version or uninstall")
	}
	store := router.Store{Dir: router.ConfigDir}
	switch args[0] {
	case "uninstall":
		fmt.Print("Stop the router client and remove its saved connection, unused PassWall node and packages? [y/N] ")
		var reply string
		if _, err := fmt.Scanln(&reply); err != nil || (reply != "Y" && reply != "y") {
			return nil
		}
		return maintenance("uninstall")
	case "before-upgrade", "resume-upgrade", "before-remove":
		return maintenance(args[0])
	case "version":
		fmt.Println(version.Format("rdp-broker-core"))
		return nil
	case "run":
		cfg, err := store.Load()
		if err != nil {
			return router.ErrStorage
		}
		if err = asServiceUser(); err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return router.Run(ctx, cfg, router.StateFile)
	case "status":
		if err := asServiceUser(); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		status, err := router.ReadStatus(ctx, router.StateFile)
		if err != nil {
			return router.ErrStatus
		}
		return json.NewEncoder(os.Stdout).Encode(status)
	case "boot-enabled":
		p, err := store.Load()
		if err != nil || !p.Boot {
			return errors.New("automatic startup is off")
		}
		return nil
	default:
		return errors.New("unknown router command")
	}
}

// Go's Linux credential setters apply to all runtime threads in the
// statically linked build. Never keep root or inherited group privileges.
func asServiceUser() error {
	const name = "rdpbroker"
	failure := errors.New("check the router service account")
	u, err := user.Lookup(name)
	if err != nil {
		return failure
	}
	uid, e1 := strconv.Atoi(u.Uid)
	gid, e2 := strconv.Atoi(u.Gid)
	if e1 != nil || e2 != nil || uid <= 0 || gid <= 0 {
		return failure
	}
	if os.Geteuid() == 0 {
		if syscall.Setgroups(nil) != nil || syscall.Setgid(gid) != nil || syscall.Setuid(uid) != nil {
			return failure
		}
	}
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != gid || os.Getegid() != gid {
		return failure
	}
	return nil
}
