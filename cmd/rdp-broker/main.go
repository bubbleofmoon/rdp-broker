// Command rdp-broker runs both sides of a connection from one executable.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/clientcmd"
	"github.com/bubbleofmoon/rdp-broker/internal/servercmd"
	"github.com/bubbleofmoon/rdp-broker/internal/tui"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
	"github.com/mattn/go-isatty"
)

const usage = `rdp-broker

  rdp-broker                Open the dashboard or set up a connection
  rdp-broker setup          Import a link or create a server
  rdp-broker update         Install the latest verified release
  rdp-broker uninstall      Remove this installation, settings and keys
  rdp-broker version        Show build information

Advanced options are listed by "rdp-broker client -help" and "rdp-broker server -help".`

func main() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	code, err := run(os.Args[1:], signals)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rdp-broker:", cli.SanitizeStartupError(err))
		code = 1
	}
	os.Exit(code)
}

func run(args []string, signals <-chan os.Signal) (int, error) {
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if name == "rdp-broker-server" {
		return servercmd.Run(args, "", nil, signals, nil), nil
	}
	if name == "rdp-broker-client" && len(args) > 0 {
		return clientcmd.Run(args, "", signals, nil), nil
	}
	if len(args) == 1 {
		switch args[0] {
		case "-version", "--version", "version":
			fmt.Println(version.Format("rdp-broker"))
			return 0, nil
		case "-h", "--help", "-help", "help":
			fmt.Println(usage)
			return 0, nil
		}
	}
	// The Mac and Windows installers need a read-only signature check. Their
	// pinned verifier must not touch the installation or any user state.
	if len(args) == 0 || args[0] != "-verify-release" {
		updater.CleanupOldBinary("")
	}
	if code, handled, err := platformCommand(args, signals); handled {
		return code, err
	}
	setup := false
	if len(args) > 0 {
		switch args[0] {
		case "client":
			return clientcmd.Run(args[1:], "", signals, nil), nil
		case "server":
			return servercmd.Run(args[1:], "", nil, signals, nil), nil
		case "setup":
			if len(args) != 1 {
				return 1, errors.New("usage: rdp-broker setup")
			}
			setup = true
		case "uninstall":
			if len(args) > 2 || (len(args) == 2 && args[1] != "--yes") {
				return 1, errors.New("usage: rdp-broker uninstall [--yes]")
			}
			return 0, confirmUninstall(len(args) == 2)
		case "update", "-update", "--update":
			if len(args) != 1 {
				return 1, errors.New("usage: rdp-broker update")
			}
			if serviceDefault() {
				return 0, manageService("update", signals)
			}
			return clientcmd.Run([]string{"-update"}, "", signals, nil), nil
		default:
			if isServerFlag(args[0]) {
				return servercmd.Run(args, "", nil, signals, nil), nil
			}
			if !strings.HasPrefix(args[0], "-") {
				return 1, errors.New("unknown command, see rdp-broker help")
			}
			// Existing start-on-boot adapters invoke -daemon and -stop
			// directly, even after resolving an executable symlink.
			return clientcmd.Run(args, "", signals, nil), nil
		}
	}
	if !isatty.IsTerminal(os.Stdin.Fd()) || !tui.ShouldEnableTUI(tui.ModeAuto, os.Stdout, os.Stderr) {
		if !setup && os.Getenv(cli.EnvLink) != "" {
			return clientcmd.Run(nil, "", signals, nil), nil
		}
		return 1, errors.New("open an interactive terminal for setup or use rdp-broker help for headless options")
	}
	return dashboard(setup, signals)
}

func isServerFlag(arg string) bool {
	if !strings.HasPrefix(arg, "-") {
		return false
	}
	name := strings.TrimPrefix(arg, "-")
	if strings.HasPrefix(name, "-") {
		name = name[1:]
	}
	if idx := strings.IndexByte(name, '='); idx >= 0 {
		name = name[:idx]
	}
	switch name {
	case "systemd", "systemd-reload", "print-link", "listen", "public-host":
		return true
	}
	return false
}

func liveState(path string) (bool, error) {
	_, err := adminapi.LookupLiveRuntimeState(path)
	if errors.Is(err, adminapi.ErrNoRuntimeState) || errors.Is(err, adminapi.ErrStaleRuntimeState) {
		return false, nil
	}
	return err == nil, err
}
