package servercmd

import (
	"context"
	"fmt"
	"os"

	"github.com/bubbleofmoon/rdp-broker/internal/cli"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/systemd"
)

func platformCommand(args []string) (int, bool) {
	if len(args) == 1 && args[0] == "-systemd-reload" {
		if err := systemd.Reload(); err != nil {
			fmt.Fprintln(os.Stderr, cli.SanitizeStartupError(err))
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func runSystemd(ctx context.Context, cfg server.Config, args []string) error {
	return systemd.Run(ctx, cfg, args)
}
