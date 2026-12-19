//go:build !linux

package servercmd

import (
	"context"
	"errors"

	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

func platformCommand([]string) (int, bool) { return 0, false }

func runSystemd(context.Context, server.Config, []string) error {
	return errors.New("-systemd is only available on Linux")
}
