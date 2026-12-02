// Package tui implements the pure-Go Bubble Tea + Lip Gloss interactive CLI
// dashboards for rdp-broker-client and rdp-broker-server.
package tui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mattn/go-isatty"
)

// Mode controls when rdp-broker binaries launch the interactive CLI TUI.
type Mode string

const (
	ModeAuto Mode = "auto"
	ModeOn   Mode = "on"
	ModeOff  Mode = "off"
)

// ParseMode validates and normalizes a -tui CLI flag value ("auto", "on", or "off").
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(ModeAuto):
		return ModeAuto, nil
	case string(ModeOn):
		return ModeOn, nil
	case string(ModeOff):
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid tui mode %q (want auto, on, or off)", raw)
	}
}

// ShouldEnableTUI decides whether the interactive TUI should run given the
// configured mode and output writers. Under ModeAuto, both stdout and stderr
// must be interactive terminals, INVOCATION_ID must be unset (not under systemd),
// and TERM must not be "dumb".
func ShouldEnableTUI(mode Mode, stdout, stderr io.Writer) bool {
	return shouldEnableTUI(mode, isTerminalWriter(stdout) && isTerminalWriter(stderr))
}

func shouldEnableTUI(mode Mode, isTTY bool) bool {
	switch mode {
	case ModeOn:
		return true
	case ModeOff:
		return false
	case ModeAuto:
		if !isTTY {
			return false
		}
		if strings.TrimSpace(os.Getenv("INVOCATION_ID")) != "" {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
			return false
		}
		return true
	default:
		return false
	}
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	fd := f.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}
