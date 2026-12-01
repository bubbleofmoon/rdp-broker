// Package tui implements the pure-Go Bubble Tea + Lip Gloss interactive CLI
// dashboard for rdp-broker-client.
package tui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mattn/go-isatty"
)

// Mode controls when rdp-broker-client launches the interactive CLI TUI.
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
// must be interactive terminals; piped or redirected runs fall back cleanly to
// plain structured logs.
func ShouldEnableTUI(mode Mode, stdout, stderr io.Writer) bool {
	switch mode {
	case ModeOn:
		return true
	case ModeOff:
		return false
	case ModeAuto:
		return isTerminalWriter(stdout) && isTerminalWriter(stderr)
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
