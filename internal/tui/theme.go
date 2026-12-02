package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// Fluent 2-aligned semantic color tokens with light/dark terminal adaptation.
// Lip Gloss automatically downsamples hex colors on 256/16-color terminals and
// strips ANSI styling when NO_COLOR is set.
var (
	colorBrand    = lipgloss.AdaptiveColor{Light: "#0F6CBD", Dark: "#479EF5"}
	colorSuccess  = lipgloss.AdaptiveColor{Light: "#107C10", Dark: "#54B054"}
	colorWarning  = lipgloss.AdaptiveColor{Light: "#8A4B08", Dark: "#FAA06B"}
	colorDanger   = lipgloss.AdaptiveColor{Light: "#C50F1F", Dark: "#F1707B"}
	colorText     = lipgloss.AdaptiveColor{Light: "#242424", Dark: "#F0F0F0"}
	colorMuted    = lipgloss.AdaptiveColor{Light: "#616161", Dark: "#A0A0A0"}
	colorBorder   = lipgloss.AdaptiveColor{Light: "#D1D1D1", Dark: "#4D4D4D"}
	colorOnAccent = lipgloss.AdaptiveColor{Light: "#FFFFFF", Dark: "#141414"}

	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(colorBrand)
	mutedStyle = lipgloss.NewStyle().Foreground(colorMuted)
	boxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorBorder).Padding(0, 1)

	badgePrivacyStyle = lipgloss.NewStyle().Bold(true).Foreground(colorOnAccent).Background(colorWarning).Padding(0, 1)
	badgeAttachStyle  = lipgloss.NewStyle().Bold(true).Foreground(colorOnAccent).Background(colorBrand).Padding(0, 1)
	badgeUpdateStyle  = lipgloss.NewStyle().Foreground(colorWarning)

	toastOKStyle       = lipgloss.NewStyle().Foreground(colorSuccess)
	toastProgressStyle = lipgloss.NewStyle().Foreground(colorBrand)
	toastErrStyle      = lipgloss.NewStyle().Foreground(colorDanger).Bold(true)
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func spinnerGlyph(frame int) string {
	n := len(spinnerFrames)
	idx := ((frame % n) + n) % n
	return spinnerFrames[idx]
}

// formatWaitElapsed returns " (Ns)" only once a wait exceeds 1 second, matching
// Fluent 2 Wait UX guidance to avoid noisy counters for sub-second waits.
func formatWaitElapsed(startedAt, now time.Time) string {
	if startedAt.IsZero() || now.IsZero() {
		return ""
	}
	d := now.Sub(startedAt)
	if d < time.Second {
		return ""
	}
	return fmt.Sprintf(" (%ds)", int(d/time.Second))
}

func renderProgressBar(current, total, width int) string {
	if total < 1 {
		total = 1
	}
	if current < 0 {
		current = 0
	} else if current > total {
		current = total
	}
	if width < 4 {
		width = 4
	}
	filled := (current * width) / total
	if filled < 0 {
		filled = 0
	} else if filled > width {
		filled = width
	}
	return fmt.Sprintf("[%s%s] %d/%d", strings.Repeat("█", filled), strings.Repeat("░", width-filled), current, total)
}

// wrapLines word-wraps prefix+text to width without dropping words, splitting
// oversized unspaced tokens (such as hashes or URLs) across lines and capping
// output at maxLines when maxLines > 0.
func wrapLines(prefix, text string, width, maxLines int) []string {
	if width < 1 {
		width = 1
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		if prefix == "" {
			return nil
		}
		return []string{truncateRunes(prefix, width)}
	}

	prefixRunes := []rune(prefix)
	if len(prefixRunes) >= width && prefix != "" && width > 4 {
		prefixRunes = []rune(truncateRunes(prefix, width))
	}

	contWidth := min(len(prefixRunes), 8)
	if width <= contWidth+8 {
		contWidth = min(len(prefixRunes), 2)
	}
	if width <= contWidth+2 {
		contWidth = 0
	}
	contPrefix := strings.Repeat(" ", contWidth)

	var lines []string
	cur := append([]rune(nil), prefixRunes...)
	hasWordOnLine := false

	pushLine := func() {
		lines = append(lines, string(cur))
		cur = []rune(contPrefix)
		hasWordOnLine = false
	}

	for _, w := range words {
		wr := []rune(w)
		for len(wr) > 0 {
			needSpace := 0
			if hasWordOnLine {
				needSpace = 1
			}
			avail := width - len(cur) - needSpace
			if avail <= 0 {
				if hasWordOnLine {
					pushLine()
					continue
				}
				if len(cur) > len([]rune(contPrefix)) {
					pushLine()
					continue
				}
				avail = 1
			}

			if len(wr) <= avail {
				if needSpace == 1 {
					cur = append(cur, ' ')
				}
				cur = append(cur, wr...)
				hasWordOnLine = true
				wr = nil
				continue
			}

			if hasWordOnLine {
				pushLine()
				continue
			}

			take := avail
			if take > len(wr) {
				take = len(wr)
			}
			cur = append(cur, wr[:take]...)
			wr = wr[take:]
			hasWordOnLine = true
			if len(wr) > 0 {
				pushLine()
			}
		}
	}
	if hasWordOnLine || len(lines) == 0 {
		lines = append(lines, string(cur))
	}

	if maxLines > 0 && len(lines) > maxLines {
		lines = lines[:maxLines]
		lines[maxLines-1] = truncateRunes(lines[maxLines-1]+"…", width)
	}
	return lines
}

func wrapStyledLines(prefix, text string, width, maxLines int, style lipgloss.Style) []string {
	wrapped := wrapLines(prefix, text, width, maxLines)
	for i, ln := range wrapped {
		wrapped[i] = style.Render(ln)
	}
	return wrapped
}
