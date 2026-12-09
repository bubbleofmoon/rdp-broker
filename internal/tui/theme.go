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
	badgeBootStyle    = lipgloss.NewStyle().Foreground(colorSuccess)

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

// maxWrapLines caps wrapped banner, drawer, and remediation line blocks so
// oversized error text cannot crowd out the dashboard log pane.
const maxWrapLines = 4

type wrappedLine struct {
	prefix  string
	prefixW int
	body    string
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
	return wrapWordsWithPrefix(string(prefixRunes), len(prefixRunes), words, width, maxLines)
}

// wrapBadgeLines styles badgeText as its own unit alongside word-wrapping text
// to width, reserving the badge's visual width on the first line (or placing
// the badge on its own line when width cannot fit badge + space + first word).
func wrapBadgeLines(badgeText string, badgeStyle lipgloss.Style, text string, width, maxLines int) []string {
	if width < 1 {
		width = 1
	}
	badgeRunes := []rune(badgeText)
	if len(badgeRunes) > width {
		badgeText = truncateRunes(badgeText, width)
		badgeRunes = []rune(badgeText)
	}
	badge := badgeStyle.Render(badgeText)
	badgeWidth := len(badgeRunes)

	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{badge}
	}
	if badgeWidth+1+len([]rune(words[0])) > width {
		if maxLines == 1 {
			return []string{badge}
		}
		remMax := 0
		if maxLines > 1 {
			remMax = maxLines - 1
		}
		return append([]string{badge}, wrapWordsWithPrefix("", 0, words, width, remMax)...)
	}
	return wrapWordsWithPrefix(badge+" ", badgeWidth+1, words, width, maxLines)
}

func wrapWordsWithPrefix(prefix string, prefixW int, words []string, width, maxLines int) []string {
	if width < 1 {
		width = 1
	}
	contWidth := min(prefixW, 8)
	if width <= contWidth+8 {
		contWidth = min(prefixW, 2)
	}
	if width <= contWidth+2 {
		contWidth = 0
	}
	contPrefix := strings.Repeat(" ", contWidth)

	var lines []wrappedLine
	curPrefix := prefix
	curPrefixW := prefixW
	var curBody []rune
	hasWordOnLine := false

	pushLine := func() {
		lines = append(lines, wrappedLine{
			prefix:  curPrefix,
			prefixW: curPrefixW,
			body:    string(curBody),
		})
		curPrefix = contPrefix
		curPrefixW = contWidth
		curBody = nil
		hasWordOnLine = false
	}

	for _, w := range words {
		wr := []rune(w)
		for len(wr) > 0 {
			needSpace := 0
			if hasWordOnLine {
				needSpace = 1
			}
			avail := width - (curPrefixW + len(curBody)) - needSpace
			if avail <= 0 {
				if hasWordOnLine {
					pushLine()
					continue
				}
				if curPrefixW+len(curBody) > contWidth {
					pushLine()
					continue
				}
				avail = 1
			}

			if len(wr) <= avail {
				if needSpace == 1 {
					curBody = append(curBody, ' ')
				}
				curBody = append(curBody, wr...)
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
			curBody = append(curBody, wr[:take]...)
			wr = wr[take:]
			hasWordOnLine = true
			if len(wr) > 0 {
				pushLine()
			}
		}
	}
	if hasWordOnLine || len(lines) == 0 {
		lines = append(lines, wrappedLine{
			prefix:  curPrefix,
			prefixW: curPrefixW,
			body:    string(curBody),
		})
	}

	if maxLines > 0 && len(lines) > maxLines {
		lines = lines[:maxLines]
		last := &lines[maxLines-1]
		if last.prefixW >= width {
			last.prefix = truncateRunes(last.prefix+"…", width)
			last.body = ""
		} else {
			last.body = truncateRunes(last.body+"…", width-last.prefixW)
		}
	}

	out := make([]string, len(lines))
	for i, ln := range lines {
		out[i] = ln.prefix + ln.body
	}
	return out
}

func wrapStyledLines(prefix, text string, width, maxLines int, style lipgloss.Style) []string {
	wrapped := wrapLines(prefix, text, width, maxLines)
	for i, ln := range wrapped {
		wrapped[i] = style.Render(ln)
	}
	return wrapped
}
