package tui

import (
	"strings"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Hit targets are created together with the controls. Never interpret the
// contents of logs, remote status or other untrusted text as shortcuts.
type target struct {
	x, y, w, h int
	key        string
}

type screen struct {
	rows []string
	hits []target
}

func (l screen) text() string { return strings.Join(l.rows, "\n") }

func (l *screen) add(text string) {
	l.rows = append(l.rows, strings.Split(text, "\n")...)
}

func (l *screen) hit(x, y, w, h int, key string) {
	l.hits = append(l.hits, target{x, y, w, h, key})
}

func (l *screen) place(x, y int) {
	for i := range l.hits {
		l.hits[i].x += x
		l.hits[i].y += y
	}
}

// The alternate-screen renderer drops leading lines when the terminal shrinks.
func (l *screen) fit(height int) {
	if height > 0 && len(l.rows) > height {
		offset := len(l.rows) - height
		l.rows = l.rows[offset:]
		l.place(0, -offset)
	}
}

func (l screen) at(ev tea.MouseMsg) string {
	if ev.Action != tea.MouseActionPress || ev.X < 0 || ev.Y < 0 {
		return ""
	}
	for _, r := range l.hits {
		if ev.X >= r.x && ev.X < r.x+r.w && ev.Y >= r.y && ev.Y < r.y+r.h {
			return r.key
		}
	}
	return ""
}

type control struct{ key, label string }

func (l *screen) buttons(width int, wrap bool, buttons ...control) {
	line := ""
	for _, b := range buttons {
		w := lipgloss.Width(b.label)
		if line != "" && lipgloss.Width(line)+2+w > width {
			if !wrap {
				continue
			}
			l.add(line)
			line = ""
		}
		if line != "" {
			line += "  "
		}
		l.hit(lipgloss.Width(line), len(l.rows), w, 1, b.key)
		line += b.label
	}
	l.add(line)
}

func keyFor(action string) tea.KeyMsg {
	switch action {
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "clear":
		return tea.KeyMsg{Type: tea.KeyCtrlU}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "actions":
		return tea.KeyMsg{Type: tea.KeyRight}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(action)}
}

// Every question starts with the safe choice selected. Translate only
// intentional input to the same y/n path as the original keyboard shortcuts.
type confirmation struct{ yes bool }

func (c *confirmation) answer(k tea.KeyMsg) (tea.KeyMsg, bool) {
	if k.Paste {
		return k, false
	}
	switch k.Type {
	case tea.KeyLeft, tea.KeyUp:
		c.yes = false
	case tea.KeyRight, tea.KeyDown:
		c.yes = true
	case tea.KeyTab, tea.KeyShiftTab:
		c.yes = !c.yes
	case tea.KeyEnter:
		k = keyFor("n")
		if c.yes {
			k = keyFor("y")
		}
		c.yes = false
		return k, true
	case tea.KeyEsc, tea.KeyCtrlC:
		c.yes = false
		return k, true
	case tea.KeyRunes:
		if strings.EqualFold(k.String(), "n") || strings.EqualFold(k.String(), "y") {
			c.yes = false
			return k, true
		}
	}
	return k, false
}

func (c confirmation) controls(no, yes string) []control {
	label := func(s string, active bool) string {
		if active {
			return titleStyle.Render("› " + s)
		}
		return mutedStyle.Render("  " + s)
	}
	return []control{{"n", label("[N] "+no, !c.yes)}, {"y", label("[y] "+yes, c.yes)}}
}

// Store distance from the end so a newly populated field starts at its end.
type caret int

func (c caret) split(s string) (string, string) {
	i := len(s)
	for n := c; n > 0 && i > 0; n-- {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
	}
	return s[:i], s[i:]
}

func (c caret) show(s, marker string) string {
	a, b := c.split(s)
	return a + marker + b
}

func (c caret) filterWindow(raw, safe string, width int) string {
	prefix, suffix := c.split(raw)
	var pos int
	switch {
	case suffix == "":
		pos = len(safe)
	case strings.HasPrefix(safe, prefix):
		pos = len(prefix)
	case strings.HasSuffix(safe, suffix):
		pos = len(safe) - len(suffix)
	default:
		safe = strings.Repeat("*", utf8.RuneCountInString(raw))
		pos = utf8.RuneCountInString(prefix)
	}
	before, after := safe[:pos], safe[pos:]
	room := width - 1
	left := max(room/2, room-lipgloss.Width(after))
	if skip := lipgloss.Width(before) - left; skip > 0 {
		prefix := lipgloss.NewStyle().MaxWidth(skip + 1).Render(before)
		before = strings.TrimPrefix(before, prefix)
	}
	return fitText(before+"_"+after, width)
}

func (c *caret) edit(s *string, k tea.KeyMsg) {
	before, after := c.split(*s)
	switch k.Type {
	case tea.KeyCtrlU:
		*s = ""
		*c = 0
	case tea.KeyHome:
		*c = caret(utf8.RuneCountInString(*s))
	case tea.KeyEnd:
		*c = 0
	case tea.KeyLeft:
		if before != "" {
			(*c)++
		}
	case tea.KeyRight:
		if *c > 0 {
			(*c)--
		}
	case tea.KeyBackspace:
		_, size := utf8.DecodeLastRuneInString(before)
		*s = before[:len(before)-size] + after
	case tea.KeyDelete:
		if after != "" {
			_, size := utf8.DecodeRuneInString(after)
			*s = before + after[size:]
			(*c)--
		}
	case tea.KeyRunes:
		*s = before + string(k.Runes) + after
	case tea.KeySpace:
		*s = before + " " + after
	}
}
