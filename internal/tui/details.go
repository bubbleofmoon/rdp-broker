package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

type dashboardPanel uint8

const (
	overview dashboardPanel = iota
	detailsPanel
	helpPanel
)

func fitText(text string, width int) string {
	if width <= 0 {
		return ""
	}
	if width == 1 && lipgloss.Width(text) > 1 {
		return "…"
	}
	if lipgloss.Width(text) <= width {
		return text
	}
	return lipgloss.NewStyle().MaxWidth(width-1).Render(text) + "…"
}

func (s dashboardShell) heading(role, build, running string, unified, attached bool, badges ...string) string {
	if attached && strings.TrimSpace(running) != "" || strings.TrimSpace(build) == "" {
		build = running
	}
	if strings.TrimSpace(build) == "" {
		build = version.Version
	}
	name := "rdp-broker-" + strings.ToLower(role)
	if unified {
		name = "rdp-broker · " + role
	}
	width := s.innerWidth() + 2
	mode := mutedStyle.Render("FOREGROUND")
	if attached {
		mode = badgeAttachStyle.Render("ATTACH")
	}
	room := width - lipgloss.Width(name+mode) - 5
	var line string
	if room > 0 {
		build = fitText(obs.SanitizeTerminal(strings.TrimSpace(build)), room)
		line = titleStyle.Render(fmt.Sprintf("%s (%s)", name, build)) + "  " + mode
	} else {
		line = titleStyle.Render(name) + "  " + mode
	}
	if s.privacy {
		badges = append(badges, badgePrivacyStyle.Render("PRIVACY ON"))
	}
	var rows []string
	for _, badge := range append(badges, s.update.headerBadge()) {
		if badge == "" {
			continue
		}
		if lipgloss.Width(line+"  "+badge) > width {
			rows = append(rows, line)
			line = fitText(badge, width)
		} else {
			line += "  " + badge
		}
	}
	return strings.Join(append(rows, line), "\n")
}

func (s dashboardShell) shortcuts(actions []control) []string {
	lines := []string{"  Arrows  Actions · type to filter · Enter opens", "  Mouse   Click a control or scroll logs"}
	for _, item := range actions {
		label := item.label
		switch item.key {
		case "b":
			label = "Toggle start on boot"
		case "v":
			label += " · m masks or reveals, h edits host"
		case "p":
			label += " · scroll with arrows or PgUp/PgDn"
		case "q":
			if label == "Detach" {
				label = fmt.Sprintf("Detach TUI without stopping the %s", s.update.role)
			} else {
				label += " · stop foreground process"
			}
			label += " · Ctrl+C"
		case "Q":
			label += " · confirmation required"
		case ",":
			label += " · update or uninstall"
		}
		lines = append(lines, fmt.Sprintf("  %-7s %s", item.key, label))
	}
	return lines
}

type panelLayout struct {
	header, title string
	commands      []control
	visible       []string
	page, pages   int
}

func (s dashboardShell) paginate(header string, rows []string, commands []control) panelLayout {
	if banner := s.renderUpdateBanner(s.innerWidth()); banner != "" {
		header += "\n" + banner
	}
	p := panelLayout{header: header, title: "Details", commands: commands}
	reserve := 0
	if s.panel == helpPanel {
		p.title = "Keybindings"
		rows = s.shortcuts(commands)
		reserve = minLogBoxLines
	}
	body := lipgloss.NewStyle().Width(s.innerWidth() + 2).Render(strings.Join(rows, "\n"))
	lines := strings.Split(body, "\n")
	size := max(1, s.height-lipgloss.Height(header)-3-reserve)
	p.pages = (len(lines) + size - 1) / size
	p.page = min(s.panelPage, p.pages-1)
	p.visible = lines[p.page*size : min((p.page+1)*size, len(lines))]
	return p
}

func (s *dashboardShell) clampPanelPage(layout func() panelLayout) {
	if s.panel != overview && s.panelPage > 0 {
		s.panelPage = layout().page
	}
}

func (s dashboardShell) panelScreen(p panelLayout, redactor *obs.Redactor) screen {
	if s.palette.open {
		return s.actionScreen(p.commands, []string{p.header}, redactor)
	}
	var l screen
	l.add(p.header)
	label := p.title
	controls := []control{{"esc", "[Esc] back"}}
	if p.pages > 1 {
		label += fmt.Sprintf("   %d/%d", p.page+1, p.pages)
		controls = append(controls, control{"tab", "[Tab] next page"})
	}
	l.add(titleStyle.Render(label))
	l.hit(0, len(l.rows), s.width, len(p.visible), "pages")
	l.rows = append(l.rows, p.visible...)
	if s.panel == helpPanel {
		log := s.renderLogPanel(redactor, s.innerWidth(), max(minLogBoxLines, s.height-len(l.rows)-2))
		l.hit(0, len(l.rows), s.width, lipgloss.Height(log), "logs")
		l.add(log)
		for _, c := range p.commands {
			if c.key == "b" {
				controls = append(controls, control{"b", "[b] boot"})
				break
			}
		}
	}
	for len(l.rows) < s.height-2 {
		l.add("")
	}
	l.buttons(s.innerWidth()+2, false, append(controls, control{"actions", "[←→] Actions"}, control{"x", "[x] privacy"})...)
	if msg := s.footerMessage("", redactor, s.innerWidth()); msg != "" {
		l.add(msg)
	}
	l.fit(s.height)
	return l
}
