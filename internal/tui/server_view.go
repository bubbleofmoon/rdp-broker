package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// View renders the full interactive server CLI dashboard.
func (m ServerModel) View() string {
	if m.menu != nil {
		return m.menu.View()
	}
	innerW := m.innerWidth()
	redactor := m.redactor()
	snap := m.snap.Redacted(redactor, m.privacy)

	var sections []string
	sections = append(sections, m.renderHeader(snap, innerW))
	if m.disconnected {
		sections = append(sections, m.renderDisconnectedBanner(redactor, innerW))
	}
	if updBanner := m.renderUpdateBanner(innerW); updBanner != "" {
		sections = append(sections, updBanner)
	}
	sections = append(sections, m.renderTelemetry(snap, innerW))
	if m.showLinkDrawer {
		sections = append(sections, m.renderLinkDrawer(redactor, innerW))
	}
	if m.showHelp {
		sections = append(sections, m.renderHelpOverlay(innerW))
	}

	sections = append(sections, m.renderLogPanel(redactor, innerW, m.logBoxLines(sections)))
	sections = append(sections, m.renderFooter(redactor, innerW))

	return strings.Join(sections, "\n")
}

func (m ServerModel) renderHeader(snap server.ServerStatusSnapshot, innerW int) string {
	attach := m.backend.AttachMode()
	ver := strings.TrimSpace(m.opts.Version)
	if attach && strings.TrimSpace(snap.Version) != "" {
		ver = strings.TrimSpace(snap.Version)
	}
	if ver == "" {
		ver = strings.TrimSpace(snap.Version)
	}
	if ver == "" {
		ver = version.Version
	}
	lvl := emptyDash(snap.LogLevel)
	pubHost := emptyDash(snap.PublicHost)
	if m.hostOverride != "" {
		if m.privacy {
			pubHost = m.redactor().MaskHost(m.hostOverride)
		} else {
			pubHost = m.hostOverride
		}
	}

	top := titleStyle.Render(fmt.Sprintf("rdp-broker-server (%s)", obs.SanitizeTerminal(ver)))
	if m.opts.Unified {
		top = titleStyle.Render(fmt.Sprintf("rdp-broker · Server (%s)", obs.SanitizeTerminal(ver)))
	}
	if attach {
		top += " " + badgeAttachStyle.Render("ATTACH")
	}
	if m.privacy {
		top += " " + badgePrivacyStyle.Render("PRIVACY ON")
	}
	if badge := m.update.headerBadge(); badge != "" {
		top += " " + badge
	}
	top += fmt.Sprintf("  listen=%s  public=%s  log=%s  uptime=%s",
		obs.SanitizeTerminal(emptyDash(snap.ListenAddr)), obs.SanitizeTerminal(pubHost), obs.SanitizeTerminal(lvl), formatUptime(snap.UptimeSeconds))

	expiry := "-"
	if !snap.CertNotAfter.IsZero() {
		expiry = snap.CertNotAfter.UTC().Format("2006-01-02")
	}
	sub := fmt.Sprintf("pin=%s  expires=%s", obs.SanitizeTerminal(emptyDash(snap.CertPin)), expiry)

	return truncateANSI(top, innerW+2) + "\n" + truncateRunes(sub, innerW+2)
}

func (m ServerModel) renderDisconnectedBanner(redactor *obs.Redactor, innerW int) string {
	title := lipgloss.NewStyle().Bold(true).Foreground(colorDanger).Render("✖ SERVER DISCONNECTED (retrying...)")
	lines := []string{title}
	if msg := strings.TrimSpace(m.disconnectErr); msg != "" {
		if redactor != nil {
			msg = redactor.StripSecrets(msg)
			if m.privacy {
				msg = redactor.PrivacyText(msg)
			}
		}
		lines = append(lines, wrapLines("Last error: ", obs.SanitizeTerminal(msg), innerW, maxWrapLines)...)
	}
	return boxStyle.BorderForeground(colorDanger).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (m ServerModel) renderTelemetry(snap server.ServerStatusSnapshot, innerW int) string {
	sparkW := min(20, max(8, innerW/5))
	sessSpark := m.sessionHist.render(sparkW)

	borderColor := colorSuccess
	badge := lipgloss.NewStyle().Bold(true).Foreground(colorSuccess).Render("● LISTENING")
	if m.disconnected {
		borderColor = colorDanger
		badge = lipgloss.NewStyle().Bold(true).Foreground(colorDanger).Render("○ DISCONNECTED")
	}
	line1 := fmt.Sprintf("%s   active_sessions=%d %s   pending=%d/%d   fallback=%d/%d   egress_blocked=%d",
		badge,
		snap.ActiveSessions, sessSpark,
		snap.PendingConns.InUse, snap.PendingConns.Capacity,
		snap.FallbackConns.InUse, snap.FallbackConns.Capacity,
		snap.EgressBlocked,
	)
	line2 := fmt.Sprintf("Decoy splices: total=%d  non_tls=%d  malformed=%d  failed_knock=%d",
		snap.DecoySplices.Total,
		snap.DecoySplices.NonTLSX224,
		snap.DecoySplices.MalformedHello,
		snap.DecoySplices.FailedKnock,
	)
	line3 := fmt.Sprintf("Knocks:        ok=%d  hmac=%d  skew=%d  replay=%d  persist=%d",
		snap.Knocks.OK,
		snap.Knocks.InvalidHMAC,
		snap.Knocks.ClockSkew,
		snap.Knocks.Replay,
		snap.Knocks.PersistError,
	)

	content := strings.Join([]string{
		truncateANSI(line1, innerW),
		truncateRunes(line2, innerW),
		truncateRunes(line3, innerW),
	}, "\n")
	return boxStyle.BorderForeground(borderColor).Width(innerW + 2).Render(content)
}

func (m ServerModel) renderLinkDrawer(redactor *obs.Redactor, innerW int) string {
	var lines []string
	hint := "[v/Esc close | m reveal/mask | c copy | h host]"
	if m.hostEditing {
		hint = "[Enter generate | Esc cancel]"
	}
	lines = append(lines, titleStyle.Render("Connection Link")+"  "+mutedStyle.Render(hint))

	if m.hostEditing {
		shownHost := obs.SanitizeTerminal(m.hostInput)
		if m.privacy {
			shownHost = strings.Repeat("*", len([]rune(shownHost)))
		}
		lines = append(lines, fmt.Sprintf("Public host[:port]: %s_", shownHost))
		if m.linkError != "" {
			lines = append(lines, formatDrawerError(m.linkError, redactor, m.privacy, innerW)...)
		}
		return boxStyle.BorderForeground(colorBrand).Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}

	if m.linkError != "" {
		lines = append(lines, formatDrawerError(m.linkError, redactor, m.privacy, innerW)...)
		return boxStyle.BorderForeground(colorDanger).Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}

	if m.generatedLink == "" {
		lines = append(lines, mutedStyle.Render("Generating connection link..."))
		return boxStyle.BorderForeground(colorBrand).Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}

	if m.linkRevealed && !m.privacy {
		lines = append(lines, lipgloss.NewStyle().Foreground(colorWarning).Render("UNMASKED (press m or Esc to mask):"))
		lines = append(lines, obs.SanitizeTerminal(m.generatedLink))
	} else {
		lines = append(lines, mutedStyle.Render("MASKED (press m to reveal, c to copy via OSC 52):"))
		lines = append(lines, obs.SanitizeTerminal(maskConnectionLink(m.generatedLink, redactor, m.privacy)))
	}

	return boxStyle.BorderForeground(colorBrand).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func formatDrawerError(errText string, redactor *obs.Redactor, privacy bool, innerW int) []string {
	if redactor != nil {
		errText = redactor.RedactText(errText, privacy)
	}
	return wrapStyledLines("Error: ", obs.SanitizeTerminal(errText), innerW, maxWrapLines, lipgloss.NewStyle().Foreground(colorDanger))
}

func maskConnectionLink(raw string, redactor *obs.Redactor, privacy bool) string {
	parsed, err := proto.ParseConnectionLink(raw)
	if err != nil {
		return obs.RedactedPlaceholder
	}
	hostPort := parsed.ServerAddr
	pin := ""
	if len(parsed.CertPins) > 0 {
		pin = parsed.CertPins[0].String()
	}
	if privacy {
		if redactor == nil {
			redactor = &obs.Redactor{}
		}
		hostPort = redactor.MaskHost(hostPort)
		if pin != "" {
			pin = redactor.MaskCertPin(pin)
		}
	}
	if pin != "" {
		return fmt.Sprintf("%s://********@%s?pin=%s", proto.LinkScheme, hostPort, pin)
	}
	return fmt.Sprintf("%s://********@%s", proto.LinkScheme, hostPort)
}

func (m ServerModel) renderHelpOverlay(innerW int) string {
	quitHelp := "  q       Stop server and quit (Ctrl+C also stops cleanly)"
	if m.backend.AttachMode() {
		quitHelp = "  q       Detach TUI without stopping the server (Ctrl+C also detaches)"
	}
	lines := []string{
		titleStyle.Render("Keybindings") + "  " + mutedStyle.Render("[? or Esc to close]"),
		"  c       Copy one-line connection link to clipboard (OSC 52)",
		"  v       Toggle masked-by-default connection link drawer (m reveal, h host)",
		"  l       Toggle log level (info <-> debug)",
		"  u       Check for updates / install newer GitHub release",
		"  /       Filter live logs (Enter apply, Esc clear)",
		"  p       Pause / resume log scroll (Up/Down/PgUp/PgDn while paused)",
		"  x       Toggle privacy redaction (masks listen/public host, cert pin, logs)",
		"  ?       Toggle this help overlay",
		quitHelp,
	}
	if m.settings != nil {
		lines = append(lines, "  ,       Settings, change host or port, update, uninstall")
	}
	return m.renderHelpBox(innerW, lines)
}

func (m ServerModel) renderFooter(redactor *obs.Redactor, innerW int) string {
	keys := "[c] copy link [v] view link [l] log [u] update [x] privacy [/] filter [p] pause [?] help [q] quit"
	if m.backend.AttachMode() {
		keys = "[c] copy link [v] view link [l] log [u] update [x] privacy [/] filter [p] pause [?] help [q] detach"
		if len([]rune(keys)) > innerW+2 {
			keys = "[q] detach [c] copy link [v] view link [l] log [u] update [x] privacy [/] filter [p] pause [?] help"
		}
	} else if len([]rune(keys)) > innerW+2 {
		keys = "[q] quit [c] copy link [v] view link [l] log [u] update [x] privacy [/] filter [p] pause [?] help"
	}
	return m.renderFooterBar(keys, m.update.confirmPrompt(), redactor, innerW)
}

func formatUptime(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	return (time.Duration(sec) * time.Second).String()
}
