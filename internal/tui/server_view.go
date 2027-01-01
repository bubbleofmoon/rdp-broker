package tui

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
)

// View renders the full interactive server CLI dashboard.
func (m ServerModel) View() string { return m.layout().text() }

func (m ServerModel) renderHeader(snap server.ServerStatusSnapshot) string {
	return m.heading("Server", m.redactor().StripSecrets(m.opts.Version), snap.Version, m.opts.Unified, m.backend.AttachMode())
}

func (m ServerModel) panelLayout() panelLayout {
	snap := m.snap.Redacted(m.redactor(), m.privacy)
	var rows []string
	if m.panel == detailsPanel {
		rows = m.details(snap)
	}
	return m.paginate(m.renderHeader(snap), rows, m.commands())
}

func (m ServerModel) layout() screen {
	if m.traffic.open {
		return m.trafficLayout()
	}
	if m.menu != nil {
		return m.menu.layout()
	}
	redactor := m.redactor()
	if m.panel != overview && m.update.confirmPrompt() == "" && !m.hostEditing {
		return m.panelScreen(m.panelLayout(), redactor)
	}
	innerW := m.innerWidth()
	snap := m.snap.Redacted(redactor, m.privacy)
	header := m.renderHeader(snap)
	updBanner := m.renderUpdateBanner(innerW)
	sections := []string{header, m.renderTelemetry(snap, innerW, m.summaryHeight(header, updBanner))}
	if updBanner != "" {
		sections = append(sections, updBanner)
	}
	if m.showLinkDrawer {
		sections = append(sections, m.renderLinkDrawer(redactor, innerW))
	}

	return m.dashboard(sections, redactor, dashboardControls{
		actions: m.commands(), prompt: m.update.confirmPrompt(), attached: m.backend.AttachMode(),
		editing: m.hostEditing, drawer: m.showLinkDrawer,
	})
}

func (m ServerModel) renderTelemetry(snap server.ServerStatusSnapshot, innerW, space int) string {
	accent := colorSuccess
	status := "● LISTENING"
	if m.disconnected {
		accent = colorDanger
		status = "✖ SERVER DISCONNECTED (retrying...)"
	}
	line := lipgloss.NewStyle().Bold(true).Foreground(accent).Render(status)
	if !m.disconnected {
		line += mutedStyle.Render("   uptime=" + formatUptime(snap.UptimeSeconds))
		if addr := obs.SanitizeTerminal(snap.ListenAddr); addr != "" && lipgloss.Width(line+"   "+addr) <= innerW {
			line += mutedStyle.Render("   " + addr)
		}
	} else {
		line += mutedStyle.Render("   Last snapshot")
	}
	sessions := sessionSummary(snap)
	if snap.Traffic != nil && snap.Traffic.Unclassified != 0 && lipgloss.Width(sessions) > innerW {
		sessions = strings.Replace(sessions, " unclassified", " unknown", 1)
	}
	if trend := m.sessionTrend(); trend != "" && lipgloss.Width(sessions+"   "+trend) <= innerW {
		sessions += "   " + mutedStyle.Render(trend)
	}
	lines := []string{line, sessions}
	if snap.Traffic != nil {
		traffic := trafficSummary(snap.Traffic, innerW)
		if snap.Traffic.StorageError {
			traffic = badgeUpdateStyle.Render(traffic)
		} else if lipgloss.Width("This period   "+traffic) <= innerW {
			traffic = "This period   " + traffic
		}
		lines = append(lines, traffic)
	}
	if warnings := serverWarnings(snap); len(warnings) > 0 {
		notice := strings.Join(warnings, "   ")
		if len(warnings) > 1 && lipgloss.Width(notice) > innerW {
			notice = fmt.Sprintf("%s   +%d more [i]", warnings[0], len(warnings)-1)
		}
		lines = append(lines, badgeUpdateStyle.Render(notice))
	}
	if bbr := bbrStatus(snap); bbr != "" {
		if snap.BBRUnavailable && lipgloss.Width(bbr) > innerW {
			bbr = badgeUpdateStyle.Render("BBR unavailable for new sessions [i]")
		}
		lines = append(lines, bbr)
	}
	if m.disconnected && m.disconnectErr != "" {
		msg := m.redactor().RedactText(strings.TrimSpace(m.disconnectErr), m.privacy)
		limit := max(1, min(maxWrapLines, space-len(lines)))
		for _, line := range wrapLines("Last error: ", obs.SanitizeTerminal(msg), innerW, limit) {
			lines = append(lines, fitText(line, innerW))
		}
	}
	for i, text := range lines {
		lines[i] = fitText(text, innerW)
	}
	return strings.Join(lines, "\n")
}

func serverWarnings(snap server.ServerStatusSnapshot) []string {
	var warnings []string
	if snap.SessionLimit > 0 && snap.ActiveSessions >= int64(snap.SessionLimit) {
		warnings = append(warnings, "Session limit reached")
	}
	if snap.PendingConns.Capacity > 0 && snap.PendingConns.InUse >= snap.PendingConns.Capacity {
		warnings = append(warnings, "Pending limit reached")
	}
	if snap.FallbackConns.Capacity > 0 && snap.FallbackConns.InUse >= snap.FallbackConns.Capacity {
		warnings = append(warnings, "Fallback limit reached")
	}
	if snap.Knocks.PersistError > 0 {
		warnings = append(warnings, fmt.Sprintf("Knock storage errors %d", snap.Knocks.PersistError))
	}
	if snap.EgressBlocked > 0 {
		warnings = append(warnings, fmt.Sprintf("Blocked outbound %d", snap.EgressBlocked))
	}
	return warnings
}

func bbrStatus(snap server.ServerStatusSnapshot) string {
	switch {
	case snap.BBRUnavailable:
		msg := "BBR unavailable · " + bbrHint(snap.BBRReason)
		if snap.BBRActive > 0 {
			msg = fmt.Sprintf("BBR   Active on %d · unavailable for new sessions · %s", snap.BBRActive, bbrHint(snap.BBRReason))
		}
		return badgeUpdateStyle.Render(msg)
	case snap.BBRRequested && snap.BBRActive > 0:
		return fmt.Sprintf("BBR   Active on %d session(s) · verified by kernel", snap.BBRActive)
	case snap.BBRRequested:
		return "BBR   Requested · no confirmed active sessions"
	case runtime.GOOS == "linux":
		return "BBR   System default"
	default:
		return ""
	}
}

func (m ServerModel) details(snap server.ServerStatusSnapshot) []string {
	pubHost := emptyDash(snap.PublicHost)
	if m.hostOverride != "" {
		pubHost = m.redactor().MaskHostIf(m.hostOverride, m.privacy)
	}
	expiry := "-"
	if !snap.CertNotAfter.IsZero() {
		expiry = snap.CertNotAfter.UTC().Format("2006-01-02")
	}
	status := "LISTENING"
	if m.disconnected {
		status = "SERVER DISCONNECTED · last snapshot"
	}
	gates := fmt.Sprintf("pending=%d/%d   fallback=%d/%d   egress_blocked=%d",
		snap.PendingConns.InUse, snap.PendingConns.Capacity,
		snap.FallbackConns.InUse, snap.FallbackConns.Capacity,
		snap.EgressBlocked,
	)
	splices := fmt.Sprintf("Decoy splices: total=%d  non_tls=%d  malformed=%d  failed_knock=%d",
		snap.DecoySplices.Total,
		snap.DecoySplices.NonTLSX224,
		snap.DecoySplices.MalformedHello,
		snap.DecoySplices.FailedKnock,
	)
	knocks := fmt.Sprintf("Knocks:        ok=%d  hmac=%d  skew=%d  replay=%d  persist=%d",
		snap.Knocks.OK,
		snap.Knocks.InvalidHMAC,
		snap.Knocks.ClockSkew,
		snap.Knocks.Replay,
		snap.Knocks.PersistError,
	)

	rows := []string{
		fmt.Sprintf("%s   uptime=%s   log=%s", status, formatUptime(snap.UptimeSeconds), obs.SanitizeTerminal(emptyDash(snap.LogLevel))),
		fmt.Sprintf("listen=%s   public=%s", obs.SanitizeTerminal(emptyDash(snap.ListenAddr)), obs.SanitizeTerminal(pubHost)),
		"pin=" + obs.SanitizeTerminal(emptyDash(snap.CertPin)),
		"expires=" + expiry,
	}
	if m.disconnected && m.disconnectErr != "" {
		rows = append(rows, "Last error: "+obs.SanitizeTerminal(m.redactor().RedactText(m.disconnectErr, m.privacy)))
	}
	rows = append(rows,
		"",
		titleStyle.Render("This server process"),
		sessionSummary(snap),
		gates,
		splices,
		knocks,
	)
	if bbr := bbrStatus(snap); bbr != "" {
		rows = append(rows, bbr)
	}
	if warnings := serverWarnings(snap); len(warnings) > 0 {
		rows = append(rows, "", titleStyle.Render("Alerts"))
		rows = append(rows, warnings...)
	}
	return rows
}

// Never render arbitrary reason strings from a remote status response.
func bbrHint(reason server.BBRIssue) string {
	switch reason {
	case server.BBRMissing:
		return "system TCP · check tcp_bbr module"
	case server.BBRDenied:
		return "system TCP · check service permissions"
	case server.BBRUnsupported:
		return "system TCP · requires Linux"
	case server.BBRSocketError:
		return "system TCP · socket check failed"
	default:
		return "using system TCP settings"
	}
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
		if redactor != nil {
			shownHost = redactor.StripSecrets(shownHost)
		}
		if m.privacy {
			shownHost = strings.Repeat("*", len([]rune(shownHost)))
		}
		lines = append(lines, "Public host[:port]: "+m.hostCaret.show(shownHost, "_"))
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

func formatUptime(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	return (time.Duration(sec) * time.Second).String()
}
