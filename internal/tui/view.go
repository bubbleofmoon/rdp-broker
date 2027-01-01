package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

// View renders the full interactive CLI dashboard.
func (m Model) View() string { return m.layout().text() }

func (m Model) displaySnapshot() client.ClientStatusSnapshot {
	redactor := m.redactor()
	snap := m.snap.Redacted(redactor, m.privacy)
	if m.privacy {
		snap.SOCKSAddr = redactor.MaskHost(snap.SOCKSAddr)
		snap.SessionIDHex = obs.RedactedPlaceholder
	}
	return snap
}

func (m Model) panelLayout() panelLayout {
	snap := m.displaySnapshot()
	var rows []string
	if m.panel == detailsPanel {
		rows = m.details(snap, m.innerWidth())
	}
	return m.paginate(m.renderHeader(snap), rows, m.commands())
}

func (m Model) layout() screen {
	if m.history.open {
		return m.history.layout(m.width, m.height)
	}
	if m.menu != nil {
		return m.menu.layout()
	}
	redactor := m.redactor()
	if m.panel != overview && m.confirmPrompt() == "" {
		return m.panelScreen(m.panelLayout(), redactor)
	}

	innerW := m.innerWidth()
	snap := m.displaySnapshot()
	header := m.renderHeader(snap)
	updBanner := m.renderUpdateBanner(innerW)
	space := m.summaryHeight(header, updBanner)
	sections := []string{header, m.renderBanner(snap, redactor, innerW, space)}
	if updBanner != "" {
		sections = append(sections, updBanner)
	}
	if m.showPreflight {
		sections = append(sections, m.renderPreflightDrawer(redactor, innerW))
	}
	if m.showSpeedTest {
		sections = append(sections, m.renderSpeedTestDrawer(redactor, innerW))
	}

	return m.dashboard(sections, redactor, dashboardControls{
		actions: m.commands(), prompt: m.confirmPrompt(), attached: m.client.AttachMode(),
		client: true, overlay: m.showSpeedTest || m.showPreflight,
	})
}

func (m Model) renderHeader(snap client.ClientStatusSnapshot) string {
	var badges []string
	if m.client.AttachMode() {
		if m.opts.ServiceUpdate {
			badges = append(badges, mutedStyle.Render("WINDOWS SERVICE"))
		} else if m.opts.LoginTaskUpdate {
			badges = append(badges, mutedStyle.Render("LOGIN TASK"))
		}
	}
	if snap.HistoryError {
		badges = append(badges, toastErrStyle.Render("HISTORY ERROR"))
	}
	if snap.Insecure {
		badges = append(badges, badgeUpdateStyle.Render("INSECURE"))
	}
	badges = append(badges, m.autostart.headerBadge())
	redactor := m.redactor()
	return m.heading("Client", redactor.StripSecrets(m.opts.Version), snap.Version, m.opts.Unified, m.client.AttachMode(), badges...)
}

func (m Model) endpoints(snap client.ClientStatusSnapshot) string {
	if m.privacy || snap.ServerAddr == "" && snap.SOCKSAddr == "" {
		return ""
	}
	remote := "server=" + obs.SanitizeTerminal(emptyDash(snap.ServerAddr))
	local := "socks=" + obs.SanitizeTerminal(emptyDash(snap.SOCKSAddr))
	width := m.innerWidth()
	name := ""
	if m.settings != nil && !m.settings.Options.Temporary {
		active := m.settings.Options.CurrentServer
		if active.Name != "" && active.Address == snap.ServerAddr {
			label := obs.SanitizeTerminal(m.redactor().StripSecrets(active.Name))
			name = "  " + titleStyle.Render(fitText(label, width/3))
		}
	}
	if line := remote + "  " + local + name; lipgloss.Width(line) <= width {
		return line
	}
	if snap.ServerAddr == "" {
		return fitText(local, width)
	}
	return fitText(remote, width-lipgloss.Width(name)) + name
}

func (m Model) renderBanner(snap client.ClientStatusSnapshot, redactor *obs.Redactor, innerW, space int) string {
	var icon, label, reason, remediation string
	var accent lipgloss.TerminalColor

	if m.daemonDisconnected {
		icon = "✖"
		label = "DAEMON DISCONNECTED (retrying...)"
		reason = m.daemonSyncErr
		if reason != "" && redactor != nil {
			reason = redactor.StripSecrets(reason)
			if m.privacy {
				reason = redactor.PrivacyText(reason)
			}
		}
		if reason == "" {
			reason = "lost connection to client daemon Admin API"
		}
		remediation = "Waiting for daemon to restart or press q to detach."
		accent = colorDanger
	} else {
		switch snap.State {
		case client.StateConnected:
			icon = "●"
			label = "CONNECTED (TCP)"
			switch snap.Datagrams {
			case client.DatagramUnsupported:
				remediation = "TCP only, upgrade server for UDP."
			case client.DatagramLocalOnly:
				remediation = "UDP requires loopback."
			}
			if snap.StateReason != "TCP control channel active" {
				reason = snap.StateReason
			}
			accent = colorSuccess
		case client.StateConnecting:
			icon = "◐"
			label = "CONNECTING"
			reason = snap.StateReason
			if snap.LastErrorCategory == proto.ErrCatServerDNS {
				reason = "Retrying after a server DNS lookup failure."
				remediation = "Check system DNS or press [r] to reconnect."
			} else if snap.LastErrorCategory == proto.ErrCatTCPDial {
				reason = "Retrying the server connection."
			}
			accent = colorBrand
		case client.StateError:
			icon = "✖"
			label = "ERROR / BLOCKED"
			accent = colorDanger
			reason = snap.StateReason
			if reason == "" {
				reason = snap.LastError
			}
			remediation = proto.Remediation(snap.LastErrorCategory)
			if snap.LastErrorCategory == proto.ErrCatServerDNS {
				label = "SERVER DNS"
				reason = "Could not resolve the server name."
				if !snap.DNSRetryAt.IsZero() {
					reason += " Automatic retry pending."
				}
				remediation += " Press [r] to retry now."
			} else if !snap.TCPRetryAt.IsZero() {
				// Both timestamps are from the daemon's clock, including when
				// viewing an attached service from another terminal.
				delay := snap.TCPRetryAt.Sub(snap.Timestamp)
				icon, label, accent = "◐", "TCP TIMEOUT", colorWarning
				reason = ""
				remediation = "Retry pending. Press [r] to retry now."
				if delay > 0 {
					remediation = fmt.Sprintf("Retry in %ds or press [r] now.", (delay-1)/time.Second+1)
				}
			}
		default:
			icon = "○"
			label = "DISCONNECTED"
			reason = snap.StateReason
			accent = colorMuted
		}
	}

	badge := lipgloss.NewStyle().Bold(true).Foreground(accent).Render(icon + " " + label)
	meta := ""
	if !m.daemonDisconnected && snap.State == client.StateConnected {
		if !snap.ConnectedAt.IsZero() {
			meta = "   uptime=" + formatAge(time.Since(snap.ConnectedAt))
		}
		if apps := "   apps=TCP + UDP"; snap.Datagrams == client.DatagramSupported && lipgloss.Width(badge+meta+apps) <= innerW {
			meta += apps
		}
	}
	lines := []string{badge + mutedStyle.Render(meta)}
	if endpoints := m.endpoints(snap); endpoints != "" {
		lines = append(lines, endpoints)
	}
	up, down := trafficSize(snap.BytesTX), trafficSize(snap.BytesRX)
	traffic := fmt.Sprintf("↑ Upload %s   ↓ Download %s", up, down)
	if lipgloss.Width(traffic) > innerW {
		traffic = fmt.Sprintf("↑ %s   ↓ %s", up, down)
	}
	activity := fmt.Sprintf("Streams %d active", snap.ActiveStreams)
	if snap.PoolSize > 0 {
		activity += fmt.Sprintf("   Pool %d/%d", snap.PoolActive, snap.PoolSize)
	}
	if m.daemonDisconnected {
		activity = "Last snapshot   " + activity
	} else if snap.State == client.StateConnected && len(m.tputHist.values) > 0 {
		rate := fmt.Sprintf("   Combined %.2f Mbps", m.tputHist.latest())
		if lipgloss.Width(traffic+rate) <= innerW {
			traffic += rate
		} else if lipgloss.Width(activity+rate) <= innerW {
			activity += rate
		}
	}
	lines = append(lines, traffic, mutedStyle.Render(activity))
	errors := snap.SOCKS5Errors
	var warnings []string
	if snap.ReconnectCount != 0 {
		warnings = append(warnings, fmt.Sprintf("Reconnects %d", snap.ReconnectCount))
	}
	if count := errors.Handshake + errors.TargetUnreachable + errors.Transport; count != 0 {
		warnings = append(warnings, fmt.Sprintf("SOCKS5 errors %d", count))
	}
	if len(warnings) > 0 {
		notice := badgeUpdateStyle.Render(strings.Join(warnings, "   "))
		if lipgloss.Width(activity+"   "+notice) <= innerW {
			lines[len(lines)-1] += "   " + notice
		} else {
			lines = append(lines, notice)
		}
	}
	if !m.client.AttachMode() && m.autostart.loaded && m.autostart.status.Enabled {
		lines = append(lines, wrapLines("", "This window owns the port. Quit before starting the background client.", innerW, 2)...)
	}
	for _, st := range snap.RecentStreams {
		if st.Error != "" || st.Outcome == "error" {
			line := fmt.Sprintf("Failed stream %s  %s  %s", m.streamLabel(st.ID, st.Setup), redactor.RedactText(st.Outcome, m.privacy), st.Error)
			lines = append(lines, badgeUpdateStyle.Render(obs.SanitizeTerminal(line)))
			break
		}
	}
	space -= len(lines)
	var hints []string
	if remediation != "" {
		limit := max(1, min(maxWrapLines, space-1))
		hints = wrapStyledLines("Hint: ", obs.SanitizeTerminal(remediation), innerW, limit, badgeUpdateStyle)
	}
	if reason != "" {
		limit := max(1, min(maxWrapLines, space-len(hints)))
		lines = append(lines, wrapLines("Reason: ", obs.SanitizeTerminal(reason), innerW, limit)...)
	}
	lines = append(lines, hints...)
	for i, line := range lines {
		lines[i] = fitText(line, innerW)
	}
	return strings.Join(lines, "\n")
}

func (m Model) details(snap client.ClientStatusSnapshot, innerW int) []string {
	level := "info"
	if store := m.client.LogStore(); store != nil {
		level = strings.ToLower(store.Level().String())
	}
	pins := "none"
	if snap.Insecure {
		pins = "insecure"
	} else if len(snap.CertPins) > 0 {
		pins = strings.Join(snap.CertPins, "  ")
	}
	state := strings.ToUpper(string(snap.State))
	if m.daemonDisconnected {
		state = "DAEMON DISCONNECTED · last snapshot"
	}
	rows := []string{
		fmt.Sprintf("%s   transport=TCP   sid=%s   log=%s", emptyDash(state), obs.SanitizeTerminal(emptyDash(snap.SessionIDHex)), obs.SanitizeTerminal(level)),
	}
	if !m.daemonDisconnected && snap.State == client.StateConnected && snap.Datagrams == client.DatagramSupported {
		rows = append(rows, "Applications   TCP + UDP")
	}
	if snap.ServerAddr != "" || snap.SOCKSAddr != "" {
		rows = append(rows, fmt.Sprintf("server=%s   socks=%s", obs.SanitizeTerminal(emptyDash(snap.ServerAddr)), obs.SanitizeTerminal(emptyDash(snap.SOCKSAddr))))
	}
	rows = append(rows, "pin="+obs.SanitizeTerminal(pins))
	if snap.HistoryEnabled && !snap.HistoryError {
		rows = append(rows, "HISTORY ON")
	}
	rows = append(rows, "TCP handshake estimate   "+formatRTT(snap.TCPRTT))
	if len(m.tputHist.values) > 0 {
		rows = append(rows, fmt.Sprintf("Combined rate   %.2f Mbps   %s", m.tputHist.latest(), m.tputHist.render(min(24, innerW/3))))
	}
	rows = append(rows, fmt.Sprintf("TX=%s   RX=%s   Reconnects=%d", formatBytes(snap.BytesTX), formatBytes(snap.BytesRX), snap.ReconnectCount))
	streams := fmt.Sprintf("Streams active=%d total=%d", snap.ActiveStreams, snap.TotalStreams)
	if snap.PoolSize > 0 {
		streams += fmt.Sprintf("   Pool %d/%d", snap.PoolActive, snap.PoolSize)
	}
	rows = append(rows, streams, fmt.Sprintf("SOCKS5 errors   handshake=%d   target=%d   transport=%d", snap.SOCKS5Errors.Handshake, snap.SOCKS5Errors.TargetUnreachable, snap.SOCKS5Errors.Transport))
	if m.daemonDisconnected {
		rows = append(rows, obs.SanitizeTerminal(m.redactor().RedactText(m.daemonSyncErr, m.privacy)))
	} else if snap.StateReason != "" {
		rows = append(rows, obs.SanitizeTerminal(snap.StateReason))
	} else if snap.State == client.StateError {
		rows = append(rows, obs.SanitizeTerminal(snap.LastError))
	}
	if snap.State == client.StateError && !m.daemonDisconnected {
		rows = append(rows, proto.Remediation(snap.LastErrorCategory))
	}
	return append(rows, m.streamRows(snap)...)
}

func (m Model) streamLabel(id uint64, setup transport.StreamSetup) string {
	label := fmt.Sprintf("#%d", id)
	if m.privacy {
		label = "#-"
	}
	if setup.Stage == "" {
		return label
	}
	info := setup.Validated()
	if !m.privacy && info.Stage != transport.SetupPool && info.Attempts > 0 {
		label += fmt.Sprintf(" s=%08x", info.SessionID)
	}
	label += fmt.Sprintf(" %s %s", info.Stage, formatRTT(info.Elapsed()))
	if info.Retry != "" {
		label += fmt.Sprintf(" ×%d/%s", info.Attempts, info.Retry)
	}
	return label
}

func (m Model) streamRows(snap client.ClientStatusSnapshot) []string {
	var lines []string
	const maxRows = 4
	if len(snap.Streams) > 0 {
		lines = append(lines, titleStyle.Render(fmt.Sprintf("Active Streams (%d)", len(snap.Streams))))
		for i, st := range snap.Streams {
			if i >= maxRows {
				lines = append(lines, mutedStyle.Render(fmt.Sprintf("  ... +%d more active stream(s)", len(snap.Streams)-maxRows)))
				break
			}
			row := fmt.Sprintf("  %s  %s  rx=%s tx=%s age=%s", m.streamLabel(st.ID, st.Setup),
				obs.SanitizeTerminal(st.Target), formatBytes(st.BytesRX), formatBytes(st.BytesTX), formatAge(st.Duration))
			lines = append(lines, row)
		}
	}
	if len(snap.RecentStreams) > 0 {
		lines = append(lines, titleStyle.Render(fmt.Sprintf("Recent Streams (%d)", len(snap.RecentStreams))))
		for i, st := range snap.RecentStreams {
			if i >= maxRows {
				lines = append(lines, mutedStyle.Render(fmt.Sprintf("  ... +%d more recent stream(s)", len(snap.RecentStreams)-maxRows)))
				break
			}
			outcome := obs.SanitizeTerminal(emptyDash(m.redactor().RedactText(st.Outcome, m.privacy)))
			row := fmt.Sprintf("  %s  %s  %s", m.streamLabel(st.ID, st.Setup), outcome, obs.SanitizeTerminal(st.Target))
			if st.Error != "" {
				row += "  " + obs.SanitizeTerminal(st.Error)
			} else {
				row += fmt.Sprintf("  rx=%s tx=%s dur=%s", formatBytes(st.BytesRX), formatBytes(st.BytesTX), formatRTT(st.Duration))
			}
			lines = append(lines, row)
		}
	}
	return lines
}

func (m Model) renderPreflightDrawer(redactor *obs.Redactor, innerW int) string {
	var lines []string
	lines = append(lines, titleStyle.Render("Preflight Check Drawer")+"  "+mutedStyle.Render("[Esc close | d re-run]"))
	if m.preflightRunning {
		msg := fmt.Sprintf("%s Running 5-stage preflight check...%s",
			spinnerGlyph(m.spinFrame),
			formatWaitElapsed(m.preflightStartedAt, m.clockNow()),
		)
		lines = append(lines, lipgloss.NewStyle().Foreground(colorBrand).Render(msg))
		return boxStyle.BorderForeground(colorBrand).Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}
	if m.preflightReport == nil {
		lines = append(lines, mutedStyle.Render("No preflight results yet."))
		return boxStyle.Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}

	rep := m.preflightReport.Redacted(redactor, m.privacy)
	summary := fmt.Sprintf("server=%s  total=%s",
		obs.SanitizeTerminal(rep.ServerAddr), rep.TotalDuration.Round(time.Microsecond))
	if rep.PresentedPin != "" {
		summary += "  pin=" + obs.SanitizeTerminal(rep.PresentedPin)
	}
	lines = append(lines, truncateRunes(summary, innerW))

	stageRows := max(maxWrapLines, (56*maxWrapLines+innerW-1)/innerW)
	for _, st := range rep.Stages {
		tag := obs.SanitizeTerminal(strings.ToUpper(string(st.Status)))
		var stColor lipgloss.TerminalColor
		switch st.Status {
		case client.PreflightPass:
			stColor = colorSuccess
		case client.PreflightFail:
			stColor = colorDanger
		default:
			stColor = colorMuted
		}
		badgeStyle := lipgloss.NewStyle().Bold(true).Foreground(stColor)
		stageBody := fmt.Sprintf("%d. %s (%s):", st.Number, obs.SanitizeTerminal(st.Name), formatRTT(st.Duration))
		if detail := obs.SanitizeTerminal(st.Detail); detail != "" {
			stageBody += " " + detail
		}
		lines = append(lines, wrapBadgeLines("["+tag+"]", badgeStyle, stageBody, innerW, stageRows)...)
		if st.Remediation != "" {
			lines = append(lines, wrapStyledLines("   fix: ", obs.SanitizeTerminal(st.Remediation), innerW, maxWrapLines, lipgloss.NewStyle().Foreground(colorWarning))...)
		}
	}
	accent := colorSuccess
	if !rep.Passed() {
		accent = colorDanger
	}
	return boxStyle.BorderForeground(accent).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (m Model) renderSpeedTestDrawer(redactor *obs.Redactor, innerW int) string {
	var lines []string
	hint := "[Esc close | s re-run]"
	if m.speedRunning {
		hint = "[Esc cancel]"
	}
	lines = append(lines, titleStyle.Render("Speed & Latency Test")+"  "+mutedStyle.Render(hint))
	if m.speedRunning {
		total := max(1, m.speedProgress.Total)
		barW := min(20, max(8, innerW/5))
		bar := renderProgressBar(m.speedProgress.Phase, total, barW)
		msg := m.speedProgress.Message
		if msg == "" {
			msg = "Running built-in speed & latency test..."
		}
		if redactor != nil {
			msg = redactor.RedactText(msg, m.privacy)
		}
		elapsed := formatWaitElapsed(m.speedStartedAt, m.clockNow())
		line := fmt.Sprintf("%s %s  Phase %d/%d: %s%s",
			spinnerGlyph(m.spinFrame), bar, m.speedProgress.Phase, total,
			obs.SanitizeTerminal(msg), elapsed,
		)
		lines = append(lines, wrapStyledLines("", line, innerW, maxWrapLines, lipgloss.NewStyle().Foreground(colorBrand))...)
		return boxStyle.BorderForeground(colorBrand).Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}
	if m.speedReport == nil {
		lines = append(lines, mutedStyle.Render("No speed test results yet."))
		return boxStyle.Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}

	rep := m.speedReport.Redacted(redactor, m.privacy)
	summary := fmt.Sprintf("server=%s  total=%s", obs.SanitizeTerminal(rep.ServerAddr), rep.TotalDuration.Round(time.Millisecond))
	lines = append(lines, truncateRunes(summary, innerW))

	if rep.Latency.Error != "" {
		lines = append(lines, wrapStyledLines("  1. Latency     : [FAIL] ", obs.SanitizeTerminal(rep.Latency.Error), innerW, maxWrapLines, lipgloss.NewStyle().Foreground(colorDanger))...)
	} else {
		lines = append(lines, truncateRunes(fmt.Sprintf(
			"  1. Latency     : cold=%s  warm min=%s  med=%s  max=%s (n=%d)",
			formatRTT(rep.Latency.ColdTTFB), formatRTT(rep.Latency.WarmMin),
			formatRTT(rep.Latency.WarmMedian), formatRTT(rep.Latency.WarmMax), len(rep.Latency.Samples),
		), innerW))
	}
	lines = append(lines, formatThroughputDrawerLine("2. Single DL", rep.SingleDownload, innerW))
	lines = append(lines, formatThroughputDrawerLine(fmt.Sprintf("3. %d-Stream DL", max(1, rep.MultiStreams)), rep.MultiDownload, innerW))
	lines = append(lines, formatThroughputDrawerLine("4. Single UL", rep.SingleUpload, innerW))
	if rep.MultiUpload != nil {
		lines = append(lines, formatThroughputDrawerLine("5. 4-Stream UL", *rep.MultiUpload, innerW))
	}

	accent := colorSuccess
	if rep.Cancelled {
		accent = colorWarning
		lines = append(lines, lipgloss.NewStyle().Foreground(colorWarning).Render("  Cancelled before completion."))
	} else if !rep.Passed() {
		accent = colorDanger
	}
	return boxStyle.BorderForeground(accent).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func formatThroughputDrawerLine(label string, res client.ThroughputResult, innerW int) string {
	switch {
	case res.Skipped:
		return fmt.Sprintf("  %-13s: [SKIP]", label)
	case res.Error != "":
		return strings.Join(wrapStyledLines(fmt.Sprintf("  %-13s: [FAIL] ", label), obs.SanitizeTerminal(res.Error), innerW, maxWrapLines, lipgloss.NewStyle().Foreground(colorDanger)), "\n")
	default:
		line := truncateRunes(fmt.Sprintf("  %-13s: %.2f MB/s (%.2f Mbps) in %s",
			label, res.MBps, res.Mbps, res.Duration.Round(time.Millisecond)), innerW)
		if summary := res.ConnectionSummary(); summary != "" {
			line += "\n  " + truncateRunes(summary, innerW-2)
		}
		return line
	}
}

func (m Model) confirmPrompt() string {
	if m.confirmStopDaemon {
		return "Stop background daemon? [y/N]"
	}
	if p := m.update.confirmPrompt(); p != "" {
		return p
	}
	return m.autostart.confirmPrompt()
}
