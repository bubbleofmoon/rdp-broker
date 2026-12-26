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
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// View renders the full interactive CLI dashboard.
func (m Model) View() string { return m.layout().text() }

func (m Model) layout() screen {
	if m.history.open {
		return m.history.layout(m.width, m.height)
	}
	if m.menu != nil {
		return m.menu.layout()
	}
	innerW := m.innerWidth()
	redactor := m.redactor()
	snap := m.snap.Redacted(redactor, m.privacy)

	var sections []string
	sections = append(sections, m.renderHeader(snap, innerW))
	sections = append(sections, m.renderBanner(snap, redactor, innerW))
	if updBanner := m.renderUpdateBanner(innerW); updBanner != "" {
		sections = append(sections, updBanner)
	}
	sections = append(sections, m.renderTelemetry(snap, innerW))
	if len(snap.Streams) > 0 || len(snap.RecentStreams) > 0 {
		sections = append(sections, m.renderStreams(snap, innerW))
	}
	if m.showPreflight {
		sections = append(sections, m.renderPreflightDrawer(redactor, innerW))
	}
	if m.showSpeedTest {
		sections = append(sections, m.renderSpeedTestDrawer(redactor, innerW))
	}
	if m.showHelp {
		sections = append(sections, m.renderHelpOverlay(innerW))
	}

	return m.dashboard(sections, redactor, dashboardControls{
		actions: m.commands(), prompt: m.confirmPrompt(), attached: m.client.AttachMode(),
		client: true, overlay: m.showHelp || m.showSpeedTest || m.showPreflight,
	})
}

func (m Model) renderHeader(snap client.ClientStatusSnapshot, innerW int) string {
	lvl := "info"
	var redactor *obs.Redactor
	if store := m.client.LogStore(); store != nil {
		lvl = strings.ToLower(store.Level().String())
		redactor = store.Redactor()
	}
	pins := "none"
	if snap.Insecure {
		pins = "insecure"
	} else if len(snap.CertPins) > 0 {
		pins = snap.CertPins[0]
		if len(snap.CertPins) > 1 {
			pins = fmt.Sprintf("%s (+%d)", pins, len(snap.CertPins)-1)
		}
	}
	sid := snap.SessionIDHex
	if sid == "" {
		sid = "-"
	}
	attach := m.client.AttachMode()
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
	ver = redactor.StripSecrets(ver)
	top := titleStyle.Render(fmt.Sprintf("rdp-broker-client (%s)", obs.SanitizeTerminal(ver)))
	if m.opts.Unified {
		top = titleStyle.Render(fmt.Sprintf("rdp-broker · Client (%s)", obs.SanitizeTerminal(ver)))
	}
	if attach {
		top += " " + badgeAttachStyle.Render("ATTACH")
		if m.opts.ServiceUpdate {
			top += " " + badgeBootStyle.Render("WINDOWS SERVICE")
		} else if m.opts.LoginTaskUpdate {
			top += " " + badgeBootStyle.Render("LOGIN TASK")
		}
	} else {
		top += " " + badgeBootStyle.Render("FOREGROUND")
	}
	if snap.HistoryError {
		top += " " + badgeBootStyle.Render("HISTORY ERROR")
	} else if snap.HistoryEnabled {
		top += " " + badgeBootStyle.Render("HISTORY ON")
	}
	if m.privacy {
		top += " " + badgePrivacyStyle.Render("PRIVACY ON")
	}
	if badge := m.autostart.headerBadge(); badge != "" {
		top += " " + badge
	}
	if badge := m.update.headerBadge(); badge != "" {
		top += " " + badge
	}
	addresses := fmt.Sprintf("server=%s  socks=%s", obs.SanitizeTerminal(snap.ServerAddr), obs.SanitizeTerminal(snap.SOCKSAddr))
	info := fmt.Sprintf("  sid=%s  log=%s", obs.SanitizeTerminal(sid), obs.SanitizeTerminal(lvl))
	name := ""
	if m.settings != nil && !m.settings.Options.Temporary && !m.privacy {
		active := m.settings.Options.CurrentServer
		if active.Name != "" && active.Address == snap.ServerAddr {
			name = "  " + titleStyle.Render(obs.SanitizeTerminal(redactor.StripSecrets(active.Name)))
		}
	}
	pin := "  pin=" + obs.SanitizeTerminal(pins)
	width := innerW + 2
	if line := top + "  " + addresses + info + name + pin; lipgloss.Width(line) <= width {
		return line
	}
	// Keep both endpoints together when a long version or service badge
	// would otherwise hide the local port after switching servers.
	sub := name + pin
	if lipgloss.Width(top+"  "+addresses+info) <= width {
		top += "  " + addresses + info
	} else {
		if lipgloss.Width(top+info) <= width {
			top += info
		} else if lipgloss.Width(addresses+name+info+pin) <= width {
			name += info
		}
		sub = addresses + name + pin
	}
	line := lipgloss.NewStyle().MaxWidth(width)
	return line.Render(top) + "\n" + line.Render(strings.TrimLeft(sub, " "))
}

func (m Model) renderBanner(snap client.ClientStatusSnapshot, redactor *obs.Redactor, innerW int) string {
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
			reason = snap.StateReason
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
				reason = "The server connection timed out."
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
	meta := "transport=TCP"
	if !m.daemonDisconnected && snap.State == client.StateConnected && snap.Datagrams == client.DatagramSupported {
		meta = "apps=TCP + UDP"
	}
	if !m.daemonDisconnected && !snap.ConnectedAt.IsZero() && snap.State == client.StateConnected {
		meta += fmt.Sprintf("  uptime=%s", formatAge(time.Since(snap.ConnectedAt)))
	}
	line1 := fmt.Sprintf("%s   %s", badge, mutedStyle.Render(meta))
	var lines []string
	lines = append(lines, line1)
	if !m.client.AttachMode() && m.autostart.loaded && m.autostart.status.Enabled {
		lines = append(lines, truncateRunes("This window owns the port. Quit before starting the background client.", innerW))
	}
	if reason != "" {
		lines = append(lines, wrapLines("Reason: ", obs.SanitizeTerminal(reason), innerW, maxWrapLines)...)
	}
	if remediation != "" {
		lines = append(lines, wrapStyledLines("Hint: ", obs.SanitizeTerminal(remediation), innerW, maxWrapLines, lipgloss.NewStyle().Foreground(colorWarning))...)
	}
	return boxStyle.BorderForeground(accent).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (m Model) renderTelemetry(snap client.ClientStatusSnapshot, innerW int) string {
	sparkW := min(24, max(8, innerW/4))
	tputSpark := m.tputHist.render(sparkW)
	rttSpark := m.rttHist.render(sparkW)

	line1 := fmt.Sprintf("TCP RTT %s   |   Tput %.2f Mbps %s   |   RTT %.1f ms %s",
		formatRTT(snap.TCPRTT), m.tputHist.latest(), tputSpark, m.rttHist.latest(), rttSpark,
	)
	line2 := fmt.Sprintf("Streams active=%d total=%d  |  TX=%s RX=%s  |  Reconnects=%d  |  SOCKS5 errs=%d/%d/%d",
		snap.ActiveStreams, snap.TotalStreams,
		formatBytes(snap.BytesTX), formatBytes(snap.BytesRX),
		snap.ReconnectCount,
		snap.SOCKS5Errors.Handshake, snap.SOCKS5Errors.TargetUnreachable, snap.SOCKS5Errors.Transport,
	)

	if snap.PoolSize > 0 {
		line2 = fmt.Sprintf("Pool %d/%d  |  %s", snap.PoolActive, snap.PoolSize, line2)
	}
	content := strings.Join([]string{
		truncateRunes(line1, innerW),
		truncateRunes(line2, innerW),
	}, "\n")
	return boxStyle.Width(innerW + 2).Render(content)
}

func streamLabel(id uint64, setup transport.StreamSetup) string {
	label := fmt.Sprintf("#%d", id)
	if setup.Stage == "" {
		return label
	}
	info := setup.Validated()
	if info.Stage != transport.SetupPool && info.Attempts > 0 {
		label += fmt.Sprintf(" s=%08x", info.SessionID)
	}
	label += fmt.Sprintf(" %s %s", info.Stage, formatRTT(info.Elapsed()))
	if info.Retry != "" {
		label += fmt.Sprintf(" ×%d/%s", info.Attempts, info.Retry)
	}
	return label
}

func (m Model) renderStreams(snap client.ClientStatusSnapshot, innerW int) string {
	var lines []string
	const maxRows = 4
	if len(snap.Streams) > 0 {
		lines = append(lines, titleStyle.Render(fmt.Sprintf("Active Streams (%d)", len(snap.Streams))))
		for i, st := range snap.Streams {
			if i >= maxRows {
				lines = append(lines, mutedStyle.Render(fmt.Sprintf("  ... +%d more active stream(s)", len(snap.Streams)-maxRows)))
				break
			}
			row := fmt.Sprintf("  %s  %s  rx=%s tx=%s age=%s", streamLabel(st.ID, st.Setup),
				truncateRunes(obs.SanitizeTerminal(st.Target), min(30, innerW/3)), formatBytes(st.BytesRX), formatBytes(st.BytesTX), formatAge(st.Duration))
			lines = append(lines, truncateRunes(row, innerW))
		}
	}
	if len(snap.RecentStreams) > 0 {
		lines = append(lines, titleStyle.Render(fmt.Sprintf("Recent Streams (%d)", len(snap.RecentStreams))))
		for i, st := range snap.RecentStreams {
			if i >= maxRows {
				lines = append(lines, mutedStyle.Render(fmt.Sprintf("  ... +%d more recent stream(s)", len(snap.RecentStreams)-maxRows)))
				break
			}
			outcome := obs.SanitizeTerminal(emptyDash(st.Outcome))
			row := fmt.Sprintf("  %s  %s  %s", streamLabel(st.ID, st.Setup), outcome,
				truncateRunes(obs.SanitizeTerminal(st.Target), min(30, innerW/3)))
			if st.Error != "" {
				row += "  " + obs.SanitizeTerminal(st.Error)
			} else {
				row += fmt.Sprintf("  rx=%s tx=%s dur=%s", formatBytes(st.BytesRX), formatBytes(st.BytesTX), formatRTT(st.Duration))
			}
			lines = append(lines, truncateRunes(row, innerW))
		}
	}
	return boxStyle.Width(innerW + 2).Render(strings.Join(lines, "\n"))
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
		lines = append(lines, wrapBadgeLines("["+tag+"]", badgeStyle, stageBody, innerW, maxWrapLines)...)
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

func (m Model) renderHelpOverlay(innerW int) string {
	lines := []string{
		titleStyle.Render("Keybindings") + "  " + mutedStyle.Render("[? or Esc to close]"),
		"  Arrows  Actions • type to filter • Enter opens • Esc returns",
		"  Mouse   Click actions or fields • wheel scrolls logs",
		"  r       Force clean tunnel reconnect",
		"  l       Toggle log level (info <-> debug)",
		"  d       Run isolated 5-stage preflight check & open drawer",
		"  s       Run built-in latency & download/upload speed test",
		"  S       Compare uploads (adds 5 MB across four requests)",
		"  e       Export redacted diagnostic bundle JSON (0600)",
		"  h       View or manage private diagnostic history",
		"  b       Toggle start on boot (OS login service)",
		"  u       Check for updates / install newer GitHub release",
		"  /       Filter live logs (Enter apply, Esc clear)",
		"  p       Pause / resume log scroll (Up/Down/PgUp/PgDn while paused)",
		"  x       Toggle privacy redaction (masks server host, cert pin, targets)",
		"  ?       Toggle this help overlay",
	}
	if m.client.AttachMode() {
		lines = append(lines,
			"  q       Detach TUI (daemon keeps running; Ctrl+C also detaches)",
			"  Q       Stop background client daemon (prompts y/N confirmation)",
		)
	} else {
		lines = append(lines, "  q       Quit and stop this foreground connection (Ctrl+C also quits)")
	}
	if m.settings != nil {
		if m.settings.Options.Servers != nil {
			lines = append(lines, "  c       Saved servers, switch or manage connections")
		}
		lines = append(lines, "  ,       Settings, change link or port, update, uninstall")
	}
	return m.renderHelpBox(innerW, lines)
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
