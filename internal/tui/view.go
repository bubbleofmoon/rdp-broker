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

var (
	colorGreen  = lipgloss.Color("42")
	colorYellow = lipgloss.Color("214")
	colorCyan   = lipgloss.Color("45")
	colorRed    = lipgloss.Color("196")
	colorMuted  = lipgloss.Color("244")
	colorText   = lipgloss.Color("252")
	colorBorder = lipgloss.Color("239")

	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(colorCyan)
	mutedStyle = lipgloss.NewStyle().Foreground(colorMuted)
	boxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorBorder).Padding(0, 1)

	badgePrivacyStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(colorYellow).Padding(0, 1)
	toastOKStyle      = lipgloss.NewStyle().Foreground(colorGreen)
	toastErrStyle     = lipgloss.NewStyle().Foreground(colorRed).Bold(true)
)

func (m Model) effectiveWidth() int {
	if m.width < 60 {
		return 60
	}
	return m.width
}

func (m Model) effectiveHeight() int {
	if m.height < 20 {
		return 20
	}
	return m.height
}

// View renders the full interactive CLI dashboard.
func (m Model) View() string {
	w := m.effectiveWidth()
	innerW := max(40, w-4)
	redactor := m.redactor()
	snap := m.snap.Redacted(redactor, m.privacy)

	var sections []string
	sections = append(sections, m.renderHeader(snap, innerW))
	sections = append(sections, m.renderBanner(snap, innerW))
	sections = append(sections, m.renderTelemetry(snap, innerW))
	if len(snap.Streams) > 0 || len(snap.RecentStreams) > 0 {
		sections = append(sections, m.renderStreams(snap, innerW))
	}
	if m.showPreflight {
		sections = append(sections, m.renderPreflightDrawer(redactor, innerW))
	}
	if m.showHelp {
		sections = append(sections, m.renderHelpOverlay(innerW))
	}

	usedLines := 0
	for _, s := range sections {
		usedLines += strings.Count(s, "\n") + 1
	}
	// Reserve 2 lines for footer + toast.
	logBoxLines := max(6, m.effectiveHeight()-usedLines-2)
	sections = append(sections, m.renderLogs(redactor, innerW, logBoxLines))
	sections = append(sections, m.renderFooter(innerW))

	return strings.Join(sections, "\n")
}

func (m Model) renderHeader(snap client.ClientStatusSnapshot, innerW int) string {
	lvl := "info"
	if store := m.client.LogStore(); store != nil {
		lvl = strings.ToLower(store.Level().String())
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
	top := titleStyle.Render("rdp-broker-client")
	if m.privacy {
		top += " " + badgePrivacyStyle.Render("PRIVACY ON")
	}
	top += fmt.Sprintf("  server=%s  socks=%s  sid=%s  log=%s",
		snap.ServerAddr, snap.SOCKSAddr, sid, lvl)
	sub := fmt.Sprintf("  pin=%s", pins)
	if len([]rune(top))+len([]rune(sub)) <= innerW+2 {
		return top + sub
	}
	return truncateRunes(top, innerW+2) + "\n" + truncateRunes(strings.TrimLeft(sub, " "), innerW+2)
}

func (m Model) renderBanner(snap client.ClientStatusSnapshot, innerW int) string {
	var icon, label, reason, remediation string
	var accent lipgloss.Color

	switch snap.State {
	case client.StateConnectedUDP:
		icon = "●"
		label = "CONNECTED (UDP)"
		reason = snap.StateReason
		accent = colorGreen
	case client.StateConnectedTCPAuto:
		icon = "▲"
		label = "ACTIVE ON TCP (AUTO)"
		reason = snap.StateReason
		accent = colorYellow
	case client.StateConnectedTCPFailover:
		icon = "▲"
		label = fmt.Sprintf("TCP FAILOVER (count=%d)", snap.FailoverCount)
		reason = snap.StateReason
		accent = colorYellow
	case client.StateConnecting:
		icon = "◐"
		label = "CONNECTING"
		reason = snap.StateReason
		accent = colorCyan
	case client.StateError:
		icon = "✖"
		label = "ERROR / BLOCKED"
		reason = snap.StateReason
		if reason == "" {
			reason = snap.LastError
		}
		remediation = remediationForCategory(snap.LastErrorCategory)
		accent = colorRed
	default:
		icon = "○"
		label = "DISCONNECTED"
		reason = snap.StateReason
		accent = colorMuted
	}

	badge := lipgloss.NewStyle().Bold(true).Foreground(accent).Render(icon + " " + label)
	modeSummary := fmt.Sprintf("mode=%s  active=%s", snap.ConfiguredTransport, emptyDash(snap.ActiveTransport))
	if !snap.ConnectedAt.IsZero() && (snap.State == client.StateConnectedUDP || snap.State == client.StateConnectedTCPAuto || snap.State == client.StateConnectedTCPFailover) {
		modeSummary += fmt.Sprintf("  uptime=%s", formatAge(time.Since(snap.ConnectedAt)))
	}
	line1 := fmt.Sprintf("%s   %s", badge, mutedStyle.Render(modeSummary))
	var lines []string
	lines = append(lines, line1)
	if reason != "" {
		lines = append(lines, "Reason: "+truncateRunes(reason, max(20, innerW-10)))
	}
	if remediation != "" {
		lines = append(lines, lipgloss.NewStyle().Foreground(colorYellow).Render("Hint: "+truncateRunes(remediation, max(20, innerW-8))))
	}
	return boxStyle.BorderForeground(accent).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func remediationForCategory(cat proto.ErrorCategory) string {
	switch cat {
	case proto.ErrCatCertPin:
		return "Verify -pin matches server sha256:... pin; press d for preflight check."
	case proto.ErrCatX224:
		return "Check server X.224 / decoy TLS (selectedProtocol=0x0 means non-TLS decoy); press d for preflight."
	case proto.ErrCatSessionGrant:
		return "Server likely spliced to decoy: verify PSK match and UTC clock sync (±30s); press d for preflight."
	case proto.ErrCatTCPDial:
		return "Check -server host:port reachability, firewalls, and server status; press d for preflight."
	case proto.ErrCatTLS:
		return "TLS handshake failed; verify -sni and server health, or press d for preflight."
	case proto.ErrCatTargetUnreachable:
		return "Target unreachable from server (check destination or server egress ACL)."
	case proto.ErrCatSOCKS5Handshake:
		return "Local SOCKS5 client handshake failed."
	default:
		return "Press d for 6-stage preflight check or l for debug logs."
	}
}

func (m Model) renderTelemetry(snap client.ClientStatusSnapshot, innerW int) string {
	ceiling := "unlimited"
	if snap.MaxMbps > 0 {
		ceiling = fmt.Sprintf("%d Mbps", snap.MaxMbps)
	}
	pacerStr := fmt.Sprintf("%.1f / %s", snap.ActiveRateMbps, ceiling)

	fecStr := emptyDash(snap.FEC)
	hopStr := snap.Hop.Status
	if hopStr == "" {
		hopStr = "off"
	}
	if snap.Hop.Enabled {
		hopStr = fmt.Sprintf("%d-%d/%ds (bucket=%d port=%d)",
			snap.Hop.PortMin, snap.Hop.PortMax, snap.Hop.HopSeconds, snap.Hop.Bucket, snap.Hop.CurrentPort)
	}

	sparkW := min(24, max(8, innerW/4))
	tputSpark := m.tputHist.render(sparkW)
	rttSpark := m.rttHist.render(sparkW)

	line1 := fmt.Sprintf("RTT  tcp=%s  cover=%s  udp=%s  min=%s  failover=%s  auto_slow=%s",
		formatRTT(snap.TCPRTT),
		formatRTT(snap.UDPCoverRTT),
		formatRTT(snap.LatestUDPRTT),
		formatRTT(snap.MinRTT),
		formatRTT(snap.FailoverThreshold),
		formatRTT(snap.AutoSlowThreshold),
	)
	line2 := fmt.Sprintf("Pace %s  |  FEC %s  |  Hop %s  |  Streaks fail=%d rec=%d",
		pacerStr, fecStr, hopStr, snap.ProbeFailStreak, snap.ProbeRecoverStreak,
	)
	line3 := fmt.Sprintf("Tput %.2f Mbps %s   |   RTT %.1f ms %s",
		m.tputHist.latest(), tputSpark, m.rttHist.latest(), rttSpark,
	)
	line4 := fmt.Sprintf("Streams active=%d total=%d  |  UDP tx=%s rx=%s  TCP tx=%s rx=%s  |  Drops udp=%d socks=%d/%d/%d",
		snap.ActiveStreams, snap.TotalStreams,
		formatBytes(snap.UDPBytesTX), formatBytes(snap.UDPBytesRX),
		formatBytes(snap.TCPBytesTX), formatBytes(snap.TCPBytesRX),
		totalUDPDrops(snap.UDPDrops),
		snap.SOCKS5Errors.Handshake, snap.SOCKS5Errors.TargetUnreachable, snap.SOCKS5Errors.Transport,
	)

	content := strings.Join([]string{
		truncateRunes(line1, innerW),
		truncateRunes(line2, innerW),
		truncateRunes(line3, innerW),
		truncateRunes(line4, innerW),
	}, "\n")
	return boxStyle.Width(innerW + 2).Render(content)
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
			row := fmt.Sprintf("  #%d  %-30s  plane=%-3s  age=%-6s  tx=%-9s  rx=%s",
				st.ID, truncateRunes(st.Target, 30), st.Plane, formatAge(st.Duration),
				formatBytes(st.BytesTX), formatBytes(st.BytesRX))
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
			outcome := emptyDash(st.Outcome)
			if st.Error != "" {
				outcome = fmt.Sprintf("%s (%s)", outcome, st.Error)
			}
			row := fmt.Sprintf("  #%d  %-28s  plane=%-3s  dur=%-6s  tx=%-8s  rx=%-8s  %s",
				st.ID, truncateRunes(st.Target, 28), emptyDash(st.Plane), formatRTT(st.Duration),
				formatBytes(st.BytesTX), formatBytes(st.BytesRX), outcome)
			lines = append(lines, truncateRunes(row, innerW))
		}
	}
	return boxStyle.Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (m Model) renderPreflightDrawer(redactor *obs.Redactor, innerW int) string {
	var lines []string
	lines = append(lines, titleStyle.Render("Preflight Check Drawer")+"  "+mutedStyle.Render("[Esc close | d re-run]"))
	if m.preflightRunning {
		lines = append(lines, lipgloss.NewStyle().Foreground(colorCyan).Render("Running 6-stage preflight check..."))
		return boxStyle.BorderForeground(colorCyan).Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}
	if m.preflightReport == nil {
		lines = append(lines, mutedStyle.Render("No preflight results yet."))
		return boxStyle.Width(innerW + 2).Render(strings.Join(lines, "\n"))
	}

	rep := redactPreflightReport(*m.preflightReport, redactor, m.privacy)
	summary := fmt.Sprintf("server=%s  transport=%s  total=%s",
		rep.ServerAddr, rep.Transport, rep.TotalDuration.Round(time.Microsecond))
	if rep.PresentedPin != "" {
		summary += "  pin=" + rep.PresentedPin
	}
	lines = append(lines, truncateRunes(summary, innerW))

	for _, st := range rep.Stages {
		tag := strings.ToUpper(string(st.Status))
		var stColor lipgloss.Color
		switch st.Status {
		case client.PreflightPass:
			stColor = colorGreen
		case client.PreflightWarn:
			stColor = colorYellow
		case client.PreflightFail:
			stColor = colorRed
		default:
			stColor = colorMuted
		}
		badge := lipgloss.NewStyle().Bold(true).Foreground(stColor).Render("[" + tag + "]")
		row := fmt.Sprintf("%s %d. %s (%s): %s", badge, st.Number, st.Name, formatRTT(st.Duration), st.Detail)
		lines = append(lines, truncateRunes(row, innerW+8))
		if st.Remediation != "" {
			lines = append(lines, lipgloss.NewStyle().Foreground(colorYellow).Render("   fix: "+truncateRunes(st.Remediation, max(20, innerW-8))))
		}
	}
	accent := colorGreen
	if !rep.Passed() {
		accent = colorRed
	}
	return boxStyle.BorderForeground(accent).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func redactPreflightReport(rep client.PreflightReport, r *obs.Redactor, privacy bool) client.PreflightReport {
	out := rep
	if r == nil {
		r = &obs.Redactor{}
	}
	stages := make([]client.PreflightStage, len(rep.Stages))
	copy(stages, rep.Stages)
	for i := range stages {
		stages[i].Detail = r.StripSecrets(stages[i].Detail)
		stages[i].Remediation = r.StripSecrets(stages[i].Remediation)
	}
	out.Stages = stages
	if !privacy {
		return out
	}
	out.ServerAddr = r.MaskHost(out.ServerAddr)
	if out.UDPAddr != "" {
		out.UDPAddr = r.MaskHost(out.UDPAddr)
	}
	if out.PresentedPin != "" {
		out.PresentedPin = r.MaskCertPin(out.PresentedPin)
	}
	if out.Target != "" {
		out.Target = r.MaskTarget(out.Target)
	}
	for i := range out.Stages {
		out.Stages[i].Detail = r.PrivacyText(out.Stages[i].Detail)
		out.Stages[i].Remediation = r.PrivacyText(out.Stages[i].Remediation)
	}
	return out
}

func (m Model) renderHelpOverlay(innerW int) string {
	lines := []string{
		titleStyle.Render("Keybindings") + "  " + mutedStyle.Render("[? or Esc to close]"),
		"  m       Cycle transport mode (auto -> udp -> tcp) via clean reconnect",
		"  + / -   Step MaxMbps ceiling in ±5 Mbps increments (0 = unlimited)",
		"  r       Force clean tunnel reconnect",
		"  l       Toggle log level (info <-> debug)",
		"  d       Run isolated 6-stage preflight check & open drawer",
		"  e       Export redacted diagnostic bundle JSON (0600)",
		"  /       Filter live logs (Enter apply, Esc clear)",
		"  p       Pause / resume log scroll (Up/Down/PgUp/PgDn while paused)",
		"  x       Toggle privacy redaction (masks server host, cert pin, targets)",
		"  ?       Toggle this help overlay",
		"  q       Quit (Ctrl+C also quits cleanly)",
	}
	for i := range lines {
		lines[i] = truncateRunes(lines[i], innerW)
	}
	return boxStyle.BorderForeground(colorCyan).Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func (m Model) renderLogs(redactor *obs.Redactor, innerW, boxLines int) string {
	src := m.logs
	if m.logsPaused {
		src = m.pausedLogs
	}
	filtered := make([]obs.LogEntry, 0, len(src))
	needle := strings.ToLower(strings.TrimSpace(m.filterQuery))
	for _, entry := range src {
		red := redactor.RedactEntry(entry, m.privacy)
		if needle != "" && !matchesLogFilter(red, needle) {
			continue
		}
		filtered = append(filtered, red)
	}

	header := titleStyle.Render("Logs")
	if m.logsPaused {
		header += " " + lipgloss.NewStyle().Bold(true).Foreground(colorYellow).Render("[PAUSED]")
	}
	if m.filterEditing {
		header += fmt.Sprintf("  filter: /%s_", m.filterQuery)
	} else if m.filterQuery != "" {
		header += fmt.Sprintf("  filter=%q (%d/%d)", m.filterQuery, len(filtered), len(src))
	} else {
		header += mutedStyle.Render(fmt.Sprintf("  (%d entries)", len(filtered)))
	}

	visibleRows := max(2, boxLines-3)
	end := len(filtered)
	if m.logsPaused && m.logScrollBack > 0 {
		end = max(0, end-m.logScrollBack)
	}
	start := max(0, end-visibleRows)

	var lines []string
	lines = append(lines, header)
	if len(filtered) == 0 {
		lines = append(lines, mutedStyle.Render("  (no matching log entries)"))
	} else {
		for _, e := range filtered[start:end] {
			lines = append(lines, formatLogLine(e, innerW))
		}
	}
	return boxStyle.Width(innerW + 2).Render(strings.Join(lines, "\n"))
}

func matchesLogFilter(e obs.LogEntry, needle string) bool {
	if strings.Contains(strings.ToLower(e.Level), needle) ||
		strings.Contains(strings.ToLower(e.Component), needle) ||
		strings.Contains(strings.ToLower(e.Message), needle) {
		return true
	}
	for _, a := range e.Attrs {
		if strings.Contains(strings.ToLower(a.Key), needle) ||
			strings.Contains(strings.ToLower(a.Value), needle) {
			return true
		}
	}
	return false
}

func formatLogLine(e obs.LogEntry, innerW int) string {
	ts := e.Time.UTC().Format("15:04:05")
	lvl := fmt.Sprintf("%-5s", e.Level)
	var lvlRendered string
	switch e.Level {
	case "ERROR":
		lvlRendered = lipgloss.NewStyle().Foreground(colorRed).Bold(true).Render(lvl)
	case "WARN":
		lvlRendered = lipgloss.NewStyle().Foreground(colorYellow).Render(lvl)
	case "DEBUG":
		lvlRendered = mutedStyle.Render(lvl)
	default:
		lvlRendered = lipgloss.NewStyle().Foreground(colorText).Render(lvl)
	}
	body := truncateRunes(e.FormatBody(), max(16, innerW-16))
	return fmt.Sprintf("%s %s %s", mutedStyle.Render(ts), lvlRendered, body)
}

func (m Model) renderFooter(innerW int) string {
	keys := "[m] mode [+/-] mbps [r] reconn [l] log [d] preflight [e] export [/] filter [p] pause [x] privacy [?] help [q] quit"
	footer := mutedStyle.Render(truncateRunes(keys, innerW+2))
	if m.toast == "" {
		return footer
	}
	toast := m.toast
	if m.privacy {
		toast = m.redactor().PrivacyText(toast)
	}
	style := toastOKStyle
	if m.toastIsErr {
		style = toastErrStyle
	}
	return footer + "\n" + style.Render(truncateRunes(toast, innerW+2))
}

func totalUDPDrops(d transport.ClientUDPDropCounters) uint64 {
	return d.BadHeader + d.UnknownSID + d.BadAEAD + d.BadFlags + d.BadInner + d.ProbeQueueDrop + d.WriteError
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
