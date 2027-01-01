package tui

import (
	"context"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/server"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// SetupOptions describes local capabilities. The wizard never needs to
// read an existing connection link or server key.
type SetupOptions struct {
	Servers           *profile.Store
	CurrentServer     profile.SavedServer
	Temporary         bool
	liveAddress       string
	livePins          []string
	Privacy           bool
	BBRIssue          server.BBRIssue
	LinkPath          string
	CanInstallService bool
	ExistingService   bool
	ServiceSettings   profile.Settings
	LegacyService     bool
	Current           profile.Settings
	Notice            string
	HasSavedLink      bool
	Editing           bool
	Installed         bool
}

// SetupSession returns a confirmed action after the dashboard exits.
// Opening the settings screen never interrupts a foreground connection.
type SetupSession struct {
	Options  SetupOptions
	Result   SetupResult
	External bool // The operator's launcher owns settings, not the service UID.
}

type SetupAction int

const (
	OpenProfile SetupAction = iota
	OpenSettings
	CheckUpdate
	RemoveInstallation
	SwitchServer
)

type SetupResult struct {
	Action   SetupAction
	Server   profile.SavedServer
	Settings profile.Settings
	Link     string
	Save     bool
}

type setupPage int

const (
	chooseMode setupPage = iota
	configure
	review
	confirmRemove
	confirmUpdate
	serverList
	serverForm
	serverReview
)

type setupModel struct {
	servers       serverPicker
	options       SetupOptions
	width, height int
	page          setupPage
	selected      int
	mode          profile.Mode
	field         string
	replacePort   bool
	cursor        caret
	confirm       confirmation
	pool          int
	poolPrefix    bool
	idle          transport.StreamIdle
	bbr           bool
	port, input   string
	target        string
	problem       string
	dropLinkPaste bool
	result        SetupResult
}

// RunSetup opens a self-contained first-run dashboard. No secret-bearing
// input is rendered, even when parsing fails or the terminal is resized.
func RunSetup(ctx context.Context, options SetupOptions) (SetupResult, error) {
	final, err := tea.NewProgram(newSetup(options), tea.WithContext(ctx), tea.WithAltScreen(), tea.WithMouseCellMotion()).Run()
	if err != nil {
		return SetupResult{}, err
	}
	return final.(setupModel).result, nil
}

func newSetup(opts SetupOptions) setupModel {
	m := setupModel{options: opts, width: 80, height: 24}
	for i, mode := range m.choices() {
		if mode == opts.Current.Mode {
			m.selected = i
		}
	}
	return m
}

func (m setupModel) Init() tea.Cmd { return nil }

func (m setupModel) choices() []profile.Mode {
	choices := []profile.Mode{profile.Client}
	if m.options.CanInstallService || m.options.ExistingService || m.options.LegacyService {
		choices = append(choices, profile.Service)
	}
	return append(choices, profile.Server)
}

func (m *setupModel) begin(mode profile.Mode) {
	m.mode, m.page, m.problem = mode, configure, ""
	m.focus("address")
	m.confirm = confirmation{}
	m.pool, m.idle, m.bbr = 0, transport.DefaultStreamIdle, false
	m.input, m.port = "", "3389"
	if mode == profile.Client {
		m.port = "1080"
		m.pool = transport.DefaultPoolSize
	}
	current := m.options.Current
	if mode == profile.Service && m.options.ExistingService && m.options.ServiceSettings.Mode == profile.Service {
		current = m.options.ServiceSettings
	}
	if mode == profile.Service && m.options.ExistingService {
		current.ManagedService = true
	}
	if current.Mode == mode && current.Validate() == nil {
		m.input = current.Host
		m.port = strconv.Itoa(current.Port)
		if current.PoolSize > 0 {
			m.pool = current.PoolSize
		}
		if current.StreamIdle != "" {
			m.idle = current.StreamIdle
		}
		m.bbr = current.BBR
	}
	if mode == profile.Service && m.options.LegacyService {
		if current := m.options.Current; current.Port > 0 {
			m.port = strconv.Itoa(current.Port)
		}
		if m.input != "" {
			m.page = review
		}
	}
}

func (m setupModel) settings() profile.Settings {
	port, _ := strconv.Atoi(m.port)
	s := profile.Settings{Mode: m.mode, Port: port, PoolSize: m.pool, StreamIdle: m.idle, BBR: m.bbr,
		ManagedService: m.mode == profile.Service && m.options.ExistingService,
	}
	if m.mode != profile.Client {
		s.Host = strings.TrimSpace(m.input)
	}
	return s
}

func (m *setupModel) validate() bool {
	m.problem = ""
	if m.mode == profile.Client && m.input == "" && m.options.HasSavedLink {
		m.target = "your saved connection"
	} else if m.mode == profile.Client {
		link, err := proto.ParseConnectionLink(m.input)
		if err != nil {
			m.problem = "Paste the complete rdpbroker:// link, including its certificate pin."
			return false
		}
		m.target = obs.SanitizeTerminal(link.ServerAddr)
		if m.options.Privacy {
			m.target = "a private server"
		}
	}
	if err := m.settings().Validate(); err != nil {
		m.problem = err.Error()
		return false
	}
	return true
}

func (m setupModel) fields() []string {
	fields := []string{"address", "port"}
	if m.mode == profile.Client {
		fields = append(fields, "pool")
	} else if runtime.GOOS == "linux" {
		fields = append(fields, "bbr")
	}
	return append(fields, "idle")
}

func (m *setupModel) focus(field string) {
	m.field = field
	m.replacePort = field == "port"
	m.poolPrefix = false
	m.dropLinkPaste = false
	m.cursor = 0
}

func (m *setupModel) moveField(by int) {
	fields := m.fields()
	for i, field := range fields {
		if m.field == field {
			m.focus(fields[(i+by+len(fields))%len(fields)])
			return
		}
	}
}

func (m *setupModel) choose(by int) {
	switch m.field {
	case "pool":
		m.poolPrefix = false
		m.pool = (m.pool-1+by+transport.MaxPoolSize)%transport.MaxPoolSize + 1
	case "bbr":
		m.bbr = !m.bbr
	case "idle":
		options := []transport.StreamIdle{"0", "5m", "15m", "30m", "1h", "2h", "6h", "24h"}
		i := 0
		for n, v := range options {
			if v == m.idle {
				i = n
				break
			}
		}
		m.idle = options[(i+by+len(options))%len(options)]
	}
}

func (m *setupModel) edit(key tea.KeyMsg) {
	m.problem = ""
	if m.field != "port" && m.field != "address" {
		switch key.Type {
		case tea.KeyLeft:
			m.choose(-1)
		case tea.KeyRight, tea.KeySpace:
			m.choose(1)
		case tea.KeyRunes:
			if m.field == "pool" && !key.Paste {
				digits := key.String()
				if m.poolPrefix && len(digits) == 1 {
					digits = "1" + digits
				}
				m.poolPrefix = false
				if n, err := strconv.Atoi(digits); err == nil && n > 0 && n <= transport.MaxPoolSize {
					m.pool = n
					m.poolPrefix = digits == "1"
				} else {
					m.problem = "Choose a pool limit between 1 and 16."
				}
			}
		}
		return
	}
	input := &m.input
	limit := int(proto.MaxLinkFileBytes) - 1
	if m.field == "port" {
		input, limit = &m.port, 5
	} else if m.mode != profile.Client {
		limit = 255
	}
	if key.Type == tea.KeyCtrlU || key.Type == tea.KeyBackspace || key.Type == tea.KeyEsc {
		m.dropLinkPaste = false
	}
	if key.Type == tea.KeyRunes || key.Type == tea.KeySpace {
		chunk := string(key.Runes)
		if key.Type == tea.KeySpace {
			chunk = " "
		}
		if key.Paste {
			chunk = proto.TrimConnectionLink(chunk)
		}
		if m.mode != profile.Client && m.field == "address" {
			if m.dropLinkPaste {
				m.problem = "Enter a host only. Press Esc to import a connection link instead."
				return
			}
			combined := strings.ToLower(*input + chunk)
			if strings.ContainsAny(chunk, "/@") || strings.Contains(combined, "rdpbroker:") {
				*input = ""
				m.cursor = 0
				m.dropLinkPaste = true
				m.problem = "Enter a host only. Press Esc to import a connection link instead."
				return
			}
		}
		if m.mode == profile.Client && m.field == "address" && key.Paste {
			lower := strings.ToLower(chunk)
			if strings.Contains(lower, "rdpbroker://") {
				if strings.Count(lower, "rdpbroker://") > 1 {
					m.problem = "Paste one connection link at a time."
					return
				}
				if len(chunk) > limit || strings.IndexFunc(chunk, unicode.IsControl) >= 0 {
					m.problem = "Input too long or contains a control character. Press Ctrl+U to clear."
					return
				}
				*input = chunk
				m.cursor = 0
				m.replacePort = false
				return
			}
		}
		if m.field == "port" && strings.Trim(chunk, "0123456789") != "" {
			m.problem = "Enter a numeric port."
			return
		}
		n := len(*input)
		if m.replacePort {
			n = 0
		}
		if n+len(chunk) > limit || strings.IndexFunc(chunk, unicode.IsControl) >= 0 {
			m.problem = "Input too long or contains a control character. Press Ctrl+U to clear."
			return
		}
		if m.replacePort {
			*input = ""
		}
		key.Runes = []rune(chunk)
	}
	m.replacePort = false
	m.cursor.edit(input, key)
}

func (m *setupModel) mouse(ev tea.MouseMsg, l screen) (tea.KeyMsg, bool) {
	if m.page == serverList {
		switch ev.Button {
		case tea.MouseButtonWheelUp:
			return keyFor("up"), true
		case tea.MouseButtonWheelDown:
			return keyFor("down"), true
		}
	}
	if ev.Button != tea.MouseButtonLeft {
		return tea.KeyMsg{}, false
	}
	id := l.at(ev)
	if id == "" {
		return tea.KeyMsg{}, false
	}
	if text, ok := strings.CutPrefix(id, "server-"); ok && m.page == serverList {
		n, err := strconv.Atoi(text)
		if err != nil || n < 0 || n >= len(m.servers.items) {
			return tea.KeyMsg{}, false
		}
		m.servers.index = n
		return keyFor("enter"), true
	}
	if field, ok := strings.CutPrefix(id, "field-"); ok {
		name, button, _ := strings.Cut(field, "-")
		m.focus(name)
		switch button {
		case "less":
			m.choose(-1)
		case "more":
			m.choose(1)
		}
		return tea.KeyMsg{}, false
	}
	return keyFor(id), true
}

func (m setupModel) maintenanceActions() []control {
	items := []control{{"u", "update"}}
	if m.options.Servers != nil && (m.options.Editing || m.options.HasSavedLink) {
		items = append([]control{{"c", "Saved servers"}}, items...)
	}
	if m.options.Installed {
		items = append(items, control{"D", "uninstall"})
	}
	return items
}

func (m setupModel) selectedAction(key tea.KeyMsg) tea.KeyMsg {
	if m.page == chooseMode && !key.Paste && (key.Type == tea.KeyRight || key.Type == tea.KeyEnter) {
		if i := m.selected - len(m.choices()); i >= 0 && i < len(m.maintenanceActions()) {
			return keyFor(m.maintenanceActions()[i].key)
		}
	}
	return key
}

func (m setupModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.page == serverList || m.page == serverForm || m.page == serverReview {
		return m.updateServers(msg)
	}
	switch key := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = key.Width, key.Height
	case tea.MouseMsg:
		if k, ok := m.mouse(key, m.layout()); ok {
			return m.Update(k)
		}
	case tea.KeyMsg:
		if key.Paste && m.page != chooseMode && m.page != configure {
			return m, nil
		}
		if key.Type == tea.KeyCtrlC {
			m.input = ""
			return m, tea.Quit
		}
		if key.Type == tea.KeyEsc || (key.Type == tea.KeyLeft && m.page == chooseMode) {
			m.confirm = confirmation{}
			switch {
			case m.page == chooseMode:
				return m, tea.Quit
			case m.page == review:
				m.page = configure
			default:
				m = newSetupWithSize(m)
			}
			return m, nil
		}
		switch m.page {
		case chooseMode:
			modes := m.choices()
			key = m.selectedAction(key)
			count := len(modes) + len(m.maintenanceActions())
			if key.Paste || (key.Type == tea.KeyRunes && (len(key.Runes) > 1 || strings.EqualFold(key.String(), "r"))) {
				m.begin(profile.Client)
				m.edit(key)
				return m, nil
			}
			switch key.String() {
			case "c":
				if m.options.Servers != nil {
					cmd := m.openServers(false)
					return m, cmd
				}
			case "q":
				return m, tea.Quit
			case "D":
				if m.options.Installed {
					m.page = confirmRemove
				}
			case "u":
				m.page = confirmUpdate
			case "up", "k", "shift+tab":
				m.selected = (m.selected + count - 1) % count
			case "down", "j", "tab":
				m.selected = (m.selected + 1) % count
			case "enter", "right":
				m.begin(modes[m.selected])
			case "1", "2", "3":
				i := int(key.String()[0] - '1')
				if i < len(modes) {
					m.selected = i
					m.begin(modes[i])
				}
			}
		case configure:
			switch key.Type {
			case tea.KeyTab, tea.KeyDown:
				m.moveField(1)
			case tea.KeyShiftTab, tea.KeyUp:
				m.moveField(-1)
			case tea.KeyEnter:
				if m.validate() {
					m.confirm = confirmation{}
					m.page = review
				}
			default:
				m.edit(key)
			}
		case confirmRemove, confirmUpdate:
			answer, ok := m.confirm.answer(key)
			if !ok {
				return m, nil
			}
			key = answer
			if key.String() == "y" || key.String() == "Y" {
				m.result.Action = CheckUpdate
				if m.page == confirmRemove {
					m.result.Action = RemoveInstallation
				}
				return m, tea.Quit
			}
			if key.Type == tea.KeyEnter || key.String() == "n" || key.String() == "N" {
				m = newSetupWithSize(m)
			}
		case review:
			answer, ok := m.confirm.answer(key)
			if !ok {
				return m, nil
			}
			key = answer
			save := key.String() == "y" || key.String() == "Y"
			if !save && key.Type != tea.KeyEnter && key.String() != "n" && key.String() != "N" {
				return m, nil
			}
			if !save && (m.mode != profile.Client || m.options.Editing) {
				m = newSetupWithSize(m)
				return m, nil
			}
			m.result = SetupResult{Settings: m.settings(), Save: save}
			if m.mode == profile.Client {
				m.result.Link = proto.TrimConnectionLink(m.input)
			}
			m.input = ""
			return m, tea.Quit
		}
	}
	return m, nil
}

func newSetupWithSize(previous setupModel) setupModel {
	m := newSetup(previous.options)
	m.width, m.height = previous.width, previous.height
	return m
}

func (m setupModel) View() string { return m.layout().text() }

func (m setupModel) layout() screen {
	w := max(14, min(68, m.width-8))
	dim := mutedStyle.Render
	accent := lipgloss.NewStyle().Foreground(colorBrand).Bold(true).Render
	var l screen
	wrap := lipgloss.NewStyle().Width(w)
	add := func(parts ...string) {
		for _, part := range parts {
			l.add(wrap.Render(part))
		}
	}
	row := func(id, label string) {
		y := len(l.rows)
		add(label)
		l.hit(0, y, w, len(l.rows)-y, id)
	}
	add(titleStyle.Render("rdp-broker")+"  "+dim(obs.SanitizeTerminal(version.Version)), "")
	button := func(k, label string) control { return control{k, dim(label)} }
	back := button("esc", "[Esc] back")
	switch m.page {
	case serverList, serverForm, serverReview:
		m.serverRows(&l, w)
	case chooseMode:
		if m.options.Editing {
			add("Settings", "")
		} else {
			add("What would you like to do?", "")
		}
		for i, mode := range m.choices() {
			name, detail := "Import a connection link", "Connect local applications to another device."
			if m.options.HasSavedLink {
				name, detail = "Edit connection", "Save another link or change local connection settings."
			}
			switch mode {
			case profile.Server:
				name, detail = "Create a link in this terminal", "Keep this terminal open while others connect."
			case profile.Service:
				name, detail = "Create a link with systemd (recommended)", "Keep the server running after logout. Requires sudo."
				if m.options.LegacyService {
					name, detail = "Migrate the existing service", "Keep its address, key and certificate. Restarts once."
				}
				if m.options.ExistingService {
					name, detail = "Edit the systemd service", "Update the public host, port or network settings."
				}
			}
			label := fmt.Sprintf("%d  %s", i+1, name)
			if i == m.selected {
				label = accent("› " + label)
			} else {
				label = "  " + label
			}
			if m.height >= 21 && w >= 46 {
				label += "\n" + dim("     "+detail)
			}
			row(strconv.Itoa(i+1), label)
			add("")
		}
		if m.options.Notice != "" {
			add(toastErrStyle.Render(obs.SanitizeTerminal(m.options.Notice)), "")
		}
		for i, item := range m.maintenanceActions() {
			text := "[" + item.key + "] " + item.label
			if m.selected == len(m.choices())+i {
				text = accent("› " + text)
			} else {
				text = dim("  " + text)
			}
			row(item.key, text)
		}
		if !m.options.Editing {
			back = button("q", "[q] quit")
		}
		add("")
		actions := []control{button("enter", "[→ Enter] open"), back}
		if m.options.Servers != nil && !m.options.Editing && !m.options.HasSavedLink {
			actions = append(actions, button("c", "[c] Saved servers"))
		}
		l.buttons(w, true, actions...)
	case confirmRemove:
		add("Uninstall rdp-broker? [y/N]", "",
			"This stops background connections and deletes this installation’s settings, saved links and private keys.",
			toastErrStyle.Render("Links you created here will stop working."), "")
		l.buttons(w, true, m.confirm.controls("cancel", "uninstall")...)
	case confirmUpdate:
		add("Check for and install a verified update? [y/N]", "")
		if runtime.GOOS == "windows" {
			add("An active Windows client will briefly reconnect.", "")
		}
		l.buttons(w, true, m.confirm.controls("cancel", "update")...)
	case configure:
		title, label, placeholder, hint := "Import a connection link", "Private link", "Paste here", "The link stays hidden. SOCKS5 listens on 127.0.0.1."
		portLabel := "SOCKS5 port"
		value := m.input
		if m.mode == profile.Client {
			if m.options.HasSavedLink {
				placeholder = "Use saved link, or paste another"
			}
			if value != "" {
				value = "••••••••  (hidden)"
			}
		} else {
			title, label, placeholder, hint = "Create a connection link", "Public host", "IP address or DNS name", "The server listens on all interfaces. Open the TCP port on your host."
			portLabel = "TCP port"
		}
		if m.mode == profile.Service {
			title = "Create a link with systemd"
			if m.options.LegacyService {
				title = "Migrate the existing systemd server"
			}
			if m.options.ExistingService {
				title = "Edit the systemd service"
				placeholder = "Keep current host or auto-detect"
				hint = "Leave Public host blank to keep the existing setting. The service keeps its bind address."
			}
		}
		field := func(id, text, v, empty string) {
			prefix := "  "
			v = obs.SanitizeTerminal(v)
			if m.field == id {
				prefix = accent("› ")
				text = accent(text)
				switch {
				case v == "":
					v = accent("▏") + dim(empty)
				case id == "address" && m.mode == profile.Client:
					v += accent("▏")
				case id == "address" || id == "port":
					v = m.cursor.show(v, accent("▏"))
				}
			} else if v == "" {
				v = dim(empty)
			}
			label := prefix + text + "   "
			if id != "address" && id != "port" {
				x := lipgloss.Width(label)
				y := len(l.rows)
				if x+lipgloss.Width(v) > w {
					label = strings.TrimRight(label, " ") + "\n  "
					y++
					x = 2
				}
				l.hit(x, y, 2, 1, "field-"+id+"-less")
				l.hit(x+2, y, lipgloss.Width(v)-2, 1, "field-"+id+"-more")
			}
			row("field-"+id, label+v)
		}
		add(title, "")
		field("address", label, value, placeholder)
		field("port", portLabel, m.port, "1–65535")
		if m.mode == profile.Client {
			field("pool", "Pool limit", fmt.Sprintf("‹ %d ›", m.pool), "")
		} else if runtime.GOOS == "linux" {
			algo := "System"
			if m.bbr {
				algo = "BBR"
			}
			field("bbr", "TCP control (BBR)", "‹ "+algo+" ›", "")
			if m.field == "bbr" {
				hint = "BBR applies to new connections. The running server checks availability."
				if m.bbr && m.options.BBRIssue != "" {
					hint = "Local check: " + bbrHint(m.options.BBRIssue)
				}
			}
		}
		idle := m.idle.String()
		if idle == "0" || idle == "0s" {
			idle = "Off"
		}
		field("idle", "Idle timeout", "‹ "+idle+" ›", "")
		if m.field == "idle" {
			hint = "Close a stream after this much time without data in either direction. Choose Off to keep silent streams."
		}
		if m.field == "pool" {
			hint = "Start with one connection and grow up to this limit under load."
		}
		add("", dim(hint), "")
		if m.problem != "" {
			add(toastErrStyle.Render(m.problem), "")
		}
		l.buttons(w, true, button("enter", "[Enter] review"), back, button("tab", "[Tab] field"), button("clear", "[Ctrl+U] clear"))
	case review:
		compact := m.height < 28 || w < 52
		if m.options.Editing {
			add(toastErrStyle.Render("Applying changes may stop the current connection."))
			if !compact {
				add("")
			}
		}
		no, yes := "cancel", "confirm"
		switch m.mode {
		case profile.Client:
			add("Connect to "+accent(m.target), "Local SOCKS5   "+m.settings().Address(), fmt.Sprintf("Pool limit %d   Idle timeout %s", m.pool, m.idle))
			if !compact {
				add("", "Save this private link for next time? [y/N]", dim("Owner-only file (0600)"), dim(obs.SanitizeTerminal(m.options.LinkPath)), "")
			} else {
				add("Save link for next time? [y/N]")
			}
			if runtime.GOOS == "windows" {
				if compact {
					add("Save enables boot start (UAC).")
				} else {
					add("Save to start at boot using a Windows service. Decline UAC to run at sign-in instead.", "")
				}
			}
			if !compact {
				add(dim("Other users on this computer can use the local port."), "")
			}
			no, yes = "connect once", "save & connect"
			if m.options.Editing {
				if !compact && m.input != "" && m.options.HasSavedLink {
					add(dim("Your previous server stays in Saved servers."), "")
				}
				no, yes = "cancel", "save & reconnect"
			}
		case profile.Server:
			add("Share "+accent(m.settings().Host)+" on TCP "+m.port, "",
				"Save the server settings and start listening? [y/N]", dim("The private key stays on this device. Press q to stop."), "")
			yes = "start server"
		case profile.Service:
			if m.options.LegacyService {
				add("Migrate the previous installation? [y/N]", "", "Keep the current port, certificate and key. This one-time restart disconnects active sessions.", "")
			} else if m.options.ExistingService {
				host := m.settings().Host
				if host == "" {
					host = "unchanged (including automatic detection)"
				}
				add("Public host   "+accent(host), "Apply settings on TCP "+m.port+"? [y/N]", "", "Changing service settings restarts the server and disconnects active sessions.", "")
			} else {
				add("Serve "+accent(m.settings().Host)+" on TCP "+m.port, "", "Install and enable the systemd service? [y/N]", dim("This requires administrator access. The service stays running after you exit."), "")
			}
		}
		if m.mode != profile.Client {
			info := "Idle timeout " + m.idle.String()
			if m.bbr {
				info += "   BBR when available"
			}
			add(info, "")
			if m.bbr && m.options.BBRIssue != "" {
				add(dim("Local check: "+bbrHint(m.options.BBRIssue)), dim("The server checks again at startup."), "")
			}
		}
		l.buttons(w, true, append(m.confirm.controls(no, yes), button("esc", "[Esc] edit"))...)
	}
	card := boxStyle.Copy().Padding(1, 2).Width(w + 4).Render(l.text())
	x, y := max(0, (m.width-lipgloss.Width(card))/2), max(0, (m.height-lipgloss.Height(card))/2)
	l.place(x+3, y+2)
	l.rows = strings.Split(lipgloss.Place(max(1, m.width), max(1, m.height), lipgloss.Center, lipgloss.Center, card), "\n")
	l.fit(m.height)
	return l
}
