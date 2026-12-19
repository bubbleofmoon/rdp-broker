package tui

import (
	"context"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/version"
)

// SetupOptions describes local capabilities. The wizard never needs to
// read an existing connection link or server key.
type SetupOptions struct {
	LinkPath          string
	CanInstallService bool
	ExistingService   bool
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
)

type SetupResult struct {
	Action   SetupAction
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
)

type setupModel struct {
	options       SetupOptions
	width, height int
	page          setupPage
	selected      int
	mode          profile.Mode
	editPort      bool
	replacePort   bool
	port, input   string
	target        string
	problem       string
	result        SetupResult
}

// RunSetup opens a self-contained first-run dashboard. No secret-bearing
// input is rendered, even when parsing fails or the terminal is resized.
func RunSetup(ctx context.Context, options SetupOptions) (SetupResult, error) {
	final, err := tea.NewProgram(newSetup(options), tea.WithContext(ctx), tea.WithAltScreen()).Run()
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
	m.mode, m.page, m.problem, m.editPort = mode, configure, "", false
	m.input, m.port = "", "3389"
	if mode == profile.Client {
		m.port = "1080"
	}
	if current := m.options.Current; current.Mode == mode && current.Validate() == nil {
		m.input = current.Host
		m.port = strconv.Itoa(current.Port)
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
	s := profile.Settings{Mode: m.mode, Port: port}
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
	}
	if err := m.settings().Validate(); err != nil {
		m.problem = err.Error()
		return false
	}
	return true
}

func (m *setupModel) edit(key tea.KeyMsg) {
	m.problem = ""
	if m.editPort && m.replacePort && key.Type == tea.KeyRunes {
		m.port = ""
	}
	m.replacePort = false
	input := &m.input
	limit := int(proto.MaxLinkFileBytes) - 1
	if m.editPort {
		input, limit = &m.port, 5
	} else if m.mode != profile.Client {
		limit = 255
	}
	switch key.Type {
	case tea.KeyCtrlU:
		*input = ""
	case tea.KeyBackspace, tea.KeyDelete:
		_, n := utf8.DecodeLastRuneInString(*input)
		*input = (*input)[:len(*input)-n]
	case tea.KeySpace, tea.KeyRunes:
		chunk := string(key.Runes)
		if key.Type == tea.KeySpace {
			chunk = " "
		}
		if key.Paste {
			chunk = proto.TrimConnectionLink(chunk)
		}
		if m.editPort && strings.Trim(chunk, "0123456789") != "" {
			m.problem = "Enter a numeric port."
			return
		}
		if len(*input)+len(chunk) > limit || strings.IndexFunc(chunk, unicode.IsControl) >= 0 {
			m.problem = "Input too long or contains a control character. Press Ctrl+U to clear."
			return
		}
		if m.mode != profile.Client && !m.editPort && strings.ContainsAny(chunk, "/@") {
			m.problem = "Enter a host only. Press Esc to import a connection link instead."
			return
		}
		*input += chunk
	}
}

func (m setupModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch key := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = key.Width, key.Height
	case tea.KeyMsg:
		if key.Type == tea.KeyCtrlC {
			m.input = ""
			return m, tea.Quit
		}
		if key.Type == tea.KeyEsc {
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
			if key.Paste || (key.Type == tea.KeyRunes && (len(key.Runes) > 1 || strings.EqualFold(key.String(), "r"))) {
				m.begin(profile.Client)
				m.edit(key)
				return m, nil
			}
			switch key.String() {
			case "q":
				return m, tea.Quit
			case "D":
				if m.options.Installed {
					m.page = confirmRemove
				}
			case "u":
				m.page = confirmUpdate
			case "up", "k", "shift+tab":
				m.selected = (m.selected + len(modes) - 1) % len(modes)
			case "down", "j", "tab":
				m.selected = (m.selected + 1) % len(modes)
			case "enter":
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
			case tea.KeyTab, tea.KeyShiftTab, tea.KeyUp, tea.KeyDown:
				m.editPort = !m.editPort
				m.replacePort = m.editPort
			case tea.KeyEnter:
				if m.validate() {
					m.page = review
				}
			default:
				m.edit(key)
			}
		case confirmRemove, confirmUpdate:
			if key.Paste {
				return m, nil
			}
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
			if key.Paste {
				return m, nil
			}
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

func (m setupModel) View() string {
	w := max(14, min(68, m.width-8))
	brand := titleStyle.Render("rdp-broker")
	dim := mutedStyle.Render
	accent := lipgloss.NewStyle().Foreground(colorBrand).Bold(true).Render
	var rows []string
	rows = append(rows, brand+"  "+dim(obs.SanitizeTerminal(version.Version)), "")
	var footer string
	switch m.page {
	case chooseMode:
		title := "What would you like to do?"
		if m.options.Editing {
			title = "Settings"
		}
		rows = append(rows, title, "")
		for i, mode := range m.choices() {
			name, detail := "Import a connection link", "Connect local applications to another device."
			if m.options.HasSavedLink {
				name, detail = "Edit connection", "Replace a saved link or change the local port."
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
					name, detail = "Edit the systemd service", "Update the public host or listening port."
				}
			}
			label := fmt.Sprintf("%d  %s", i+1, name)
			if i == m.selected {
				label = accent("› " + label)
			} else {
				label = "  " + label
			}
			rows = append(rows, label, dim("     "+detail), "")
		}
		if m.options.Notice != "" {
			rows = append(rows, toastErrStyle.Render(obs.SanitizeTerminal(m.options.Notice)), "")
		}
		footer = "↑↓ select   Enter open   u update"
		if m.options.Installed {
			footer += "   D uninstall"
		}
		if m.options.Editing {
			footer += "   Esc back"
		} else {
			footer += "   q quit"
		}
	case confirmRemove:
		rows = append(rows, "Uninstall rdp-broker? [y/N]", "",
			"This stops background connections and deletes this installation’s settings, saved link and private keys.",
			toastErrStyle.Render("Links you created here will stop working."), "")
		footer = "y uninstall   Enter cancel"
	case confirmUpdate:
		rows = append(rows, "Check for and install a verified update? [y/N]", "")
		if runtime.GOOS == "windows" {
			rows = append(rows, "An active Windows client will briefly reconnect.", "")
		}
		footer = "y update   Enter cancel"
	case configure:
		title, label, placeholder, hint := "Import a connection link", "Private link", "Paste here", "The link stays hidden. SOCKS5 listens on 127.0.0.1."
		value := m.input
		portLabel := "SOCKS5 port"
		if m.mode == profile.Client {
			if m.options.HasSavedLink {
				placeholder = "Use saved link, or paste a replacement"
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
			}
		}
		field := func(text, value, placeholder string, active bool) string {
			prefix := "  "
			if active {
				prefix = accent("› ")
				text = accent(text)
			}
			if value == "" {
				value = dim(placeholder)
			} else {
				value = obs.SanitizeTerminal(value)
			}
			if active {
				value += accent("▏")
			}
			return prefix + text + "   " + value
		}
		rows = append(rows, title, "", field(label, value, placeholder, !m.editPort), field(portLabel, m.port, "1–65535", m.editPort), "", dim(hint), "")
		if m.problem != "" {
			rows = append(rows, toastErrStyle.Render(m.problem), "")
		}
		footer = "Tab field   Ctrl+U clear   Enter review   Esc back"
	case review:
		if m.options.Editing {
			rows = append(rows, toastErrStyle.Render("Applying changes may stop the current connection."), "")
		}
		switch m.mode {
		case profile.Client:
			rows = append(rows, "Connect to "+accent(m.target), "Local SOCKS5   "+m.settings().Address(), "",
				"Save this private link for next time? [y/N]", dim("Owner-only file (0600)"), dim(obs.SanitizeTerminal(m.options.LinkPath)), "")
			if runtime.GOOS == "windows" {
				rows = append(rows, "Save to start at boot using a Windows service. Decline UAC to run at sign-in instead.", "")
			}
			rows = append(rows, dim("Other users on this computer can use the local port."), "")
			footer = "y save & connect   Enter connect once   Esc edit"
			if m.options.Editing {
				footer = "y save & reconnect   Enter cancel   Esc edit"
			}
		case profile.Server:
			rows = append(rows, "Share "+accent(m.settings().Host)+" on TCP "+m.port, "",
				"Save the server settings and start listening? [y/N]", dim("The private key stays on this device. Press q to stop."), "")
			footer = "y start server   Enter cancel   Esc edit"
		case profile.Service:
			if m.options.LegacyService {
				rows = append(rows, "Migrate the previous installation? [y/N]", "",
					"Keep the current port, certificate and key. This one-time restart disconnects active sessions.", "")
			} else if m.options.ExistingService {
				rows = append(rows, "Apply "+accent(m.settings().Host)+" on TCP "+m.port+"? [y/N]", "",
					"Changing service settings restarts the server and disconnects active sessions.", "")
			} else {
				rows = append(rows, "Serve "+accent(m.settings().Host)+" on TCP "+m.port, "",
					"Install and enable the systemd service? [y/N]", dim("This requires administrator access. The service stays running after you exit."), "")
			}
			footer = "y confirm   Enter cancel   Esc back"
		}
	}
	rows = append(rows, dim(footer))
	card := boxStyle.Copy().Padding(1, 2).Width(w + 4).Render(strings.Join(rows, "\n"))
	return lipgloss.Place(max(1, m.width), max(1, m.height), lipgloss.Center, lipgloss.Center, card)
}
