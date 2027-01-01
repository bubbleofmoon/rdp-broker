package tui

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
)

type serverAction uint8

const (
	loadServers serverAction = iota
	addServer
	renameServer
	deleteServer
	selectServer
)

type serverPicker struct {
	items   []profile.SavedServer
	index   int
	direct  bool
	action  serverAction
	name    string
	pending *serverRequest
}

type serverRequest struct{ action serverAction }
type serverListMsg struct {
	request *serverRequest
	items   []profile.SavedServer
	err     error
}

func (m *setupModel) openServers(direct bool) tea.Cmd {
	m.page = serverList
	m.servers = serverPicker{direct: direct}
	return m.requestServers()
}

// File reads and edits stay off the event loop. Only switching should
// return a result to the launcher and close the running dashboard.
func (m *setupModel) requestServers() tea.Cmd {
	p := &m.servers
	req := &serverRequest{p.action}
	p.pending = req
	var selected profile.SavedServer
	if len(p.items) > 0 {
		selected = p.items[p.index]
	}
	store, name, link := *m.options.Servers, p.name, m.input
	m.input, p.name, m.target, m.problem = "", "", "", ""
	m.page = serverList
	return func() tea.Msg {
		var err error
		switch req.action {
		case addServer:
			err = store.AddServer(name, link)
		case renameServer:
			err = store.RenameServer(selected, name)
		case deleteServer:
			err = store.RemoveServer(selected)
		}
		items, readErr := store.Servers()
		if readErr != nil {
			err = readErr
		}
		return serverListMsg{req, items, err}
	}
}

func (m *setupModel) finishServers(msg serverListMsg) {
	p := &m.servers
	if p.pending == nil || p.pending != msg.request {
		return
	}
	action := p.pending.action
	p.pending = nil
	p.items = msg.items
	p.index = min(p.index, max(0, len(p.items)-1))
	if msg.err != nil {
		m.problem = "Cannot access saved servers. Check file permissions and try again."
		for _, known := range []error{profile.ErrInvalidServer, profile.ErrServerName, profile.ErrDuplicateServer, profile.ErrServerLimit, profile.ErrServersChanged, profile.ErrCurrentServer} {
			if errors.Is(msg.err, known) {
				m.problem = known.Error()
				break
			}
		}
		return
	}
	switch action {
	case loadServers:
		for i, item := range p.items {
			if item.Current {
				p.index = i
				break
			}
		}
	case addServer:
		p.index = max(0, len(p.items)-1)
	}
}

func (m *setupModel) backToServers() {
	m.page = serverList
	m.input, m.servers.name, m.problem, m.target = "", "", "", ""
	m.confirm = confirmation{}
}

func (m setupModel) updateServers(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch key := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = key.Width, key.Height
	case serverListMsg:
		m.finishServers(key)
	case tea.MouseMsg:
		if k, ok := m.mouse(key, m.layout()); ok {
			return m.updateServers(k)
		}
	case tea.KeyMsg:
		if key.Paste && (m.page != serverForm || key.Type != tea.KeyRunes) {
			return m, nil
		}
		p := &m.servers
		if p.pending != nil && p.pending.action != loadServers {
			return m, nil
		}
		if key.Type == tea.KeyCtrlC {
			return newSetupWithSize(m), tea.Quit
		}
		if key.Type == tea.KeyEsc || (key.Type == tea.KeyLeft && m.page == serverList) {
			if m.page != serverList {
				m.backToServers()
				return m, nil
			}
			if p.direct {
				return newSetupWithSize(m), tea.Quit
			}
			return newSetupWithSize(m), nil
		}
		if p.pending != nil {
			return m, nil
		}
		var cmd tea.Cmd
		switch m.page {
		case serverForm:
			cmd = m.serverFormKey(key)
		case serverReview:
			cmd = m.serverReviewKey(key)
		default:
			m.serverListKey(key)
		}
		return m, cmd
	}
	return m, nil
}

// client.link selects the default for the next start. A one-time client
// or an attachment can still be using a different connection.
func (m setupModel) activeServer(item profile.SavedServer) bool {
	if !item.Current || m.options.Temporary {
		return false
	}
	if m.options.liveAddress == "" {
		return true
	}
	if m.options.liveAddress != item.Address {
		return false
	}
	if m.options.CurrentServer.Address != "" {
		return m.options.CurrentServer.Current &&
			m.options.CurrentServer.Address == item.Address &&
			m.options.CurrentServer.Name == item.Name
	}
	return true
}

func (m *setupModel) serverListKey(key tea.KeyMsg) {
	p := &m.servers
	if key.String() == "a" {
		m.backToServers()
		m.mode, m.page, p.action = profile.Client, serverForm, addServer
		m.focus("address")
		return
	}
	if len(p.items) == 0 {
		return
	}
	m.problem = ""
	switch key.String() {
	case "up", "k", "shift+tab":
		p.index = (p.index + len(p.items) - 1) % len(p.items)
	case "down", "j", "tab":
		p.index = (p.index + 1) % len(p.items)
	case "home":
		p.index = 0
	case "end":
		p.index = len(p.items) - 1
	case "r":
		m.page, p.action = serverForm, renameServer
		p.name = p.items[p.index].Name
		m.focus("name")
	case "d":
		if p.items[p.index].Current {
			m.problem = "Switch to another server before deleting the current one."
			return
		}
		m.page, p.action = serverReview, deleteServer
		m.confirm = confirmation{}
	case "right", "enter":
		if m.activeServer(p.items[p.index]) {
			m.problem = "This is the current server."
			return
		}
		m.page, p.action = serverReview, selectServer
		m.confirm = confirmation{}
	}
}

func (m *setupModel) serverFormKey(key tea.KeyMsg) tea.Cmd {
	p := &m.servers
	m.problem = ""
	switch key.Type {
	case tea.KeyTab, tea.KeyShiftTab, tea.KeyUp, tea.KeyDown:
		if p.action == addServer && m.field == "name" {
			m.focus("address")
		} else {
			m.focus("name")
		}
	case tea.KeyEnter:
		if p.action == renameServer {
			return m.requestServers()
		}
		link, err := proto.ParseConnectionLink(m.input)
		if err != nil || strings.TrimSpace(string(link.PSK)) == "" {
			m.problem = profile.ErrInvalidServer.Error()
			return nil
		}
		psk := string(link.PSK)
		if m.dropLinkPaste || profile.ValidateServerName(p.name) != nil || p.name == psk || (len(psk) >= 4 && strings.Contains(p.name, psk)) {
			p.name = ""
			m.cursor = 0
			m.dropLinkPaste = false
			m.problem = profile.ErrServerName.Error()
			return nil
		}
		m.target = obs.SanitizeTerminal(link.ServerAddr)
		m.page = serverReview
		m.confirm = confirmation{}
	default:
		if m.field == "address" {
			m.edit(key)
			return nil
		}
		if key.Type == tea.KeyCtrlU || key.Type == tea.KeyBackspace || key.Type == tea.KeyEsc {
			m.dropLinkPaste = false
		}
		if m.dropLinkPaste && (key.Type == tea.KeyRunes || key.Type == tea.KeySpace) {
			m.problem = profile.ErrServerName.Error()
			return nil
		}
		name, cursor := p.name, m.cursor
		cursor.edit(&name, key)
		if strings.Contains(strings.ToLower(name), "rdpbroker:") || strings.ContainsAny(name, "/@\\") {
			p.name = ""
			m.cursor = 0
			m.dropLinkPaste = true
			m.problem = profile.ErrServerName.Error()
			return nil
		}
		if err := profile.ValidateServerName(name); err != nil {
			m.problem = profile.ErrServerName.Error()
			return nil
		}
		if p.action == addServer {
			if link, err := proto.ParseConnectionLink(m.input); err == nil {
				psk := string(link.PSK)
				if psk != "" && (name == psk || (len(psk) >= 4 && strings.Contains(name, psk))) {
					p.name = ""
					m.cursor = 0
					m.dropLinkPaste = true
					m.problem = profile.ErrServerName.Error()
					return nil
				}
			}
		}
		p.name, m.cursor = name, cursor
	}
	return nil
}

func (m *setupModel) serverReviewKey(key tea.KeyMsg) tea.Cmd {
	answer, ok := m.confirm.answer(key)
	if !ok {
		return nil
	}
	if !strings.EqualFold(answer.String(), "y") {
		m.backToServers()
		return nil
	}
	p := &m.servers
	if p.action != selectServer {
		return m.requestServers()
	}
	local := m.options.Current
	if local.Mode == "" {
		local = profile.Settings{Mode: profile.Client, Port: 1080}
	}
	m.result = SetupResult{Action: SwitchServer, Server: p.items[p.index], Settings: local, Save: true}
	return tea.Quit
}

func (m setupModel) serverLabel(i int) string {
	if m.options.Privacy {
		return "Server " + strconv.Itoa(i+1)
	}
	item := m.servers.items[i]
	if item.Name == "" {
		return obs.SanitizeTerminal(item.Address)
	}
	return obs.SanitizeTerminal(item.Name + "  ·  " + item.Address)
}

func (m setupModel) serverRows(l *screen, w int) {
	p := m.servers
	accent := lipgloss.NewStyle().Foreground(colorBrand).Bold(true).Render
	add := func(text string) { l.add(lipgloss.NewStyle().Width(w).Render(text)) }
	row := func(id, label string) {
		y := len(l.rows)
		add(label)
		l.hit(0, y, w, len(l.rows)-y, id)
	}
	problem := func() {
		if m.problem != "" {
			add(toastErrStyle.Render(m.problem))
			l.add("")
		}
	}
	back := control{"esc", "[Esc] back"}
	switch m.page {
	case serverReview:
		yes := "switch"
		switch p.action {
		case addServer:
			yes = "save"
			target := m.target
			if m.options.Privacy {
				target = "private address"
			}
			add("Save server " + accent(target) + "?")
			add("Only your account can read the saved link. The current connection will stay open.")
		case deleteServer:
			yes = "delete"
			add("Delete " + accent(m.serverLabel(p.index)) + "?")
			add("You will need the original link to add it again.")
		default:
			add("Switch to " + accent(m.serverLabel(p.index)) + "?")
			add("Active connections will close. The local port and network settings stay the same.")
		}
		l.add("")
		l.buttons(w, true, m.confirm.controls("cancel", yes)...)
		return
	case serverForm:
		submit := "[Enter] save"
		if p.action == addServer {
			add("Add a server")
			l.add("")
			submit = "[Enter] review"
			label := "  Private link   "
			if m.field == "address" {
				label = accent("› Private link   ")
			}
			if m.input == "" {
				label += "Paste here"
			} else {
				label += "••••••••  (hidden)"
			}
			row("field-address", label)
		} else {
			add("Rename " + m.serverLabel(p.index))
			l.add("")
		}
		label := "  Name   "
		name := p.name
		if m.field == "name" {
			label = accent("› Name   ")
			name = m.cursor.show(name, accent("▏"))
		}
		if m.options.Privacy && p.name != "" {
			name = "••••••••"
		}
		if p.name == "" {
			name += mutedStyle.Render("Optional")
		}
		row("field-name", label+name)
		l.add("")
		add(mutedStyle.Render("Leave the name blank to use the server address."))
		l.add("")
		problem()
		buttons := []control{{"enter", submit}, back, {"clear", "[Ctrl+U] clear"}}
		if p.action == addServer {
			buttons = append(buttons, control{"tab", "[Tab] field"})
		}
		l.buttons(w, true, buttons...)
		return
	}

	position := min(p.index+1, len(p.items))
	add(fmt.Sprintf("Saved servers   %d/%d   ↑↓", position, len(p.items)))
	l.add("")
	if p.pending != nil {
		add("Loading saved servers…")
		return
	}
	visible := min(len(p.items), max(1, min(12, m.height-14)))
	first := max(0, p.index-visible+1)
	for i := first; i < first+visible; i++ {
		mark := ""
		if m.activeServer(p.items[i]) {
			mark = "  • current"
		} else if p.items[i].Current {
			mark = "  • default"
		}
		name := lipgloss.NewStyle().MaxWidth(max(1, w-lipgloss.Width(mark)-2)).Render(m.serverLabel(i))
		line := name + mark
		if i == p.index {
			line = accent("› " + line)
		} else {
			line = "  " + line
		}
		row("server-"+strconv.Itoa(i), line)
	}
	if len(p.items) == 0 && m.problem == "" {
		add("No saved servers.")
	}
	l.add("")
	problem()
	buttons := []control{{"a", "[a] add"}}
	if len(p.items) > 0 {
		buttons = append(buttons, control{"enter", "[Enter] switch"}, control{"r", "[r] rename"}, control{"d", "[d] delete"})
	}
	l.buttons(w, true, append(buttons, back)...)
}
