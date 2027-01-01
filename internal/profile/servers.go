package profile

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

// The active link is still client.link. Background clients and server
// processes never need access to the saved server list.
const (
	maxServers    = 64
	maxBookBytes  = 1 << 20
	maxServerName = 40
)

var (
	ErrInvalidServer   = errors.New("enter a complete private link with a certificate pin")
	ErrServerName      = errors.New("use a short display name without links or control characters")
	ErrDuplicateServer = errors.New("this connection is already saved")
	ErrServerLimit     = errors.New("the server list is full, remove an unused server first")
	ErrServerFile      = errors.New("cannot read the saved servers, check the private files and permissions")
	ErrServersChanged  = errors.New("saved servers changed, reopen the list and choose again")
	ErrCurrentServer   = errors.New("this server is already selected")
)

// SavedServer contains display information only. Link credentials never
// enter the list, including through the untrusted link fragment.
type SavedServer struct {
	Name, Address string
	Current       bool
	index         int
	revision      [32]byte
	pinHashes     []string
}

func normalizePin(p string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(p)), "sha256:")
}

func (s SavedServer) MatchesPins(pins []string) bool {
	if len(s.pinHashes) == 0 || len(s.pinHashes) != len(pins) {
		return false
	}
	for i := range pins {
		if normalizePin(s.pinHashes[i]) != normalizePin(pins[i]) {
			return false
		}
	}
	return true
}

type serverEntry struct {
	Name string `json:"name,omitempty"`
	Link string `json:"link"`
}

type serverBook struct {
	entries         []serverEntry
	links           []proto.ConnectionLink
	stored          int
	original        []byte
	active          []byte
	current         int
	externalCurrent bool
	revision        [32]byte
}

func (s Store) serversPath() string { return filepath.Join(s.Dir, "servers.json") }

// ValidateServerName also guards the visible, optional name field during
// editing. A misplaced paste into this field must never echo a link.
func ValidateServerName(name string) error {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxServerName ||
		strings.ContainsAny(name, "/@\\") || strings.Contains(strings.ToLower(name), "rdpbroker:") ||
		strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) >= 0 {
		return ErrServerName
	}
	return nil
}

func nameContainsPSK(name string, psk []byte) bool {
	if len(psk) == 0 {
		return false
	}
	p := string(psk)
	return name == p || (len(p) >= 4 && strings.Contains(name, p))
}

func validateBookNames(b serverBook) error {
	for _, entry := range b.entries {
		for _, link := range b.links {
			if nameContainsPSK(entry.Name, link.PSK) {
				return ErrServerName
			}
		}
	}
	return nil
}

func (e serverEntry) parse() (proto.ConnectionLink, error) {
	if !utf8.ValidString(e.Link) || len(e.Link)+1 > proto.MaxLinkFileBytes {
		return proto.ConnectionLink{}, ErrInvalidServer
	}
	link, err := proto.ParseConnectionLink(e.Link)
	if err != nil || strings.TrimSpace(string(link.PSK)) == "" {
		return proto.ConnectionLink{}, ErrInvalidServer
	}
	if ValidateServerName(e.Name) != nil || nameContainsPSK(e.Name, link.PSK) {
		return proto.ConnectionLink{}, ErrServerName
	}
	return link, nil
}

func (b *serverBook) find(link proto.ConnectionLink) int {
	return slices.IndexFunc(b.links, link.Equal)
}

func (s Store) readServers() (serverBook, error) {
	b := serverBook{current: -1}
	if _, err := securefile.ValidateExistingSafeDir(s.Dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return b, ErrServerFile
	}
	raw, err := securefile.ReadOwnerOnlyFile(s.serversPath(), maxBookBytes)
	switch {
	case err == nil:
		if json.Unmarshal(raw, &b.entries) != nil || b.entries == nil || len(b.entries) > maxServers {
			return b, ErrServerFile
		}
		for _, entry := range b.entries {
			link, err := entry.parse()
			if err != nil || b.find(link) >= 0 {
				return b, ErrServerFile
			}
			b.links = append(b.links, link)
		}
	case !errors.Is(err, os.ErrNotExist):
		return b, ErrServerFile
	}
	b.stored = len(b.entries)
	b.original = raw
	active, err := securefile.ReadOwnerOnlyFile(s.LinkPath(), proto.MaxLinkFileBytes)
	// Old Mac installations can have a link in Application Support. Follow
	// the startup adapter's read policy, but write and restore only the
	// canonical file. Explicit stores never consult another user's profile.
	b.active = active
	if errors.Is(err, os.ErrNotExist) && s.defaults != nil {
		if path := s.defaults.FindExistingLinkFile(); path != "" && path != s.LinkPath() {
			active, err = securefile.ReadOwnerOnlyFile(path, proto.MaxLinkFileBytes)
		}
	}
	// Bind every selection to the exact view the operator reviewed. A
	// second dashboard must not make an index refer to a different link.
	b.revision = sha256.Sum256(append(append(raw, 0), active...))
	if errors.Is(err, os.ErrNotExist) {
		if err := validateBookNames(b); err != nil {
			return b, ErrServerFile
		}
		return b, nil
	}
	if err != nil {
		return b, ErrServerFile
	}
	entry := serverEntry{Link: proto.TrimConnectionLink(string(active))}
	link, err := entry.parse()
	if err != nil {
		return b, ErrServerFile
	}
	b.current = b.find(link)
	if b.current < 0 {
		b.current = len(b.entries)
		b.entries = append(b.entries, entry)
		b.links = append(b.links, link)
		b.externalCurrent = true
	}
	if err := validateBookNames(b); err != nil {
		return b, ErrServerFile
	}
	return b, nil
}

// Servers returns a display-only snapshot including any legacy client.link.
func (s Store) Servers() ([]SavedServer, error) {
	b, err := s.readServers()
	if err != nil {
		return nil, err
	}
	list := make([]SavedServer, len(b.entries))
	for i, entry := range b.entries {
		pins := make([]string, len(b.links[i].CertPins))
		for j, p := range b.links[i].CertPins {
			pins[j] = p.String()
		}
		list[i] = SavedServer{Name: entry.Name, Address: b.links[i].ServerAddr, Current: i == b.current, index: i, revision: b.revision, pinHashes: pins}
	}
	return list, nil
}

func CurrentServer(list []SavedServer) SavedServer {
	for _, server := range list {
		if server.Current {
			return server
		}
	}
	return SavedServer{}
}

func (s Store) writeServers(b serverBook) ([]byte, error) {
	if len(b.entries) > maxServers {
		return nil, ErrServerLimit
	}
	raw, err := json.Marshal(b.entries)
	if err != nil || len(raw)+1 > maxBookBytes {
		return nil, ErrServerLimit
	}
	raw = append(raw, '\n')
	return raw, securefile.WriteOwnerOnlyFile(s.serversPath(), raw)
}

// AddServer saves a standby connection without applying it.
func (s Store) AddServer(name, raw string) error {
	entry := serverEntry{Name: strings.TrimSpace(name), Link: proto.TrimConnectionLink(raw)}
	link, err := entry.parse()
	if err != nil {
		return err
	}
	return s.editServers(func(b *serverBook) error {
		if b.find(link) >= 0 {
			return ErrDuplicateServer
		}
		b.entries = append(b.entries, entry)
		b.links = append(b.links, link)
		return validateBookNames(*b)
	})
}

func (s Store) RenameServer(server SavedServer, name string) error {
	return s.editServers(func(b *serverBook) error {
		i, err := b.resolve(server)
		if err != nil {
			return err
		}
		b.entries[i].Name = strings.TrimSpace(name)
		if _, err = b.entries[i].parse(); err != nil {
			return err
		}
		if err := validateBookNames(*b); err != nil {
			return err
		}
		if b.externalCurrent && i < b.stored && len(b.entries) > maxServers {
			b.entries = b.entries[:b.stored]
			b.links = b.links[:b.stored]
			b.externalCurrent = false
		}
		return nil
	})
}

func (s Store) RemoveServer(server SavedServer) error {
	return s.editServers(func(b *serverBook) error {
		i, err := b.resolve(server)
		if err != nil {
			return err
		}
		if i == b.current {
			return ErrCurrentServer
		}
		b.entries = slices.Delete(b.entries, i, i+1)
		b.links = slices.Delete(b.links, i, i+1)
		if b.externalCurrent && len(b.entries) > maxServers {
			b.entries = b.entries[:len(b.entries)-1]
			b.links = b.links[:len(b.links)-1]
			b.externalCurrent = false
		}
		return nil
	})
}

func (s Store) editServers(change func(*serverBook) error) error {
	lock, err := s.lockSettings()
	if err != nil {
		return err
	}
	defer lock.Release()
	b, err := s.readServers()
	if err != nil {
		return err
	}
	if err := change(&b); err != nil {
		return err
	}
	_, err = s.writeServers(b)
	return err
}

func (b *serverBook) resolve(server SavedServer) (int, error) {
	if server.revision != b.revision || server.index < 0 || server.index >= len(b.entries) {
		return 0, ErrServersChanged
	}
	return server.index, nil
}

// SwitchServer commits an explicitly selected connection using the current
// local settings. Only the owner of the running client receives the link.
func (s Store) SwitchServer(server SavedServer, settings Settings, apply func(string) error) error {
	return s.applyClient(settings, "", &server, apply)
}

// ApplyClient uses the same local transaction for an explicitly pasted
// link as for a selection from the list. Only a successful activation
// should retain the new link.
func (s Store) ApplyClient(settings Settings, link string, apply func(string) error) error {
	return s.applyClient(settings, link, nil, apply)
}

func (s Store) applyClient(settings Settings, link string, selected *SavedServer, apply func(string) error) error {
	if settings.Mode != Client {
		return errors.New("select a server from the client dashboard")
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	lock, err := s.lockSettings()
	if err != nil {
		return err
	}
	defer lock.Release()
	b, err := s.readServers()
	if err != nil {
		return err
	}
	if selected != nil {
		// A temporary connection can return to the saved default.
		i, err := b.resolve(*selected)
		if err != nil {
			return err
		}
		link = b.entries[i].Link
	}
	return s.saveClientLocked(b, settings, link, apply)
}

func shouldPersistServerBook(b serverBook) bool {
	return len(b.entries) > 1 && len(b.entries) > b.stored
}

// Keep the settings lock through local activation. Restore only our own
// writes on failure, never overwrite a concurrent external link edit.
func (s Store) saveClientLocked(b serverBook, settings Settings, link string, apply func(string) error) (result error) {
	entry := serverEntry{Link: proto.TrimConnectionLink(link)}
	parsed, err := entry.parse()
	if err != nil {
		return err
	}
	replacingActive := b.current < 0 || !parsed.Equal(b.links[b.current])
	if b.find(parsed) < 0 {
		b.entries = append(b.entries, entry)
		b.links = append(b.links, parsed)
	}
	if err := validateBookNames(b); err != nil {
		return err
	}
	if len(b.entries) > maxServers && (replacingActive || b.find(parsed) >= b.stored && !b.externalCurrent) {
		return ErrServerLimit
	}
	previous, err := securefile.ReadOwnerOnlyFile(s.settingsPath(), 4096)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	next, err := settings.bytes()
	if err != nil {
		return err
	}
	if shouldPersistServerBook(b) && len(b.entries) <= maxServers {
		written, err := s.writeServers(b)
		if err != nil {
			return err
		}
		defer func() {
			if result != nil {
				result = errors.Join(result, restorePrivate(s.serversPath(), written, b.original))
			}
		}()
	}
	if _, err := autostart.New(autostart.Options{}).SaveLinkFile(s.LinkPath(), entry.Link); err != nil {
		return err
	}
	restoreLink := func() error {
		return restorePrivate(s.LinkPath(), []byte(entry.Link+"\n"), b.active)
	}
	if err := securefile.WriteOwnerOnlyFile(s.settingsPath(), next); err != nil {
		return errors.Join(err, restoreLink())
	}
	if apply != nil {
		if err := apply(entry.Link); err != nil {
			return errors.Join(err, restoreLink(), restorePrivate(s.settingsPath(), next, previous))
		}
	}
	return nil
}

func restorePrivate(path string, written, before []byte) error {
	now, err := securefile.ReadOwnerOnlyFile(path, int64(len(written)))
	if err != nil || !bytes.Equal(now, written) {
		return ErrServersChanged
	}
	if before == nil {
		return os.Remove(path)
	}
	return securefile.WriteOwnerOnlyFile(path, before)
}
