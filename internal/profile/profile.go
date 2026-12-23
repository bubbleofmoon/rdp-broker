// Package profile stores the local choice made in the setup dashboard.
// Secret material lives in separate owner-only files, never in settings.json.
package profile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
)

type Mode string

const (
	Client  Mode = "client"
	Server  Mode = "server"
	Service Mode = "service"
)

type Settings struct {
	PoolSize       int                  `json:"pool,omitempty"`
	StreamIdle     transport.StreamIdle `json:"stream_idle,omitempty"`
	BBR            bool                 `json:"bbr,omitempty"`
	Mode           Mode                 `json:"mode"`
	Port           int                  `json:"port,omitempty"`
	Host           string               `json:"public_host,omitempty"`
	ManagedService bool                 `json:"managed_service,omitempty"`
}

// SameClientOptions compares effective values, including defaults in older
// settings files. A server-only change does not rewrite a startup job.
func (s Settings) SameClientOptions(other Settings) bool {
	pool := func(n int) int {
		if n == 0 {
			return transport.DefaultPoolSize
		}
		return n
	}
	return s.Mode == Client && other.Mode == Client && s.Port == other.Port &&
		pool(s.PoolSize) == pool(other.PoolSize) && s.StreamIdle.String() == other.StreamIdle.String()
}

func (s Settings) Address() string {
	host := ""
	if s.Mode == Client {
		host = "127.0.0.1"
	} else if ip := net.ParseIP(strings.Trim(s.Host, "[]")); ip != nil && ip.IsLoopback() {
		host = ip.String()
	} else if strings.EqualFold(s.Host, "localhost") {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(s.Port))
}

// AdoptClientAddress preserves a live loopback port when the user edits
// an unrelated setting or opens a pre-profile Windows registration.
func (s *Settings) AdoptClientAddress(addr string) {
	if s.Mode != Client {
		return
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return
	}
	if n, err := strconv.Atoi(port); err == nil && n > 0 && n <= 65535 {
		s.Port = n
	}
}

func (s Settings) Validate() error {
	if _, err := s.StreamIdle.Duration(); err != nil {
		return err
	}
	if s.PoolSize < 0 || s.PoolSize > transport.MaxPoolSize || (s.Mode != Client && s.PoolSize != 0) {
		return errors.New("use a client connection pool limit of 1 to 16")
	}
	if s.Mode == Client && s.BBR {
		return errors.New("BBR applies to Linux servers")
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("use a port between 1 and 65535")
	}
	switch s.Mode {
	case Client:
		if s.Host != "" {
			return errors.New("client address must come from a connection link")
		}
	case Server, Service:
		host := s.Host
		// A managed unit can already advertise an explicit host:port or
		// discover its public host. Neither is a request to change its bind.
		if s.Mode == Service && s.ManagedService {
			if host == "" {
				return nil
			}
			if h, p, err := net.SplitHostPort(host); err == nil {
				port, err := strconv.ParseUint(p, 10, 16)
				if err != nil || port == 0 {
					return errors.New("invalid advertised port")
				}
				host = h
			}
		}
		if host == "" || len(host) > 255 || strings.ContainsAny(host, "@/\\?#%\"'$") || strings.HasPrefix(host, "-") {
			return errors.New("enter a public IP address or host name")
		}
		// Keep the advertised port and listener port in sync. An address
		// with a colon must be a plain IPv6 literal, never host:port.
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip != nil {
			if ip.IsUnspecified() || (host != strings.Trim(host, "[]") && host != "["+strings.Trim(host, "[]")+"]") {
				return errors.New("enter a reachable IP address")
			}
		} else {
			for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
				if len(label) < 1 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") ||
					strings.Trim(label, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
					return errors.New("enter a host without a scheme or port")
				}
			}
		}
	default:
		return errors.New("unsupported profile mode")
	}
	return nil
}

// Store uses the same configuration directory as the start-on-boot adapter.
type Store struct {
	Dir      string
	defaults *autostart.Manager
}

func DefaultStore() (Store, error) {
	manager := autostart.New(autostart.Options{})
	path, err := manager.DefaultLinkFilePath()
	if err != nil {
		return Store{}, err
	}
	return Store{Dir: filepath.Dir(path), defaults: manager}, nil
}

func (s Store) LinkPath() string     { return filepath.Join(s.Dir, "client.link") }
func (s Store) ServerDir() string    { return filepath.Join(s.Dir, "server") }
func (s Store) keyPath() string      { return filepath.Join(s.ServerDir(), "psk") }
func (s Store) settingsPath() string { return filepath.Join(s.Dir, "settings.json") }

func (s Store) Load() (Settings, error) {
	if _, err := securefile.ValidateExistingSafeDir(s.Dir); err != nil {
		return Settings{}, err
	}
	raw, err := securefile.ReadOwnerOnlyFile(s.settingsPath(), 4096)
	if err != nil {
		return Settings{}, err
	}
	var settings Settings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return Settings{}, errors.New("invalid settings.json")
	}
	return settings, settings.Validate()
}

func (s Store) lockSettings() (*securefile.FileLock, error) {
	dir, err := securefile.EnsurePrivateDir(s.Dir)
	if err != nil {
		return nil, err
	}
	return securefile.AcquireFileLock(filepath.Join(dir, "settings.lock"))
}

// Save is called only after explicit confirmation. Reconfiguring a server
// reuses its identity, so existing connection links continue to work.
func (s Store) Save(settings Settings, link string) error {
	if settings.Mode == Client {
		return s.ApplyClient(settings, link, nil)
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	lock, err := s.lockSettings()
	if err != nil {
		return err
	}
	defer lock.Release()
	if settings.Mode == Server {
		if _, err := securefile.EnsurePrivateDir(s.ServerDir()); err != nil {
			return err
		}
		key, err := securefile.ReadOwnerOnlyFile(s.keyPath(), 4096)
		switch {
		case errors.Is(err, os.ErrNotExist):
			var secret [32]byte
			if _, err := rand.Read(secret[:]); err != nil {
				return err
			}
			encoded := base64.RawURLEncoding.EncodeToString(secret[:])
			if err := securefile.WriteOwnerOnlyFile(s.keyPath(), []byte(encoded+"\n")); err != nil {
				return err
			}
		case err != nil:
			return err
		case len(strings.TrimSpace(string(key))) == 0:
			return errors.New("empty server key, refusing to replace an existing identity")
		}
	}
	raw, err := settings.bytes()
	if err != nil {
		return err
	}
	return securefile.WriteOwnerOnlyFile(s.settingsPath(), raw)
}

func (s Settings) bytes() ([]byte, error) {
	raw, err := json.MarshalIndent(s, "", "  ")
	return append(raw, '\n'), err
}

// ServerArgs contains only public options and filenames.
func (s Store) ServerArgs(settings Settings, state string) ([]string, error) {
	if settings.Mode != Server {
		return nil, errors.New("not a foreground server profile")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if _, err := securefile.ValidateExistingSafeDir(s.ServerDir()); err != nil {
		return nil, fmt.Errorf("validate server identity directory: %w", err)
	}
	args := []string{
		"-listen", settings.Address(), "-public-host", settings.Host, "-fallback=",
		"-psk-file", s.keyPath(), "-replay-file", filepath.Join(s.ServerDir(), "replay.log"),
		"-admin", "127.0.0.1:0", "-state-file", state,
		"-stream-idle", settings.StreamIdle.String(),
	}
	if settings.BBR {
		args = append(args, "-bbr")
	}
	return args, nil
}
