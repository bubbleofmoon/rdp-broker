// Package winservice owns the optional Windows client service. The service
// runs as LocalService with a per-service SID. Only the installing user and
// administrators can manage its configuration or read its local endpoint.
package winservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"unsafe"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/transport"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	Name      = "rdp-broker"
	storeKey  = `SOFTWARE\rdp-broker`
	configKey = storeKey + `\Configuration`
	stateKey  = storeKey + `\Runtime`
)

type configuration struct {
	PoolSize   int
	StreamIdle transport.StreamIdle
	Link       string
	Listen     string
}

func (c configuration) clientConfig() (client.Config, error) {
	if len(c.Link) > proto.MaxLinkFileBytes {
		return client.Config{}, errors.New("connection link too long")
	}
	link, err := proto.ParseConnectionLink(c.Link)
	if err != nil {
		return client.Config{}, errors.New("invalid pinned connection link")
	}
	if _, err := client.ValidateSOCKSAddr(c.Listen, false); err != nil {
		return client.Config{}, err
	}
	cfg := client.Config{
		ServerAddr: link.ServerAddr, CertPins: link.CertPins, PSK: link.PSK, SNI: link.SNI,
		SOCKSAddr: c.Listen, AdminAddr: "127.0.0.1:0",
		PoolSize: c.PoolSize, StreamIdle: c.StreamIdle,
	}
	cfg.AdminToken, err = adminapi.GenerateToken()
	if err != nil {
		return client.Config{}, err
	}
	return cfg, cfg.Validate()
}

func owner() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, storeKey, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer key.Close()
	value, _, err := key.GetStringValue("OwnerSID")
	return value, err
}

func Installed() bool {
	sid, err := owner()
	if err != nil {
		return false
	}
	u, err := user.Current()
	return err == nil && u.Uid == sid
}

func setACL(handle windows.Handle, object windows.SE_OBJECT_TYPE, acl string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P" + acl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("invalid Windows access control list")
	}
	return windows.SetSecurityInfo(handle, object, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// Only the user may change configuration. Only the service may publish
// runtime state. Neither can change the registration or executable.
func createStore(ownerSID, serviceSID string) (err error) {
	const admin = "(A;;KA;;;SY)(A;;KA;;;BA)"
	const read = "KR"
	const write = "0x2001b" // KEY_READ | KEY_SET_VALUE
	var created []string
	defer func() {
		if err != nil {
			for i := len(created) - 1; i >= 0; i-- {
				_ = registry.DeleteKey(registry.LOCAL_MACHINE, created[i])
			}
		}
	}()
	for _, item := range []struct{ path, user, service string }{
		{storeKey, read, read}, {configKey, write, read}, {stateKey, read, write},
	} {
		key, exists, err := registry.CreateKey(registry.LOCAL_MACHINE, item.path, registry.ALL_ACCESS)
		if err != nil {
			return err
		}
		defer key.Close()
		if exists {
			return errors.New("existing service data, refusing to replace it")
		}
		created = append(created, item.path)
		acl := admin + fmt.Sprintf("(A;;%s;;;%s)(A;;%s;;;%s)", item.user, ownerSID, item.service, serviceSID)
		if err := setACL(windows.Handle(key), windows.SE_REGISTRY_KEY, acl); err != nil {
			return fmt.Errorf("protect %s: %w", item.path, err)
		}
		if item.path == storeKey {
			if err := key.SetStringValue("OwnerSID", ownerSID); err != nil {
				return err
			}
		}
	}
	return nil
}

func deleteStore() error {
	for _, key := range []string{stateKey, configKey, storeKey} {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, key); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Machine DPAPI allows the installation owner and the separate service
// account to share the protected record. The registry ACL restricts who
// can obtain the ciphertext. Never log the contents on errors.
func protect(input []byte, encrypt bool) ([]byte, error) {
	if len(input) == 0 || len(input) > 64<<10 {
		return nil, errors.New("invalid service data length")
	}
	src := windows.DataBlob{Size: uint32(len(input)), Data: &input[0]}
	var dst windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	} else {
		err = windows.CryptUnprotectData(&src, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &dst)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(dst.Data)))
	data := unsafe.Slice(dst.Data, dst.Size)
	defer clear(data)
	return append([]byte(nil), data...), nil
}

func writeRecord(path string, value any) error { return writeValue(path, "Data", value) }
func writeValue(path, name string, value any) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if value == nil {
		return key.DeleteValue(name)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(raw)
	data, err := protect(raw, true)
	if err != nil {
		return err
	}
	return key.SetBinaryValue(name, data)
}

func readRecord(path string, value any) error { return readValue(path, "Data", value) }
func readValue(path, name string, value any) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	buf := make([]byte, 64<<10)
	n, kind, err := key.GetValue(name, buf)
	if err != nil {
		return err
	}
	if kind != registry.BINARY {
		return errors.New("unexpected service data type")
	}
	raw, err := protect(buf[:n], false)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err := json.Unmarshal(raw, value); err != nil {
		return errors.New("invalid Windows service configuration")
	}
	return nil
}

// A LocalService profile is shared by multiple services. Keep the
// diagnostic record inside this installation's protected service ACL.
type historyStore struct{}

func (historyStore) Load() ([]byte, error) {
	var raw json.RawMessage
	err := readValue(stateKey, "History", &raw)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}
func (s historyStore) Save(previous, data []byte) error {
	current, err := s.Load()
	if err != nil {
		return err
	}
	if !bytes.Equal(current, previous) {
		return errors.New("the service history changed")
	}
	return writeValue(stateKey, "History", json.RawMessage(data))
}
