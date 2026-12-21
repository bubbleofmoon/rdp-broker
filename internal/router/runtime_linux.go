// Package router owns one protected connection on a router. Device policy
// stays with the router's network manager.
package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/proto"
	"github.com/bubbleofmoon/rdp-broker/internal/securefile"
)

const (
	DefaultPort = 1080
	ConfigDir   = "/etc/rdp-broker"
	StateFile   = "/tmp/rdp-broker-state/client-daemon.json"
)

var (
	ErrLink    = errors.New("invalid connection link")
	ErrPort    = errors.New("choose a loopback port between 1024 and 65535")
	ErrStorage = errors.New("check the protected router configuration")
	ErrStatus  = errors.New("unable to verify local client status")
)

// Profile never crosses the status or LuCI response boundary.
type Profile struct {
	NodeID   string `json:"node_id,omitempty"`
	Engine   string `json:"engine,omitempty"`
	Revision string `json:"revision,omitempty"`
	Link     string `json:"link"`
	Port     int    `json:"port"`
	Boot     bool   `json:"boot"`
}

func (p Profile) Address() string { return fmt.Sprintf("127.0.0.1:%d", p.Port) }

func (p Profile) connection() (proto.ConnectionLink, error) {
	if p.Port < 1024 || p.Port > 65535 {
		return proto.ConnectionLink{}, ErrPort
	}
	if len(p.Link) > proto.MaxLinkFileBytes {
		return proto.ConnectionLink{}, ErrLink
	}
	link, err := proto.ParseConnectionLink(p.Link)
	if err != nil || strings.TrimSpace(string(link.PSK)) == "" {
		return proto.ConnectionLink{}, ErrLink
	}
	return link, nil
}

type Store struct{ Dir string }

func (s Store) path() string { return filepath.Join(s.Dir, "connection.json") }

func (s Store) Save(p Profile) error {
	if _, err := p.connection(); err != nil {
		return err
	}
	buf, err := json.Marshal(p)
	if err != nil || securefile.WriteOwnerOnlyFile(s.path(), buf) != nil {
		return ErrStorage
	}
	return nil
}

// Load fails closed on a damaged, shared or redirected configuration.
func (s Store) Load() (Profile, error) {
	var p Profile
	if _, err := securefile.ValidateExistingSafeDir(s.Dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return p, os.ErrNotExist
		}
		return p, ErrStorage
	}
	data, err := securefile.ReadOwnerOnlyFile(s.path(), 4*proto.MaxLinkFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return p, os.ErrNotExist
	}
	if err != nil || json.Unmarshal(data, &p) != nil {
		return Profile{}, ErrStorage
	}
	if _, err = p.connection(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// Run serves only local clients and uses the same pinned control channel and
// authenticated status API as the desktop. No interactive updater is started.
func Run(ctx context.Context, p Profile, state string) error {
	link, err := p.connection()
	if err != nil {
		return err
	}
	if _, err = securefile.EnsurePrivateDirForFile(state); err != nil {
		return ErrStorage
	}
	c := client.New(client.Config{ServerAddr: link.ServerAddr, PSK: link.PSK, CertPins: link.CertPins, SNI: link.SNI,
		SOCKSAddr: p.Address(), AdminAddr: "127.0.0.1:0", StateFile: state, Logger: log.New(io.Discard, "", 0)})
	defer c.Close()
	if err = c.Start(); err != nil {
		return errors.New("cannot start router client, check the local port and state directory")
	}
	// The init system can start the client before the interface is up.
	// A healthy pool needs no reset, including while serving a request.
	const minDelay = time.Second
	delay := minDelay
	retry := time.NewTimer(delay)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-c.Done():
			return errors.New("router client stopped unexpectedly")
		case <-retry.C:
			if c.EnsureConnected() {
				delay = minDelay
			} else {
				delay = min(30*time.Second, 2*delay)
			}
			retry.Reset(delay)
		}
	}
}

// Status is a projection of live measurements, never the management record.
type Status struct {
	State   string                `json:"state"`
	PID     int                   `json:"pid,omitempty"`
	Port    int                   `json:"port,omitempty"`
	UDP     client.DatagramStatus `json:"udp,omitempty"`
	Pool    int                   `json:"pool,omitempty"`
	Limit   int                   `json:"limit,omitempty"`
	RTT     int64                 `json:"rtt_ms,omitempty"`
	RX      uint64                `json:"rx,omitempty"`
	TX      uint64                `json:"tx,omitempty"`
	Failure proto.ErrorCategory   `json:"failure,omitempty"`
}

func ReadStatus(ctx context.Context, state string) (Status, error) {
	st, err := adminapi.LookupLiveRuntimeState(state)
	if errors.Is(err, adminapi.ErrNoRuntimeState) || errors.Is(err, adminapi.ErrStaleRuntimeState) {
		return Status{State: "stopped"}, nil
	}
	if err != nil || st.PID <= 0 || st.AdminScheme != "https" || st.Token == "" || st.ClientIdentity == "" || st.CertPin == "" ||
		st.ExecID == "" || st.ExecID != adminapi.CurrentExecID() || adminapi.ValidateLoopbackAdminConfig(st.AdminAddr) != nil {
		return Status{}, ErrStatus
	}
	api, err := adminapi.NewClient(adminapi.ClientConfig{AdminAddr: st.AdminAddr, RequireHTTPS: true, CertPin: st.CertPin,
		ClientIdentity: st.ClientIdentity, Token: st.Token, Timeout: 2 * time.Second})
	if err != nil {
		return Status{}, ErrStatus
	}
	defer api.Close()
	var s client.ClientStatusSnapshot
	if api.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &s) != nil || s.SOCKSAddr != st.SOCKSAddr {
		return Status{}, ErrStatus
	}
	s = s.Redacted(nil, true)
	addr, err := netip.ParseAddrPort(s.SOCKSAddr)
	if err != nil || addr.Addr().String() != "127.0.0.1" || addr.Port() < 1024 {
		return Status{}, ErrStatus
	}
	return Status{
		State: string(s.State), Port: int(addr.Port()), PID: st.PID, UDP: s.Datagrams,
		Pool: s.PoolActive, Limit: s.PoolSize, RTT: s.TCPRTT.Milliseconds(),
		RX: s.BytesRX, TX: s.BytesTX, Failure: s.LastErrorCategory,
	}, nil
}
